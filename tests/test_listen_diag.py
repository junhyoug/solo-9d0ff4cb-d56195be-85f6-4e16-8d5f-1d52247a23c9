"""监听队列溢出诊断的单元测试（全部基于伪造 procfs，无需 Docker/root）。

覆盖需求要点：
- 起始命名空间由代表 PID 确认，确认不了 -> 无法评估（ListenDiagError）；
- 三轮采样、间隔生效；
- 代表 PID 缺项时由仍属起始命名空间的备用 PID 补采；
- 只采用来源确认的读数，缺项单独标 unknown；
- ListenOverflows 增量仅在相邻两轮都有效且未倒退时计算；
- rx_queue 按轮列出，通配监听匹配、套接字中途消失标 unknown。
"""

from __future__ import annotations

import pytest

from app.listen_diag import (
    ListenDiagError,
    ListenQueueDiagnoser,
    endpoint_matches,
    parse_endpoint,
    parse_listen_overflows,
    parse_listen_rows,
)
from tests.fakeproc import FakeProc, netstat_text, tcp_row

LISTEN = "0A"
NETNS = 4026530000
OTHER_NETNS = 4026539999


@pytest.fixture()
def fake(tmp_path):
    return FakeProc(str(tmp_path / "proc"))


def _listen_row(slot, local, inode, rx_queue, tx_queue=0, uid=0):
    # LISTEN 行 remote 固定 0.0.0.0:0；真实内核 LISTEN 下 tx_queue 恒为 0
    return tcp_row(
        slot, local, "0.0.0.0:0", LISTEN, inode,
        uid=uid, tx_queue=tx_queue, rx_queue=rx_queue,
    )


# --------------------------------------------------------------------------- #
# 纯解析函数
# --------------------------------------------------------------------------- #
def test_parse_endpoint_ok():
    ep = parse_endpoint("10.0.0.1:8080")
    assert ep.ip == "10.0.0.1" and ep.port == 8080
    assert str(ep) == "10.0.0.1:8080"


@pytest.mark.parametrize("bad", ["10.0.0.1", "10.0.0.1:0", "10.0.0.1:70000", "nope:80", "999.1.1.1:80"])
def test_parse_endpoint_rejects_bad_values(bad):
    with pytest.raises(ValueError):
        parse_endpoint(bad)


def test_parse_listen_overflows_picks_column():
    text = netstat_text(42)
    assert parse_listen_overflows(text) == 42


def test_parse_listen_overflows_missing_column():
    text = "TcpExt: A B\nTcpExt: 1 2\n"
    with pytest.raises(ValueError):
        parse_listen_overflows(text)


def test_parse_listen_rows_extracts_rx_and_backlog():
    rows = parse_listen_rows(
        "\n".join(
            [
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
                _listen_row(0, "0.0.0.0:80", 7001, rx_queue=3, tx_queue=0),
                _listen_row(1, "127.0.0.1:8080", 7002, rx_queue=0, tx_queue=0),
                # 非 LISTEN 行必须被过滤
                tcp_row(2, "10.0.0.2:1", "10.0.0.1:2", "01", 7003),
                # LISTEN 但 inode=0 也过滤
                _listen_row(3, "0.0.0.0:81", 0, rx_queue=1),
            ]
        )
    )
    by_inode = {r.inode: r for r in rows}
    assert set(by_inode) == {7001, 7002}
    assert by_inode[7001].rx_queue == 3
    # LISTEN 状态下 tx_queue 不是 backlog 上限，内核置 0
    assert by_inode[7001].tx_queue == 0
    assert by_inode[7002].local_ip == "127.0.0.1"


def test_endpoint_matches_exact_and_wildcard():
    ep = parse_endpoint("127.0.0.1:8080")
    rows = parse_listen_rows(
        "\n".join(
            [
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
                _listen_row(0, "127.0.0.1:8080", 8001, 1),
                _listen_row(1, "0.0.0.0:8080", 8002, 2),
                _listen_row(2, "127.0.0.1:9090", 8003, 3),
            ]
        )
    )
    matched = [r.inode for r in rows if endpoint_matches(ep, r)]
    assert matched == [8001, 8002]


# --------------------------------------------------------------------------- #
# 起始命名空间确认
# --------------------------------------------------------------------------- #
def test_missing_representative_pid_is_not_evaluable(fake):
    # 代表 PID 从一开始就不存在
    with pytest.raises(ListenDiagError, match="starting network namespace"):
        ListenQueueDiagnoser(fake.root).diagnose(
            101, None, [parse_endpoint("127.0.0.1:8080")], 0
        )


def test_representative_pid_exits_before_first_round_is_not_evaluable(fake):
    fake.add_pid(101, netns=NETNS)
    fake.remove_pid(101)
    with pytest.raises(ListenDiagError):
        ListenQueueDiagnoser(fake.root).diagnose(
            101, None, [parse_endpoint("127.0.0.1:8080")], 0
        )


# --------------------------------------------------------------------------- #
# 正常三轮 + 增量计算
# --------------------------------------------------------------------------- #
def test_three_rounds_with_increments_and_rx_by_round(fake):
    rows_r1 = [_listen_row(0, "127.0.0.1:8080", 9001, rx_queue=1)]
    fake.add_pid(
        101, comm="listener", starttime=55, netns=NETNS,
        tcp_rows=rows_r1, listen_overflows=10,
    )
    diagnoser = ListenQueueDiagnoser(fake.root)

    # 手动驱动三轮，中间改写计数器与排队数
    s1 = diagnoser.sample_round(1, 101, None, NETNS, 55, [parse_endpoint("127.0.0.1:8080")])
    assert s1.overflow_value == 10 and s1.overflow_source_pid == 101
    fake.rewrite_netstat(101, 13)
    fake.rewrite_tcp(101, [_listen_row(0, "127.0.0.1:8080", 9001, rx_queue=4)])
    s2 = diagnoser.sample_round(2, 101, None, NETNS, 55, [parse_endpoint("127.0.0.1:8080")])
    fake.rewrite_netstat(101, 13)  # 区间无新增溢出
    fake.rewrite_tcp(101, [_listen_row(0, "127.0.0.1:8080", 9001, rx_queue=2)])
    s3 = diagnoser.sample_round(3, 101, None, NETNS, 55, [parse_endpoint("127.0.0.1:8080")])

    report = diagnoser._build_report(
        101, None, [parse_endpoint("127.0.0.1:8080")], 0, NETNS, "listener", [s1, s2, s3]
    )
    assert report["status"] == "evaluated"
    assert report["starting_namespace"]["inode"] == NETNS
    assert report["round_count"] == 3

    intervals = report["listen_overflows"]["intervals"]
    assert [(i["from_round"], i["to_round"], i["status"], i["delta"]) for i in intervals] == [
        (1, 2, "ok", 3),
        (2, 3, "ok", 0),
    ]
    # 增量按命名空间报告
    assert all(i["namespace_inode"] == NETNS for i in intervals)

    socket_entry = report["listen_sockets"][0]
    assert socket_entry["inode"] == 9001
    assert [r["rx_queue"] for r in socket_entry["rx_queue_by_round"]] == [1, 4, 2]
    assert all(r["status"] == "ok" for r in socket_entry["rx_queue_by_round"])
    assert report["unknown_items"] == []


def test_full_diagnose_three_rounds_via_public_api(fake):
    fake.add_pid(
        101, netns=NETNS,
        tcp_rows=[_listen_row(0, "0.0.0.0:80", 9100, rx_queue=0)],
        listen_overflows=0,
    )
    report = ListenQueueDiagnoser(fake.root).diagnose(
        101, None, [parse_endpoint("127.0.0.1:80")], interval_seconds=0
    )
    # 通配监听覆盖具体 IP 的查询
    assert report["listen_sockets"][0]["inode"] == 9100
    assert len(report["rounds"]) == 3
    assert report["listen_overflows"]["round_values"][0]["source_pid"] == 101


def test_interval_sleeps_between_rounds(fake, monkeypatch):
    fake.add_pid(101, netns=NETNS, listen_overflows=0, tcp_rows=[])
    sleeps = []
    monkeypatch.setattr("app.listen_diag.time.sleep", lambda secs: sleeps.append(secs))
    ListenQueueDiagnoser(fake.root).diagnose(
        101, None, [parse_endpoint("127.0.0.1:8080")], interval_seconds=1.5
    )
    # 三轮之间睡两次
    assert sleeps == [1.5, 1.5]


# --------------------------------------------------------------------------- #
# 备用 PID 补采
# --------------------------------------------------------------------------- #
def test_backup_covers_overflow_when_rep_netstat_missing(fake):
    """代表 PID 进程可确认但 netstat 缺项：该轮溢出计数由备用 PID 补采。"""
    fake.add_pid(
        101, netns=NETNS, starttime=11,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9200, rx_queue=2)],
        listen_overflows=None,
    )
    fake.add_pid(
        202, comm="backup", netns=NETNS, starttime=22,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9200, rx_queue=2)],
        listen_overflows=7,
    )
    s = ListenQueueDiagnoser(fake.root).sample_round(
        1, 101, 202, NETNS, 11, [parse_endpoint("127.0.0.1:8080")]
    )
    # 代表 PID 仍被确认，溢出读数来自备用 PID
    assert s.rep.confirmed is True
    assert s.overflow_value == 7
    assert s.overflow_source_pid == 202
    # tcp 表代表 PID 自己能读，监听来源仍是代表 PID
    assert s.listen_source_pid == 101
    assert s.listen_rows["127.0.0.1:8080"][0].rx_queue == 2


def test_backup_takes_over_whole_round_when_rep_exits(fake):
    """代表 PID 中途退出：该轮两项读数都由备用 PID 补采。"""
    fake.add_pid(
        202, netns=NETNS, starttime=22,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9300, rx_queue=5)],
        listen_overflows=9,
    )
    # 代表 PID 本轮不存在
    s = ListenQueueDiagnoser(fake.root).sample_round(
        2, 101, 202, NETNS, 11, [parse_endpoint("127.0.0.1:8080")]
    )
    assert s.rep.confirmed is False
    assert "not found" in s.rep.reason
    assert s.backup.confirmed is True and s.backup.pid == 202
    assert s.overflow_value == 9 and s.overflow_source_pid == 202
    assert s.listen_source_pid == 202
    assert s.listen_rows["127.0.0.1:8080"][0].rx_queue == 5


def test_backup_in_other_namespace_is_rejected(fake):
    """备用 PID 已不在起始命名空间：不得采用，缺项标 unknown。"""
    fake.add_pid(
        202, netns=OTHER_NETNS, starttime=22,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9400, rx_queue=5)],
        listen_overflows=9,
    )
    s = ListenQueueDiagnoser(fake.root).sample_round(
        1, 101, 202, NETNS, 11, [parse_endpoint("127.0.0.1:8080")]
    )
    assert s.backup.confirmed is False
    assert "namespace changed" in s.backup.reason
    assert s.overflow_value is None
    assert s.listen_source_pid is None
    metrics = {item["metric"] for item in s.unknown_items}
    assert metrics == {"ListenOverflows", "listen_rx_queue"}


def test_backup_pid_reused_is_rejected(fake):
    """备用 PID 换代（starttime 变化由 attest 外的轮次逻辑保证；这里测 netns 不同时拒绝）。"""
    # 备用 PID 存在但命名空间不符 -> 拒绝
    fake.add_pid(202, netns=OTHER_NETNS, listen_overflows=1)
    s = ListenQueueDiagnoser(fake.root).sample_round(
        1, 101, 202, NETNS, 11, [parse_endpoint("127.0.0.1:9000")]
    )
    assert s.backup.confirmed is False


def test_representative_pid_reused_within_rounds_marks_unknown_but_continues(fake):
    """代表 PID 换代：该轮代表不可确认；备用 PID 同命名空间时照常补采。"""
    fake.add_pid(
        101, netns=NETNS, starttime=11,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9500, rx_queue=1)],
        listen_overflows=3,
    )
    fake.add_pid(
        202, netns=NETNS, starttime=22,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9500, rx_queue=1)],
        listen_overflows=3,
    )
    # 模拟换代：同 PID、不同 starttime
    fake.replace_starttime(101, 999)
    s = ListenQueueDiagnoser(fake.root).sample_round(
        2, 101, 202, NETNS, 11, [parse_endpoint("127.0.0.1:8080")]
    )
    assert s.rep.confirmed is False
    assert "reused" in s.rep.reason
    assert s.overflow_source_pid == 202
    assert s.listen_source_pid == 202


# --------------------------------------------------------------------------- #
# unknown / 倒退 / 中断
# --------------------------------------------------------------------------- #
def test_unknown_counter_round_makes_both_adjacent_intervals_unknown(fake):
    """中间一轮计数器缺失：与它相邻的两个区间都报 unknown，第三轮后区间不受影响。"""
    fake.add_pid(
        101, netns=NETNS, starttime=11,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9600, rx_queue=0)],
        listen_overflows=5,
    )
    d = ListenQueueDiagnoser(fake.root)
    ep = parse_endpoint("127.0.0.1:8080")
    s1 = d.sample_round(1, 101, None, NETNS, 11, [ep])
    fake.remove_netstat(101)  # 第二轮读不到计数器
    s2 = d.sample_round(2, 101, None, NETNS, 11, [ep])
    fake.rewrite_netstat(101, 8)
    s3 = d.sample_round(3, 101, None, NETNS, 11, [ep])

    report = d._build_report(101, None, [ep], 0, NETNS, "listener", [s1, s2, s3])
    intervals = report["listen_overflows"]["intervals"]
    assert intervals[0]["status"] == "unknown" and intervals[0]["delta"] is None
    assert intervals[1]["status"] == "unknown" and intervals[1]["delta"] is None
    # 第二轮的缺项单独列出
    assert any(
        u["round"] == 2 and u["metric"] == "ListenOverflows"
        for u in report["unknown_items"]
    )
    # rx_queue 三轮都正常（缺的只是 netstat）
    socket_entry = report["listen_sockets"][0]
    assert [r["status"] for r in socket_entry["rx_queue_by_round"]] == ["ok"] * 3


def test_counter_regression_reports_unknown_interval(fake):
    fake.add_pid(
        101, netns=NETNS, starttime=11,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9700, rx_queue=0)],
        listen_overflows=10,
    )
    d = ListenQueueDiagnoser(fake.root)
    ep = parse_endpoint("127.0.0.1:8080")
    s1 = d.sample_round(1, 101, None, NETNS, 11, [ep])
    fake.rewrite_netstat(101, 4)  # 计数器倒退
    s2 = d.sample_round(2, 101, None, NETNS, 11, [ep])
    s3 = d.sample_round(3, 101, None, NETNS, 11, [ep])
    report = d._build_report(101, None, [ep], 0, NETNS, "listener", [s1, s2, s3])
    first = report["listen_overflows"]["intervals"][0]
    assert first["status"] == "unknown" and first["delta"] is None
    assert "regressed" in first["reason"]
    # 后两轮都有效且未倒退（4->4），区间正常
    second = report["listen_overflows"]["intervals"][1]
    assert second["status"] == "ok" and second["delta"] == 0


def test_socket_disappearing_in_round_is_unknown_for_that_round(fake):
    fake.add_pid(
        101, netns=NETNS, starttime=11,
        tcp_rows=[_listen_row(0, "127.0.0.1:8080", 9800, rx_queue=2)],
        listen_overflows=0,
    )
    d = ListenQueueDiagnoser(fake.root)
    ep = parse_endpoint("127.0.0.1:8080")
    s1 = d.sample_round(1, 101, None, NETNS, 11, [ep])
    # 第二轮监听套接字消失（tcp 表为空）
    fake.rewrite_tcp(101, [])
    s2 = d.sample_round(2, 101, None, NETNS, 11, [ep])
    fake.rewrite_tcp(101, [_listen_row(0, "127.0.0.1:8080", 9800, rx_queue=1)])
    s3 = d.sample_round(3, 101, None, NETNS, 11, [ep])
    report = d._build_report(101, None, [ep], 0, NETNS, "listener", [s1, s2, s3])
    entry = report["listen_sockets"][0]
    by_round = {r["round"]: r for r in entry["rx_queue_by_round"]}
    assert by_round[1]["rx_queue"] == 2
    assert by_round[2]["status"] == "unknown" and by_round[2]["rx_queue"] is None
    assert by_round[3]["rx_queue"] == 1


def test_endpoint_never_matched_is_reported_unknown_all_rounds(fake):
    fake.add_pid(
        101, netns=NETNS, starttime=11,
        tcp_rows=[_listen_row(0, "127.0.0.1:7000", 9900, rx_queue=1)],
        listen_overflows=0,
    )
    report = ListenQueueDiagnoser(fake.root).diagnose(
        101, None, [parse_endpoint("127.0.0.1:8080")], 0
    )
    entry = report["listen_sockets"][0]
    assert entry["inode"] is None
    assert all(r["status"] == "unknown" for r in entry["rx_queue_by_round"])
    assert len(report["unknown_items"]) == 3


def test_all_readings_missing_when_no_source_confirmed(fake):
    # 代表与备用都不可确认（均不存在）
    s = ListenQueueDiagnoser(fake.root).sample_round(
        1, 101, 202, NETNS, 11, [parse_endpoint("127.0.0.1:8080")]
    )
    assert s.overflow_value is None and s.listen_source_pid is None
    assert len(s.unknown_items) == 2
    summary = ListenQueueDiagnoser._round_to_dict(s)
    assert summary["representative"]["confirmed"] is False
    assert summary["sources"] == {
        "listen_overflows_pid": None,
        "listen_tables_pid": None,
    }


def test_multiple_endpoints_reported_independently(fake):
    """一次查询多个端点：各自匹配、各自列排队数，互不影响。"""
    rows = [
        _listen_row(0, "127.0.0.1:8080", 9001, rx_queue=1),
        _listen_row(1, "0.0.0.0:9000", 9002, rx_queue=7),
    ]
    fake.add_pid(101, netns=NETNS, starttime=11, tcp_rows=rows, listen_overflows=2)
    eps = [parse_endpoint("127.0.0.1:8080"), parse_endpoint("127.0.0.1:9000")]
    report = ListenQueueDiagnoser(fake.root).diagnose(101, None, eps, 0)

    by_ep = {e["endpoint"]: e for e in report["listen_sockets"]}
    # 通配监听 0.0.0.0:9000 覆盖对 127.0.0.1:9000 的查询
    assert by_ep["127.0.0.1:8080"]["inode"] == 9001
    assert by_ep["127.0.0.1:9000"]["inode"] == 9002
    assert by_ep["127.0.0.1:9000"]["rx_queue_by_round"][0]["rx_queue"] == 7
    assert report["unknown_items"] == []


def test_backup_pid_zero_safe_in_core(fake):
    """核心模块对 backup_pid=None 与缺省的处理自洽（API 层会拒绝 pid<=0）。"""
    fake.add_pid(101, netns=NETNS, starttime=11, tcp_rows=[], listen_overflows=0)
    s = ListenQueueDiagnoser(fake.root).sample_round(
        1, 101, None, NETNS, 11, [parse_endpoint("127.0.0.1:8080")]
    )
    assert s.backup.pid == -1
    summary = ListenQueueDiagnoser._round_to_dict(s)
    assert summary["backup"]["pid"] is None
