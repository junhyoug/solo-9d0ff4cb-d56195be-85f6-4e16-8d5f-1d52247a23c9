"""监听队列溢出诊断：基于 Linux /proc 的三轮只读采样实现。

值班场景
--------
新连接迟迟进不来，需要确认监听队列（accept backlog）是否溢出。
本模块按调用方给定的采样间隔连采三轮，每轮从目标网络命名空间读取：

| 路径 | 用途 |
| --- | --- |
| `/proc/<pid>/ns/net` | 网络命名空间 inode，用于确认数据来源命名空间 |
| `/proc/<pid>/stat` | starttime + comm，用于确认 PID 未换代 |
| `/proc/<pid>/net/netstat` | TcpExt 段的 ``ListenOverflows`` 计数器（命名空间级） |
| `/proc/<pid>/net/tcp` | LISTEN 套接字 inode 及其 ``rx_queue``（当前积压的半/全连接数） |

命名空间与接替规则
------------------
1. 起始命名空间由**代表 PID** 的 `/proc/<pid>/ns/net` 确认；确认不了
   （进程不存在、无权读取、链接异常）直接判定"无法评估"，不产出任何读数。
2. 每轮先确认代表 PID：存活、starttime 未变、仍在起始命名空间。
   代表 PID 任一读数项无法确认时，该轮从**仍属起始命名空间的备用 PID** 补采；
   备用 PID 不在起始命名空间（或已换代/消失）时同样不可采用。
3. 只采用来源确认的读数；任何缺项单独标为 ``unknown``，不做推断、不用旧值顶替。
4. ``ListenOverflows`` 增量只在相邻两轮计数都有效且未倒退（v2 >= v1）时计算，
   其余区间一律报 ``unknown``。增量按命名空间报告。
5. 各监听套接字的排队数（rx_queue）按轮列出；某轮没匹配到套接字同样标 ``unknown``。

所有 proc 路径都基于 ``proc_root``，测试时可指向伪造的 proc 目录树。
"""

from __future__ import annotations

import ipaddress
import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .inspector import _hex_to_ip, _read_proc_stat

LISTEN_STATE = "0A"


class ListenDiagError(Exception):
    """监听诊断的致命错误（目前仅起始命名空间无法确认）。"""


# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Endpoint:
    """调用方要查的 IPv4 监听端点。"""

    ip: str
    port: int

    def __str__(self) -> str:
        return f"{self.ip}:{self.port}"


@dataclass
class PidAttestation:
    """单个 PID 在某一轮的来源确认结果。"""

    pid: int
    confirmed: bool
    netns_inode: Optional[int] = None
    comm: Optional[str] = None
    starttime: Optional[int] = None
    reason: Optional[str] = None  # confirmed=False 时的人类可读原因


@dataclass
class ListenRow:
    """/proc/net/tcp 中一条 LISTEN 记录。"""

    local_ip: str
    local_port: int
    inode: int
    rx_queue: int  # 监听套接字的当前排队长度（accept 队列中的连接数）
    tx_queue: int  # LISTEN 状态下该字段为 0（内核 tx 队列，不表示 backlog 上限）
    uid: int


@dataclass
class RoundSample:
    """一轮采样的全部结果（每个读数项都带来源/未知标注）。"""

    round: int
    rep: PidAttestation
    backup: PidAttestation
    # ListenOverflows：值 + 来源 PID；未知时 value 为 None
    overflow_value: Optional[int]
    overflow_source_pid: Optional[int]
    overflow_unknown_reason: Optional[str]
    # 端点 -> 该轮匹配到的 LISTEN 行（可能 0、1 或多行）
    listen_rows: Dict[str, List[ListenRow]] = field(default_factory=dict)
    listen_source_pid: Optional[int] = None
    listen_unknown_reason: Optional[str] = None
    # 本轮被标记为未知的读数项，便于报告快速定位
    unknown_items: List[dict] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# 纯解析函数（无副作用，便于单测）
# --------------------------------------------------------------------------- #
def parse_endpoint(text: str) -> Endpoint:
    """解析 ``IPv4:port`` 形式的端点；非法时抛 ValueError。"""
    if not isinstance(text, str) or ":" not in text:
        raise ValueError(f"endpoint must look like '10.0.0.1:8080', got {text!r}")
    ip_text, _, port_text = text.rpartition(":")
    try:
        ip = ipaddress.IPv4Address(ip_text.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"invalid IPv4 address in endpoint {text!r}: {exc}") from exc
    try:
        port = int(port_text.strip())
    except ValueError as exc:
        raise ValueError(f"invalid port in endpoint {text!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range 1-65535 in endpoint {text!r}")
    return Endpoint(str(ip), port)


def read_netns_inode(ns_link_path: str) -> int:
    """读取 ``/proc/<pid>/ns/net`` 符号链接目标 ``net:[<inode>]`` 中的 inode。"""
    target = os.readlink(ns_link_path)
    prefix, suffix = "net:[", "]"
    if not (target.startswith(prefix) and target.endswith(suffix)):
        raise ValueError(f"unexpected netns link target: {target!r}")
    return int(target[len(prefix) : -1])


def parse_listen_overflows(text: str) -> int:
    """从 /proc/net/netstat 文本解析 TcpExt 段的 ListenOverflows。

    该文件每个协议段有两行：字段名行（``TcpExt: A B C``）和值行
    （``TcpExt: 1 2 3``）。按字段名定位列、取最后一个值行对应列的值。
    """
    header: Optional[List[str]] = None
    values: Optional[List[str]] = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[0] != "TcpExt:":
            continue
        body = parts[1:]
        # 字段名行不含纯数字；值行全部可解析为整数
        if all(not _is_int(token) for token in body):
            header = body
        elif all(_is_int(token) for token in body):
            values = body
    if header is None or values is None:
        raise ValueError("TcpExt header/value pair not found in netstat")
    try:
        idx = header.index("ListenOverflows")
    except ValueError as exc:
        raise ValueError("ListenOverflows column missing in TcpExt") from exc
    if idx >= len(values):
        raise ValueError("TcpExt value row shorter than header")
    return int(values[idx])


def _is_int(token: str) -> bool:
    try:
        int(token)
    except ValueError:
        return False
    return True


def parse_listen_rows(text: str) -> List[ListenRow]:
    """解析 /proc/net/tcp，只返回 LISTEN 行（含 rx_queue 排队长度）。

    行格式（空白分隔）::

        sl local rem st tx_queue:rx_queue tr tm->when retrnsmt uid timeout inode ...

    内核在 LISTEN 状态下，``rx_queue``（冒号后的值）是 accept 队列当前长度，
    即积压的已完成三次握手、等待 accept 的连接数；``tx_queue`` 此时为 0，
    不代表 listen() 的 backlog 上限，切勿当作队列容量使用。
    """
    rows: List[ListenRow] = []
    lines = text.splitlines()
    for line in lines[1:]:  # 跳过表头
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            local_ip_hex, local_port_hex = parts[1].split(":")
            state = parts[3].upper()
            tx_hex, rx_hex = parts[4].split(":")
            uid = int(parts[7])
            inode = int(parts[9])
        except (ValueError, IndexError):
            continue  # 容忍格式异常的行
        if state != LISTEN_STATE or inode == 0:
            continue
        rows.append(
            ListenRow(
                local_ip=_hex_to_ip(local_ip_hex),
                local_port=int(local_port_hex, 16),
                inode=inode,
                rx_queue=int(rx_hex, 16),
                tx_queue=int(tx_hex, 16),
                uid=uid,
            )
        )
    return rows


def endpoint_matches(endpoint: Endpoint, row: ListenRow) -> bool:
    """LISTEN 行是否覆盖目标端点：端口相同，且 IP 精确匹配或监听在通配地址。"""
    if row.local_port != endpoint.port:
        return False
    if row.local_ip == endpoint.ip:
        return True
    return row.local_ip in ("0.0.0.0", "::")  # 通配监听覆盖本机所有 IPv4 地址


# --------------------------------------------------------------------------- #
# 诊断器
# --------------------------------------------------------------------------- #
class ListenQueueDiagnoser:
    """三轮监听队列溢出诊断器。

    Parameters
    ----------
    proc_root:
        procfs 挂载点，生产环境为 ``/proc``，测试可指向伪造目录。
    rounds:
        采样轮数，固定为 3（保留参数仅为测试可读性）。
    """

    def __init__(self, proc_root: str = "/proc", rounds: int = 3) -> None:
        self.proc_root = proc_root
        self.rounds = rounds

    def _pid_dir(self, pid: int) -> str:
        return os.path.join(self.proc_root, str(pid))

    # -- 来源确认 ----------------------------------------------------------- #
    def attest_pid(
        self, pid: int, expected_netns: Optional[int], verify_netns: bool
    ) -> PidAttestation:
        """确认一个 PID：存活、未换代（可选）、处于预期网络命名空间。

        第一轮确认代表 PID 时 ``verify_netns=False``，其 netns 即起始命名空间；
        其余场合都要求 netns 与起始命名空间一致。
        """
        pid_dir = self._pid_dir(pid)
        stat_path = os.path.join(pid_dir, "stat")
        try:
            starttime, comm = _read_proc_stat(stat_path)
        except FileNotFoundError:
            return PidAttestation(pid, False, reason="process not found (exited or wrong pid)")
        except PermissionError as exc:
            return PidAttestation(pid, False, reason=f"stat unreadable: {exc}")
        except (ValueError, OSError) as exc:
            return PidAttestation(pid, False, reason=f"stat parse failed: {exc}")

        try:
            netns = read_netns_inode(os.path.join(pid_dir, "ns", "net"))
        except FileNotFoundError:
            return PidAttestation(
                pid, False, comm=comm, starttime=starttime,
                reason="netns link missing (process exited?)",
            )
        except PermissionError as exc:
            return PidAttestation(
                pid, False, comm=comm, starttime=starttime,
                reason=f"netns link unreadable: {exc}",
            )
        except (ValueError, OSError) as exc:
            return PidAttestation(
                pid, False, comm=comm, starttime=starttime,
                reason=f"netns link unreadable: {exc}",
            )

        if verify_netns and netns != expected_netns:
            return PidAttestation(
                pid, False, netns_inode=netns, comm=comm, starttime=starttime,
                reason=(
                    f"network namespace changed: inode {netns} != starting "
                    f"namespace {expected_netns}"
                ),
            )
        return PidAttestation(
            pid, True, netns_inode=netns, comm=comm, starttime=starttime
        )

    # -- 单轮读数 ----------------------------------------------------------- #
    def _read_overflow(self, pid: int) -> int:
        with open(
            os.path.join(self._pid_dir(pid), "net", "netstat"),
            "r", encoding="utf-8", errors="replace",
        ) as fh:
            return parse_listen_overflows(fh.read())

    def _read_listen_rows(self, pid: int) -> List[ListenRow]:
        with open(
            os.path.join(self._pid_dir(pid), "net", "tcp"),
            "r", encoding="utf-8", errors="replace",
        ) as fh:
            return parse_listen_rows(fh.read())

    def sample_round(
        self,
        index: int,
        rep_pid: int,
        backup_pid: Optional[int],
        start_netns: int,
        rep_starttime: int,
        endpoints: List[Endpoint],
    ) -> RoundSample:
        """执行一轮采样，按代表 PID -> 备用 PID 的顺序确认来源。"""
        unknown_items: List[dict] = []

        # 代表 PID：要求存活、未换代、仍在起始命名空间
        rep = self.attest_pid(rep_pid, start_netns, verify_netns=True)
        if rep.confirmed and rep.starttime != rep_starttime:
            rep = PidAttestation(
                rep_pid, False, netns_inode=rep.netns_inode,
                comm=rep.comm, starttime=rep.starttime,
                reason="pid reused: starttime changed (process replaced)",
            )

        # 备用 PID：仅在与代表不同、且仍属起始命名空间时才可用于补采
        backup = PidAttestation(
            backup_pid if backup_pid is not None else -1, False,
            reason="no backup pid configured" if backup_pid is None else None,
        )
        backup_usable = False
        if backup_pid is not None and backup_pid != rep_pid:
            cand = self.attest_pid(backup_pid, start_netns, verify_netns=True)
            if cand.confirmed:
                backup = cand
                backup_usable = True
            else:
                backup = cand

        rep_ok = rep.confirmed

        # ---- ListenOverflows（命名空间级计数）----
        overflow_value: Optional[int] = None
        overflow_source: Optional[int] = None
        overflow_reason: Optional[str] = None
        if rep_ok:
            try:
                overflow_value = self._read_overflow(rep_pid)
                overflow_source = rep_pid
            except FileNotFoundError:
                overflow_reason = "netstat missing for representative pid"
            except (PermissionError, OSError, ValueError) as exc:
                overflow_reason = f"netstat unreadable for representative pid: {exc}"
        else:
            overflow_reason = f"representative pid unconfirmed: {rep.reason}"

        if overflow_value is None and backup_usable:
            try:
                overflow_value = self._read_overflow(backup_pid)  # type: ignore[arg-type]
                overflow_source = backup_pid
                overflow_reason = None
            except FileNotFoundError:
                overflow_reason = (
                    f"overflow unreadable via both pids: rep={rep.reason}; "
                    "netstat missing for backup pid"
                )
            except (PermissionError, OSError, ValueError) as exc:
                overflow_reason = (
                    f"overflow unreadable via both pids: rep={rep.reason}; "
                    f"backup netstat error: {exc}"
                )
        elif overflow_value is None and not backup_usable:
            suffix = backup.reason or "backup unavailable"
            overflow_reason = f"{overflow_reason}; backup unusable: {suffix}"

        if overflow_value is None:
            unknown_items.append(
                {"metric": "ListenOverflows", "reason": overflow_reason}
            )

        # ---- LISTEN 套接字 rx_queue ----
        all_rows: List[ListenRow] = []
        listen_source: Optional[int] = None
        listen_reason: Optional[str] = None
        if rep_ok:
            try:
                all_rows = self._read_listen_rows(rep_pid)
                listen_source = rep_pid
            except FileNotFoundError:
                listen_reason = "tcp table missing for representative pid"
            except (PermissionError, OSError, ValueError) as exc:
                listen_reason = f"tcp table unreadable for representative pid: {exc}"
        else:
            listen_reason = f"representative pid unconfirmed: {rep.reason}"

        if listen_source is None and backup_usable:
            try:
                all_rows = self._read_listen_rows(backup_pid)  # type: ignore[arg-type]
                listen_source = backup_pid
                listen_reason = None
            except FileNotFoundError:
                listen_reason = (
                    f"listen rows unreadable via both pids: rep={rep.reason}; "
                    "tcp table missing for backup pid"
                )
            except (PermissionError, OSError, ValueError) as exc:
                listen_reason = (
                    f"listen rows unreadable via both pids: rep={rep.reason}; "
                    f"backup tcp error: {exc}"
                )
        elif listen_source is None and not backup_usable:
            suffix = backup.reason or "backup unavailable"
            listen_reason = f"{listen_reason}; backup unusable: {suffix}"

        matched: Dict[str, List[ListenRow]] = {str(ep): [] for ep in endpoints}
        if listen_source is not None:
            for ep in endpoints:
                matched[str(ep)] = [
                    row for row in all_rows if endpoint_matches(ep, row)
                ]
            for ep in endpoints:
                if not matched[str(ep)]:
                    unknown_items.append(
                        {
                            "metric": "listen_rx_queue",
                            "endpoint": str(ep),
                            "reason": "no LISTEN socket matched this endpoint in this round",
                        }
                    )
        else:
            for ep in endpoints:
                unknown_items.append(
                    {
                        "metric": "listen_rx_queue",
                        "endpoint": str(ep),
                        "reason": listen_reason,
                    }
                )

        return RoundSample(
            round=index,
            rep=rep,
            backup=backup,
            overflow_value=overflow_value,
            overflow_source_pid=overflow_source,
            overflow_unknown_reason=overflow_reason,
            listen_rows=matched,
            listen_source_pid=listen_source,
            listen_unknown_reason=listen_reason if listen_source is None else None,
            unknown_items=unknown_items,
        )

    # -- 三轮编排 ----------------------------------------------------------- #
    def diagnose(
        self,
        representative_pid: int,
        backup_pid: Optional[int],
        endpoints: List[Endpoint],
        interval_seconds: float,
    ) -> dict:
        """三轮采样并汇总。起始命名空间无法确认时抛 ListenDiagError。"""
        # 起始命名空间由代表 PID 确认；这是硬前置，确认不了直接无法评估
        rep0 = self.attest_pid(representative_pid, None, verify_netns=False)
        if not rep0.confirmed or rep0.netns_inode is None or rep0.starttime is None:
            raise ListenDiagError(
                f"starting network namespace cannot be confirmed via "
                f"representative pid {representative_pid}: {rep0.reason}"
            )
        start_netns = rep0.netns_inode
        rep_starttime = rep0.starttime

        samples: List[RoundSample] = []
        for idx in range(1, self.rounds + 1):
            if idx > 1 and interval_seconds > 0:
                time.sleep(interval_seconds)
            samples.append(
                self.sample_round(
                    idx,
                    representative_pid,
                    backup_pid,
                    start_netns,
                    rep_starttime,
                    endpoints,
                )
            )

        return self._build_report(
            representative_pid, backup_pid, endpoints, interval_seconds,
            start_netns, rep0.comm, samples,
        )

    # -- 报告组装 ----------------------------------------------------------- #
    def _build_report(
        self,
        rep_pid: int,
        backup_pid: Optional[int],
        endpoints: List[Endpoint],
        interval_seconds: float,
        start_netns: int,
        rep_comm: Optional[str],
        samples: List[RoundSample],
    ) -> dict:
        rounds_out: List[dict] = []
        unknown_out: List[dict] = []
        for s in samples:
            rounds_out.append(self._round_to_dict(s))
            for item in s.unknown_items:
                unknown_out.append({"round": s.round, **item})

        # ListenOverflows 增量：仅相邻两轮都有效且未倒退时可计算
        intervals: List[dict] = []
        for prev, cur in zip(samples, samples[1:]):
            entry = {
                "from_round": prev.round,
                "to_round": cur.round,
                "namespace_inode": start_netns,
            }
            if prev.overflow_value is None or cur.overflow_value is None:
                entry.update(
                    status="unknown",
                    delta=None,
                    reason=(
                        f"missing counter: round {prev.round}="
                        f"{'unknown' if prev.overflow_value is None else prev.overflow_value}"
                        f", round {cur.round}="
                        f"{'unknown' if cur.overflow_value is None else cur.overflow_value}"
                    ),
                )
            elif cur.overflow_value < prev.overflow_value:
                entry.update(
                    status="unknown",
                    delta=None,
                    reason=(
                        f"counter regressed: {prev.overflow_value} -> "
                        f"{cur.overflow_value} (namespace/counter reset?)"
                    ),
                )
            else:
                entry.update(
                    status="ok",
                    delta=cur.overflow_value - prev.overflow_value,
                    reason=None,
                )
            intervals.append(entry)

        overflow_report = {
            "namespace_inode": start_netns,
            "counter": "TcpExt.ListenOverflows",
            "round_values": [
                {
                    "round": s.round,
                    "value": s.overflow_value,
                    "source_pid": s.overflow_source_pid,
                    "status": "ok" if s.overflow_value is not None else "unknown",
                    "unknown_reason": s.overflow_unknown_reason,
                }
                for s in samples
            ],
            "intervals": intervals,
        }

        # 监听套接字排队数：按端点、按 inode 归并，逐轮列出
        sockets_report: List[dict] = []
        for ep in endpoints:
            key = str(ep)
            inode_order: List[int] = []
            per_round: Dict[int, Dict[int, ListenRow]] = {}
            for s in samples:
                per_round[s.round] = {}
                for row in s.listen_rows.get(key, []):
                    per_round[s.round][row.inode] = row
                    if row.inode not in inode_order:
                        inode_order.append(row.inode)
            for inode in inode_order:
                first_row = per_round[_first_present(per_round, inode)][inode]
                rounds_rx: List[dict] = []
                for s in samples:
                    row = per_round[s.round].get(inode)
                    if row is None:
                        rounds_rx.append(
                            {
                                "round": s.round,
                                "rx_queue": None,
                                "status": "unknown",
                                "reason": "LISTEN socket absent in this round",
                                "source_pid": s.listen_source_pid,
                            }
                        )
                    else:
                        rounds_rx.append(
                            {
                                "round": s.round,
                                "rx_queue": row.rx_queue,
                                "status": "ok",
                                "reason": None,
                                "source_pid": s.listen_source_pid,
                            }
                        )
                sockets_report.append(
                    {
                        "endpoint": key,
                        "inode": inode,
                        "local_address": f"{first_row.local_ip}:{first_row.local_port}",
                        "rx_queue_by_round": rounds_rx,
                    }
                )
            # 三轮都没匹配到任何套接字：保留一条显式未知记录
            if not inode_order:
                sockets_report.append(
                    {
                        "endpoint": key,
                        "inode": None,
                        "local_address": None,
                        "rx_queue_by_round": [
                            {
                                "round": s.round,
                                "rx_queue": None,
                                "status": "unknown",
                                "reason": (
                                    s.listen_unknown_reason
                                    or "no LISTEN socket matched this endpoint"
                                ),
                                "source_pid": s.listen_source_pid,
                            }
                            for s in samples
                        ],
                    }
                )

        return {
            "status": "evaluated",
            "representative_pid": rep_pid,
            "backup_pid": backup_pid,
            "starting_namespace": {
                "inode": start_netns,
                "confirmed_by_pid": rep_pid,
                "comm": rep_comm,
            },
            "endpoints": [str(ep) for ep in endpoints],
            "interval_seconds": interval_seconds,
            "round_count": self.rounds,
            "rounds": rounds_out,
            "listen_overflows": overflow_report,
            "listen_sockets": sockets_report,
            "unknown_items": unknown_out,
        }

    @staticmethod
    def _round_to_dict(s: RoundSample) -> dict:
        return {
            "round": s.round,
            "representative": _attestation_dict(s.rep),
            "backup": _attestation_dict(s.backup),
            "sources": {
                "listen_overflows_pid": s.overflow_source_pid,
                "listen_tables_pid": s.listen_source_pid,
            },
            "matched_listen_endpoints": {
                ep: [row.inode for row in rows]
                for ep, rows in s.listen_rows.items()
            },
            "unknown_count": len(s.unknown_items),
        }


def _attestation_dict(a: PidAttestation) -> dict:
    return {
        "pid": a.pid if a.pid != -1 else None,
        "confirmed": a.confirmed,
        "netns_inode": a.netns_inode,
        "comm": a.comm,
        "starttime": a.starttime,
        "reason": a.reason,
    }


def _first_present(per_round: Dict[int, Dict[int, ListenRow]], inode: int) -> int:
    for rnd in sorted(per_round):
        if inode in per_round[rnd]:
            return rnd
    raise KeyError(inode)  # 理论不可达：inode 必然来自某一轮
