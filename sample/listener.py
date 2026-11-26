"""监听队列样例进程：只 listen() 不 accept()，用于溢出诊断演示。

行为
----
- 在 127.0.0.1 的指定端口建立 ``SOCK_STREAM`` 监听套接字，backlog 可调；
- 可选地先 fork 出一个同网络命名空间的备用进程（什么都不做，仅存活），
  供诊断 API 在代表 PID 读数失败时补采；
- 可选地制造 ``fill_connections`` 条已完成三次握手但永不 accept 的连接：
  子进程持有连接端 FD 安静退出后，连接由 init 接管并保持，监听队列 rx_queue
  随之抬高，便于在 /proc/net/tcp 中观察排队数；
- 父进程阻塞等待 SIGTERM/SIGINT，收到即退出并清理监听套接字。

状态以 JSON 文件原子写回 sample_app 约定的路径。
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import tempfile
import time


def write_status(path: str, payload: dict) -> None:
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".status-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.rename(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _sleep_forever() -> None:
    while True:
        time.sleep(3600)


def run(args: argparse.Namespace) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", args.port))
    listener.listen(args.backlog)
    # 不 accept：挂起连接留在监听队列里，rx_queue 即可被 /proc 观察
    listener.setblocking(False)

    rep_pid = os.getpid()
    backup_pid: int | None = None
    if args.with_backup:
        child = os.fork()
        if child == 0:
            # 备用进程：与父进程同网络命名空间，仅保持存活
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            _sleep_forever()
        backup_pid = child

    fill_pids: list[int] = []
    for _ in range(args.fill_connections):
        filler = os.fork()
        if filler == 0:
            # 子进程连自己的监听端口，连上后退出：
            # 连接端 FD 被 init 接管保持打开，已建连接滞留监听队列。
            # 注意：子进程不得写 status 文件，否则会覆盖父进程的最终状态。
            try:
                sock = socket.create_connection(
                    ("127.0.0.1", args.port), timeout=10
                )
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                time.sleep(2)
                sock.close()
            except OSError:
                pass
            os._exit(0)
        fill_pids.append(filler)

    write_status(
        args.status_file,
        {
            "mode": "listen-queue",
            "representative_pid": rep_pid,
            "backup_pid": backup_pid,
            "listen_port": args.port,
            "backlog": args.backlog,
            "fill_connections": args.fill_connections,
            "filler_pids": fill_pids,
            "endpoints": [f"127.0.0.1:{args.port}"],
        },
    )

    def _term(signum, frame):  # noqa: ARG001
        sys.exit(0)

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    _sleep_forever()
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--backlog", type=int, default=8)
    parser.add_argument("--fill-connections", type=int, default=0)
    parser.add_argument("--with-backup", action="store_true")
    parser.add_argument("--status-file", required=True)
    return parser.parse_args()


if __name__ == "__main__":
    sys.exit(run(parse_args()))
