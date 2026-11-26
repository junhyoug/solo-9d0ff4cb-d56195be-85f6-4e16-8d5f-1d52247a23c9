"""巡检 API 服务。

端点
----
- GET  /health                       存活检查（巡检期间也能响应）
- POST /api/v1/inspect               提交 PID 列表与采样间隔，执行两轮 CLOSE_WAIT 巡检
- POST /api/v1/listen-queue/diagnose 监听队列溢出只读诊断：三轮采 ListenOverflows 与 LISTEN rx_queue
- POST /demo/run-shared-close-wait   一键演示：多个 PID 持有同一 CLOSE_WAIT 连接
- POST /demo/run-exit-during-inspection 一键演示：巡检途中进程退出
- POST /demo/run-listen-queue-diag   一键演示：对本地监听样例做溢出诊断
- GET  /demo/status / DELETE /demo/cleanup  演示场景管理（转发到 sample 服务）

巡检是同步 /proc IO，放在线程池执行，事件循环不被阻塞，
巡检期间服务照常接入其他请求（见 tests/test_api.py 的并发用例）。
"""

from __future__ import annotations

import asyncio
import os
from typing import List, Optional

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from .inspector import ProcInspector
from .listen_diag import ListenDiagError, ListenQueueDiagnoser, parse_endpoint

SAMPLE_BASE_URL = os.environ.get("SAMPLE_BASE_URL", "http://sample:8001")
PROC_ROOT = os.environ.get("PROC_ROOT", "/proc")

app = FastAPI(
    title="连接巡检 API",
    description=(
        "两类只读 /proc 巡检：\n"
        "1. 提交 PID 列表与采样间隔，采两轮 IPv4 TCP 状态与套接字归属，"
        "输出两轮均为 CLOSE_WAIT 的连接，以及第二轮仍持有它的 PID/FD。\n"
        "2. 提交代表 PID、同网络命名空间备用 PID、IPv4 端点与采样间隔，"
        "采三轮监听队列数据（TcpExt.ListenOverflows 与 LISTEN 套接字 rx_queue），"
        "报告命名空间级溢出增量与各套接字逐轮排队数。\n"
        "中途退出或 PID 换代的进程列入 unconfirmable/未知项，不做推断。"
    ),
    version="1.1.0",
)


class InspectRequest(BaseModel):
    pids: List[int] = Field(
        ...,
        min_length=1,
        max_length=128,
        description="受查 PID 列表（自动去重，保持给定顺序）",
    )
    interval_seconds: float = Field(
        1.0, ge=0.0, le=60.0, description="两轮采样之间的间隔秒数"
    )


@app.get("/health", tags=["ops"])
def health() -> dict:
    return {"status": "ok", "proc_root": PROC_ROOT}


@app.post("/api/v1/inspect", tags=["inspect"])
async def inspect(req: InspectRequest) -> dict:
    for pid in req.pids:
        if pid <= 0:
            raise HTTPException(status_code=422, detail=f"invalid pid: {pid}")
    inspector = ProcInspector(proc_root=PROC_ROOT)
    result = await run_in_threadpool(
        inspector.inspect, req.pids, req.interval_seconds
    )
    return result.to_dict()


class ListenQueueRequest(BaseModel):
    representative_pid: int = Field(
        ..., description="代表 PID：起始网络命名空间由它的 /proc/<pid>/ns/net 确认"
    )
    backup_pid: Optional[int] = Field(
        None,
        description=(
            "同网络命名空间的备用 PID；代表 PID 某轮有读数项无法确认时，"
            "仅当备用 PID 仍属起始命名空间才用于补采"
        ),
    )
    endpoints: List[str] = Field(
        ...,
        min_length=1,
        max_length=32,
        description="要查的 IPv4 监听端点，形如 '10.0.0.1:8080'；'0.0.0.0:port' 表示通配监听",
    )
    interval_seconds: float = Field(
        1.0, ge=0.0, le=60.0, description="三轮采样之间的间隔秒数"
    )


@app.post("/api/v1/listen-queue/diagnose", tags=["listen-queue"])
async def diagnose_listen_queue(req: ListenQueueRequest) -> dict:
    """只读诊断监听队列是否溢出（三轮采样）。

    - 起始命名空间由代表 PID 确认，确认不了直接 409（无法评估），不产出读数；
    - 每轮代表 PID 缺项时由仍属起始命名空间的备用 PID 补采；
    - 只采用来源确认的读数，缺项单独标 unknown；
    - ListenOverflows 增量仅在相邻两轮都有效且未倒退时计算。
    """
    if req.representative_pid <= 0:
        raise HTTPException(
            status_code=422,
            detail=f"invalid representative_pid: {req.representative_pid}",
        )
    if req.backup_pid is not None and req.backup_pid <= 0:
        raise HTTPException(
            status_code=422, detail=f"invalid backup_pid: {req.backup_pid}"
        )
    if req.backup_pid == req.representative_pid:
        raise HTTPException(
            status_code=422,
            detail="backup_pid must differ from representative_pid",
        )
    try:
        parsed_endpoints = [parse_endpoint(text) for text in req.endpoints]
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    diagnoser = ListenQueueDiagnoser(proc_root=PROC_ROOT)
    try:
        return await run_in_threadpool(
            diagnoser.diagnose,
            req.representative_pid,
            req.backup_pid,
            parsed_endpoints,
            req.interval_seconds,
        )
    except ListenDiagError as exc:
        # 起始命名空间无法确认 -> 无法评估，明确告知调用方而非给出伪读数
        raise HTTPException(
            status_code=409,
            detail={
                "status": "not_evaluable",
                "representative_pid": req.representative_pid,
                "reason": str(exc),
            },
        ) from exc


# --------------------------------------------------------------------------- #
# 演示编排：转发给 sample 容器里的场景服务，并在本服务内驱动完整巡检流程
# --------------------------------------------------------------------------- #
def _sample_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=SAMPLE_BASE_URL, timeout=30.0)


class SharedDemoRequest(BaseModel):
    interval_seconds: float = Field(1.0, ge=0.0, le=60.0)
    children: int = Field(1, ge=0, le=4, description="共享连接的 fork 子进程数（不含父进程）")


class ExitDemoRequest(BaseModel):
    interval_seconds: float = Field(3.0, ge=1.0, le=30.0)
    children: int = Field(1, ge=0, le=4, description="兼容字段，退出场景不使用")


class ListenQueueDemoRequest(BaseModel):
    interval_seconds: float = Field(1.0, ge=0.0, le=30.0)
    backlog: int = Field(8, ge=1, le=128, description="监听样例的 listen() backlog")
    fill_connections: int = Field(
        0, ge=0, le=256,
        description="制造但不 accept 的连接数，用于抬高监听队列 rx_queue",
    )


@app.post("/demo/run-shared-close-wait", tags=["demo"])
async def demo_shared_close_wait(req: SharedDemoRequest) -> dict:
    """一键：在 sample 中制造被多个 PID 同时持有的 CLOSE_WAIT 连接，再巡检。

    holder 父进程建立连接后 fork，子进程继承同一个 socket FD，
    因此同一连接（同一 inode）会出现在多个 PID 的 FD 列表里。
    """
    async with _sample_client() as client:
        setup = await client.post(
            "/scenarios/shared-close-wait",
            params={"children": req.children, "duration": 120},
        )
        setup.raise_for_status()
        scenario = setup.json()

    inspector = ProcInspector(proc_root=PROC_ROOT)
    result = await run_in_threadpool(
        inspector.inspect, scenario["pids"], req.interval_seconds
    )
    return {"scenario": scenario, "inspection": result.to_dict()}


@app.post("/demo/run-exit-during-inspection", tags=["demo"])
async def demo_exit_during_inspection(req: ExitDemoRequest) -> dict:
    """一键：巡检途中一个持有 CLOSE_WAIT 的进程退出。

    sample 侧的待退进程阻塞等待 release 信号；本服务在两轮采样之间
    （间隔过半时）发信号让它退出，第二轮采样即发现它消失，
    进入 unconfirmable_pids，其余 PID 照常出报告。
    """
    interval = req.interval_seconds
    async with _sample_client() as client:
        setup = await client.post(
            "/scenarios/exit-during-inspection/setup"
        )
        setup.raise_for_status()
        scenario = setup.json()

        async def release_at_half_time() -> None:
            await asyncio.sleep(interval / 2.0)
            try:
                await client.post(
                    "/scenarios/exit-during-inspection/release"
                )
            except httpx.HTTPError:
                pass

        release_task = asyncio.create_task(release_at_half_time())
        try:
            inspector = ProcInspector(proc_root=PROC_ROOT)
            result = await run_in_threadpool(
                inspector.inspect, scenario["pids"], interval
            )
        finally:
            release_task.cancel()
        return {"scenario": scenario, "inspection": result.to_dict()}


@app.post("/demo/run-listen-queue-diag", tags=["demo"])
async def demo_listen_queue(req: ListenQueueDemoRequest) -> dict:
    """一键：在 sample 中拉起本地监听样例，再对它做三轮监听队列诊断。

    sample 侧启动一个只 ``listen()`` 不 ``accept()`` 的样例进程，可按参数
    制造若干挂起连接以抬高 rx_queue；返回场景信息（代表/备用 PID、端点）
    与完整诊断报告。诊断全程只读，不操作样例进程的任何 FD。
    """
    async with _sample_client() as client:
        setup = await client.post(
            "/scenarios/listen-queue/setup",
            params={
                "backlog": req.backlog,
                "fill_connections": req.fill_connections,
            },
        )
        setup.raise_for_status()
        scenario = setup.json()

    try:
        endpoints = [parse_endpoint(text) for text in scenario["endpoints"]]
    except (KeyError, ValueError) as exc:
        raise HTTPException(502, f"sample returned invalid endpoints: {exc}") from exc

    diagnoser = ListenQueueDiagnoser(proc_root=PROC_ROOT)
    try:
        diagnosis = await run_in_threadpool(
            diagnoser.diagnose,
            scenario["representative_pid"],
            scenario.get("backup_pid"),
            endpoints,
            req.interval_seconds,
        )
    except ListenDiagError as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "status": "not_evaluable",
                "scenario": scenario,
                "reason": str(exc),
            },
        ) from exc
    return {"scenario": scenario, "diagnosis": diagnosis}


@app.get("/demo/status", tags=["demo"])
async def demo_status() -> dict:
    async with _sample_client() as client:
        resp = await client.get("/scenarios/status")
        resp.raise_for_status()
        return resp.json()


@app.delete("/demo/cleanup", tags=["demo"])
async def demo_cleanup() -> dict:
    async with _sample_client() as client:
        resp = await client.delete("/scenarios")
        resp.raise_for_status()
        return resp.json()
