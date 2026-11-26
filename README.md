# CLOSE_WAIT 连接巡检 / 监听队列溢出诊断服务

值班场景有两类：

1. **TCP 连接迟迟不释放**，需要确认哪些进程还持有处于 CLOSE_WAIT 的套接字；
2. **新连接迟迟进不来**，需要确认监听队列（accept backlog）是否溢出。

本服务提供 FastAPI 只读巡检接口：

- 连接巡检：输入一组 PID 和采样间隔，从 Linux `/proc` 采**两轮** IPv4 TCP 状态与
  套接字归属，输出仍被持有的 CLOSE_WAIT 连接及对应 PID/FD。
- 监听诊断：输入代表 PID、同网络命名空间备用 PID、要查的 IPv4 端点和采样间隔，
  连采**三轮** `TcpExt.ListenOverflows` 与各 LISTEN 套接字的 `rx_queue`，
  按命名空间报告溢出增量、按轮报告各监听套接字排队数。

## 工作原理

每个 PID 每轮采样读取三类 procfs 信息（全程只读，不发信号、不操作 FD，对业务零干扰）：

| 路径 | 用途 |
| --- | --- |
| `/proc/<pid>/stat` | 取 `starttime`（第 22 字段）+ `comm`，用于识别 PID 换代 |
| `/proc/<pid>/net/tcp` | 该进程网络命名空间下的 IPv4 TCP 表（连接四元组、状态码、socket inode） |
| `/proc/<pid>/fd/*` | 符号链接 `socket:[inode]`，建立 socket inode → FD 列表的归属 |

判定规则：

1. **两轮均为 CLOSE_WAIT 的同一连接才输出，且只列一次**（按四元组匹配，比对两轮 inode）。
2. 持有者只列**第二轮确认仍存活且未换代**的受查 PID，并给出其持有的 FD。
3. PID 换代（同 PID 但 `starttime` 变化）或进程中途退出 → 进入 `unconfirmable_pids`，
   其余 PID 照常采样、照常出报告。
4. 巡检在线程池中执行，不阻塞事件循环，**巡检期间服务照常接入**（见并发测试）。

## 目录结构

```
app/                 巡检 API（FastAPI）
  inspector.py       /proc 解析与两轮 CLOSE_WAIT 采样核心逻辑（可注入 proc_root 便于测试）
  listen_diag.py     /proc 解析与三轮监听队列诊断（命名空间确认、备用接替、unknown/增量规则）
  main.py            HTTP 端点 + 演示场景编排
sample/              本地样例：可复现 CLOSE_WAIT 与监听队列积压的场景服务
  sample_app.py      场景控制（拉起/释放 holder、监听样例进程）
  holder.py          持有连接的样例进程（fork 共享 / 等待信号退出）
  listener.py        只 listen 不 accept 的监听样例（含同 netns 备用进程、可制造挂起连接）
  closer.py          接受连接后立即关闭，使对端进入 CLOSE_WAIT
tests/               单元/API/真实 /proc/真实服务 e2e 测试（假 procfs 注入，无需 root）
docker-compose.yml   两容器编排（api 共享 sample 的 PID 命名空间）
```

## 用 Docker Compose 启动

```bash
docker compose up --build
```

- 巡检 API：http://localhost:8000 ，交互式文档：http://localhost:8000/docs
- 样例场景服务：http://localhost:8001

> 关键配置：compose 中 `api` 服务使用 `pid: service:sample` 与 sample 共享 PID
> 命名空间，否则跨容器看不到 holder 进程的 `/proc/<pid>`。

## 在 /docs 试跑两个场景

### 场景一：共享连接进入 CLOSE_WAIT

`POST /demo/run-shared-close-wait`，请求体：

```json
{ "interval_seconds": 1, "children": 2 }
```

holder 父进程建连后 fork 出 2 个子进程，父子共 3 个 PID 持有**同一个 socket
（同一 inode）**；closer 主动断开后该连接在所有 holder 上进入 CLOSE_WAIT。
返回中该连接只出现一次，`holders_round2` 列出全部 3 个 PID 及各自 FD。

### 场景二：巡检中进程退出

`POST /demo/run-exit-during-inspection`，请求体：

```json
{ "interval_seconds": 2 }
```

服务在两轮采样间隔过半时通知 holder 退出；第二轮采样发现进程消失，该 PID 进入
`unconfirmable_pids`（含原因与第一轮身份信息），`rounds[1].failed_pids` 同步记录。

### 直接巡检任意 PID

`POST /api/v1/inspect`：

```json
{ "pids": [1234, 5678], "interval_seconds": 2 }
```

返回结构：

```json
{
  "pids": [1234, 5678],
  "interval_seconds": 2.0,
  "rounds": [ {"round": 1, "sampled_pids": [...], "failed_pids": [...], "...": "..." } ],
  "close_wait_connections": [
    {
      "connection": {"local": "10.0.0.2:40000", "remote": "10.0.0.1:9000",
                     "state": "CLOSE_WAIT", "inode": 89665175},
      "round1_inode": 89665175,
      "round2_inode": 89665175,
      "inode_stable": true,
      "holders_round2": [ {"pid": 1234, "comm": "holder", "fds": [3]} ]
    }
  ],
  "unconfirmable_pids": [
    {"pid": 5678, "reason": "process exited between the two rounds",
     "round1": {"pid": 5678, "comm": "python", "starttime": 1365, "error": null},
     "round2": null}
  ]
}
```

清理演示进程：`DELETE /demo/cleanup`。

## 监听队列溢出诊断（三轮只读采样）

新连接进不来时，需要回答两个问题：监听队列里积压了多少连接（`rx_queue`），
以及采样窗口内累计发生了多少次队列溢出（`TcpExt.ListenOverflows` 的增量）。

### 数据来源（全程只读，不发信号、不操作 FD）

| 路径 | 用途 |
| --- | --- |
| `/proc/<pid>/ns/net` | 网络命名空间 inode，确认读数来源命名空间、识别 PID 是否漂到别的 netns |
| `/proc/<pid>/stat` | `starttime` + `comm`，识别 PID 换代 |
| `/proc/<pid>/net/netstat` | TcpExt 段的 `ListenOverflows`（**命名空间级**累计计数） |
| `/proc/<pid>/net/tcp` | LISTEN 行的 `rx_queue`：accept 队列当前积压的已建连接数 |

> 关于 `/proc/net/tcp` 的 `tx_queue:rx_queue` 字段：LISTEN 状态下**冒号后的
> `rx_queue` 才是当前排队长度**；此时 `tx_queue` 为 0，并不代表 `listen()` 的
> backlog 上限，本服务不会把它当队列容量展示。

### 命名空间确认与采样接替规则

1. **起始命名空间由代表 PID 确认**：读不到 `/proc/<rep>/ns/net`（进程不存在、
   无权限、链接异常）时直接返回 `409 not_evaluable`，不产出任何读数。
2. 每轮先确认代表 PID：存活、`starttime` 未变、仍在起始命名空间。
   代表 PID 任一读数项无法确认时，该轮从**仍属起始命名空间的备用 PID** 补采；
   备用 PID 漂到别的命名空间、换代或消失时同样不可采用。
3. **只采用来源确认的读数**，缺项单独标 `unknown`，不推断、不用旧值顶替。
4. `ListenOverflows` 增量只在相邻两轮计数都有效且未倒退（v2 ≥ v1）时计算，
   其余区间（任一轮未知、计数器倒退）一律报 `unknown`。增量按命名空间报告。
5. 各监听套接字的排队数按轮列出；某轮套接字消失同样标 `unknown`。

### 直接对任意 PID 发起诊断

`POST /api/v1/listen-queue/diagnose`，请求体：

```json
{
  "representative_pid": 1234,
  "backup_pid": 1235,
  "endpoints": ["10.0.0.1:8080", "0.0.0.0:9000"],
  "interval_seconds": 1
}
```

- `endpoints` 为要查的 IPv4 监听端点；`0.0.0.0:port` 形式可匹配通配监听。
- `backup_pid` 可省略；与代表 PID 相同会被 422 拒绝。
- 采样固定三轮，`interval_seconds` 是相邻两轮之间的间隔（三轮睡两次）。

返回结构（节选）：

```json
{
  "status": "evaluated",
  "representative_pid": 1234,
  "backup_pid": 1235,
  "starting_namespace": {"inode": 4026533285, "confirmed_by_pid": 1234, "comm": "listener"},
  "round_count": 3,
  "rounds": [
    {
      "round": 1,
      "representative": {"pid": 1234, "confirmed": true, "netns_inode": 4026533285, "...": "..."},
      "backup": {"pid": 1235, "confirmed": true, "...": "..."},
      "sources": {"listen_overflows_pid": 1234, "listen_tables_pid": 1234},
      "unknown_count": 0
    }
  ],
  "listen_overflows": {
    "namespace_inode": 4026533285,
    "counter": "TcpExt.ListenOverflows",
    "round_values": [
      {"round": 1, "value": 174, "source_pid": 1234, "status": "ok", "unknown_reason": null}
    ],
    "intervals": [
      {"from_round": 1, "to_round": 2, "namespace_inode": 4026533285,
       "status": "ok", "delta": 131, "reason": null},
      {"from_round": 2, "to_round": 3, "namespace_inode": 4026533285,
       "status": "unknown", "delta": null, "reason": "missing counter: round 2=unknown, ..."}
    ]
  },
  "listen_sockets": [
    {
      "endpoint": "10.0.0.1:8080",
      "inode": 93076912,
      "local_address": "10.0.0.1:8080",
      "rx_queue_by_round": [
        {"round": 1, "rx_queue": 5, "status": "ok", "reason": null, "source_pid": 1234},
        {"round": 2, "rx_queue": null, "status": "unknown",
         "reason": "LISTEN socket absent in this round", "source_pid": 1235}
      ]
    }
  ],
  "unknown_items": [{"round": 2, "metric": "listen_rx_queue", "endpoint": "10.0.0.1:8080", "...": "..."}]
}
```

### 一键演示：本地监听样例

`POST /demo/run-listen-queue-diag`：

```json
{ "interval_seconds": 1, "backlog": 32, "fill_connections": 5 }
```

sample 侧拉起一个**只 `listen()` 不 `accept()`** 的样例进程（`sample/listener.py`），
并 fork 一个同网络命名空间的备用进程；`fill_connections` 条已完成握手但永不被
accept 的连接会让 `rx_queue` 抬高。返回中含场景信息（代表/备用 PID、端点）与
完整三轮诊断报告。把 `backlog` 调到 1、`fill_connections` 调大即可真实触发
`ListenOverflows` 增长并观察到正的溢出增量。

## 不用 Docker 的本地运行方式

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
# 终端 1：样例场景服务
SAMPLE_STATE_DIR=/tmp/sample-state \
  python -m uvicorn sample_app:app --app-dir sample --port 8001
# 终端 2：巡检 API（同机即同 PID 命名空间，无需 pid 共享）
SAMPLE_BASE_URL=http://127.0.0.1:8001 \
  python -m uvicorn app.main:app --port 8000
```

## 测试

```bash
pip install -r requirements.txt pytest
pytest                      # 全部测试（含真实进程 e2e，约 10s）
pytest -m "not live"        # 跳过需要拉起 uvicorn 的 e2e
```

## 边界与限制

- 仅采集 **IPv4**（`/proc/<pid>/net/tcp`）；IPv6 的 `tcp6` 不在范围内。
- 连接身份按四元组匹配，并额外比对两轮 socket inode（`inode_stable`）。
- 受查 PID 不属于当前用户且无权读其 `/proc/<pid>/fd` 时，该 PID 计入
  `unconfirmable_pids`，不影响其他 PID；容器内默认以 root 运行可规避。
- 采样间隔内恰好完成关闭并被新连接复用四元组的极端情况，靠两轮 inode 比对兜底识别。
- 监听诊断固定三轮；`ListenOverflows` 是命名空间级累计计数，增量只在相邻两轮
  都有效且未倒退时给出，否则该区间显式报 `unknown`，绝不猜测。
- LISTEN 行的 `tx_queue` 在该状态下为 0、不是 backlog 上限；服务只报告真实反映
  积压的 `rx_queue`，不展示会误导的"队列容量"。
- 起始命名空间无法经代表 PID 确认时直接 `409 not_evaluable`，不会用备用 PID
  反推命名空间（备用 PID 只能在起始命名空间已确认后用于补采）。
