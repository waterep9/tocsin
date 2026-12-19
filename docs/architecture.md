# Tocsin 架构说明

> Tocsin（警钟）是一个面向值班与事故响应的告警收敛、轮值解析、策略升级与通知投递控制面。
> 本文说明分层边界、数据模型、关键流程、并发不变量与设计取舍；运行与 API 使用见根目录 [README.md](../README.md)。

## 1. 问题与边界

值班告警系统真正的难点不是"发一条消息"，而是以下几件事同时成立：

1. **告警风暴收敛**：同一故障反复上报不能生成几十个事件；不同事件之间又要靠 `event_id` 幂等与 `Idempotency-Key` 重放安全地区分。
2. **值班表随时间变化**：值班人按时区轮值（含夏令时 23h/25h 班次）、临时顶班覆盖、交接点精确定义；升级步骤执行时必须取"此刻"的值班人，而不是事件创建时的值班人。
3. **升级节奏可追溯且不被中途改坏**：策略会改版，但进行中的事件必须继续按触发时的策略走完；策略修订、事件执行游标与通知内容必须能对账。
4. **响应动作与后台推进的竞态**：值班人确认/解决事件的同时，后台 worker 可能正好到期要发下一轮通知；两者不能同时生效，也不能出现"已取消又被迟到写回覆盖"。
5. **外部通知的边界**：Webhook 可能超时、失败、重复、在途被确认；系统需要签名、白名单、租约、退避、死信与围栏写回。
6. **安全与审计**：所有写操作可追溯到主体；审计日志防篡改；API 按最小作用域签发并可吊销；每个 Key 独立限流。

Tocsin 的边界是**控制面**：它负责目录（人/值班表/策略/服务）、告警摄入、事件生命周期、升级推进、通知投递与审计，不负责指标采集、日志存储或聊天机器人 UI。控制面以单进程 + SQLite WAL 交付，但事务边界、围栏与状态机按可横向迁移到 PostgreSQL/消息队列的方式设计（见 §11）。

## 2. 分层架构

```mermaid
flowchart TB
    subgraph Clients["客户端"]
        Console["原生 JS 单页控制台<br/>static/index.html"]
        Curl["curl / 告警源 / 自动化脚本"]
        Prom["Prometheus 抓取器"]
    end

    subgraph API["接口层 src/tocsin/api.py"]
        MW["BodyLimitMiddleware<br/>Content-Length 早退 + 流式累计 413"]
        Auth["鉴权/作用域/每 Key 令牌桶<br/>require(...) 依赖"]
        Val["Pydantic 严格模型 + 路径/查询校验<br/>422 validation_error"]
        Err["TocsinError → JSON 错误映射<br/>429 附带 Retry-After"]
        Routes["REST 路由（26 个路径 / 35 个操作）<br/>/api/* + /metrics + /healthz + /"]
    end

    subgraph Domain["领域层 src/tocsin/service.py"]
        Catalog["目录编排<br/>users / policies / schedules / services / keys"]
        Ingest["告警摄入<br/>event_id 幂等 + 指纹合并 + 严重级别只升不降"]
        Lifecycle["事件生命周期<br/>ack / resolve / note + 围栏取消"]
        Escalate["升级推进<br/>到期任务扫描、策略快照驱动、多轮/耗尽"]
        Overview["总览 / 审计查询 / 指标渲染"]
    end

    subgraph Support["支撑模块"]
        Sched["schedules.py<br/>IANA 时区轮值 + 顶班覆盖 + 交接序列"]
        Notif["notifications.py<br/>HMAC 签名 + 白名单 + 租约投递 + 退避/死信/围栏"]
        Audit["audit.py<br/>追加式哈希链 sha256(prev|ts|actor|action|target|detail)"]
        Sec["security.py<br/>Key 摘要/作用域/Principal/TokenBucket"]
        Metrics["metrics.py<br/>线程安全计数器 + Prometheus 文本渲染"]
        Clk["clock.py<br/>Clock / ManualClock 可注入时钟"]
    end

    subgraph Storage["持久化与运行时"]
        DB["db.py<br/>SQLite WAL · 线程局部连接 · 进程 RLock + BEGIN IMMEDIATE"]
        Workers["后台线程（lifespan 管理）<br/>escalation worker + notification worker"]
    end

    Console --> Routes
    Curl --> Routes
    Prom --> Routes
    Routes --> MW --> Auth --> Val --> Err --> Catalog
    Routes --> Ingest --> Lifecycle --> Escalate --> Overview
    Catalog --> Sec
    Catalog --> Sched
    Lifecycle --> Audit
    Escalate --> Sched
    Escalate --> Audit
    Escalate --> Metrics
    Lifecycle --> Metrics
    Ingest --> Metrics
    Notif --> DB
    Escalate --> Notif
    Escalate --> DB
    Catalog --> DB
    Ingest --> DB
    Lifecycle --> DB
    Workers --> Escalate
    Workers --> Notif
    Sched --> DB
    Audit --> DB
    Overview --> DB
```

### 模块职责

| 模块 | 职责 | 关键不变量 |
| --- | --- | --- |
| `api.py` | HTTP 协议转换、PSA（鉴权/限流/作用域）、请求体上限、严格模型、异常→JSON、lifespan 管理两个后台 worker | 领域规则不写在路由里；CLI/测试/脚本可绕过 HTTP 复用同一 `Service` |
| `service.py` | 目录、告警摄入、事件状态机、升级推进、总览/审计/指标 | 每个写操作 = 一个 `db.write()` 事务，业务写入 + 时间线 + 审计 + 队列/通知同事务提交 |
| `schedules.py` | 轮值窗口计算、顶班覆盖优先级、交接序列抽取 | 全函数只依赖传入的 `at` 与 IANA `ZoneInfo`；边界判定为 `[start, end)` 半开区间 |
| `notifications.py` | Webhook URL 白名单、出站 HMAC 签名与验签、租约领取、投递状态机 | 领取时 `attempts+1` 并签发 `lease_token`；写回必须匹配 `status='sending' AND lease_token` |
| `audit.py` | 追加式审计哈希链与全链校验 | 哈希覆盖落库文本字段；任意行或前序哈希被改都会在首个断点被定位 |
| `security.py` | API Key 生成/解析/摘要校验、`Principal` 作用域判断、`RateLimiter` | 数据库不保存明文 secret；作用域 `* / ingest / read / respond / admin / audit / metrics` |
| `metrics.py` | 线程安全计数器累加、gauge/counter 文本渲染 | 计数器维度标签稳定；`/metrics` 在首个请求前即可输出合法文本 |
| `db.py` | SQLite 连接管理（线程局部）、WAL、schema 初始化、可嵌套写事务 | 进程内写操作通过 `RLock` 串行化，事务用 `BEGIN IMMEDIATE` 避免升级锁死锁 |
| `bootstrap.py` | 首次启动无任何 Key 时创建 `bootstrap-admin`（`*`）并写 0600 令牌文件 | 仅在 `api_keys` 为空时触发，重启不会轮换已有令牌 |
| `seed.py` / `cli.py` | 演示数据回放与命令行（serve/seed/trigger/oncall/verify） | seed 仅允许空库；全部通过公开领域方法写入，因此审计链完整 |

## 3. 数据模型

```mermaid
erDiagram
    users ||--o{ schedule_participants : "participates"
    schedules ||--o{ schedule_participants : "ordered"
    schedules ||--o{ schedule_overrides : "covered by"
    users ||--o{ schedule_overrides : "responder"
    policies ||--o{ services : "bound to"
    services ||--o{ incidents : "groups fingerprint"
    incidents ||--o{ alerts : "absorbed alerts"
    incidents ||--o{ incident_events : "timeline"
    incidents ||--o{ escalation_jobs : "pending/done/cancelled"
    incidents ||--o{ notifications : "escalation notices"
    escalation_jobs ||--o{ notifications : "produced by"
    users ||--o{ notifications : "responder"
    users ||--o{ api_keys : "optional binding"
    api_keys ||--o{ idempotency : "not FK, keyed by key"
```

主要表与约束（完整 DDL 见 `src/tocsin/db.py`）：

| 表 | 作用 | 关键列 / 约束 |
| --- | --- | --- |
| `users` | 值班人与响应人 | `email` 唯一；`timezone` 合法 IANA；`webhook_url` 可空；`active` 软停用 |
| `schedules` | 轮值表 | `rotation_kind` daily/weekly、`anchor_date`、`weekday`（仅 weekly）、`handoff_hour/minute`、`revision` |
| `schedule_participants` | 轮值顺序 | 主键 `(schedule_id, position)`，顺序即班次索引 |
| `schedule_overrides` | 临时顶班 | 半开区间 `[start_at, end_at)`；重叠时取 `max(created_at, id)` 生效 |
| `policies` | 升级策略 | `steps_json`（1..10 步）、`rounds`（1..5）、`revision` 每次修改递增 |
| `services` | 被监控服务 | 名称唯一；绑定 `policy_id` 与 `default_severity`；停用后拒绝摄入（409） |
| `incidents` | 事故/事件 | 状态 `triggered/acknowledged/resolved`；`policy_snapshot_json` 触发时钉住；升级游标 `escalation_round/escalation_step`；围栏 `escalation_epoch`；`escalation_state` running/exhausted/cancelled；`revision` 乐观递增 |
| `alerts` | 原始告警 | `event_id` 唯一（可空）；记录合并统计与 `labels_json` |
| `incident_events` | 不可变时间线 | `kind`（triggered/alert.attached/escalation.notified/escalation.unresolved/escalation.exhausted/incident.acknowledged/incident.resolved/note.added） |
| `escalation_jobs` | 升级步骤任务 | 唯一 `(incident_id, round, step, incident_epoch)`；状态 pending/done/cancelled；`due_at` 决定到期 |
| `notifications` | 每个升级步骤的通知记录 | 状态 pending/sending/delivered/dead/cancelled/recorded；`attempts`、`lease_token`、`lease_until`、`next_attempt_at`、`last_status_code`、`last_error` |
| `idempotency` | 告警摄入幂等结果 | 主键 `key`，保存 `body_sha256`、`status_code`、`response_json`；同键同体重放，同键异体 409 |
| `api_keys` | API Key | `prefix` 唯一、`digest=sha256(secret)`、`scopes_json`、`user_id` 可空、`active` |
| `audit_log` | 审计哈希链 | `prev_hash`、`hash`、`detail_json`；按 `id` 追加 |

> 命名细节：`incidents.escalation_round` / `escalation_step` 是**下一个待执行步骤的 0 基游标**（例如单步策略跑完第 1 轮后为 `round=1, step=0`）；`notifications.round/step` 与时间线文案是**从 1 开始的人类可读编号**。控制台展示时统一把游标 +1 显示为"第 X 轮 · 第 Y 步"（待执行），与已发通知的 1 基编号区分。

索引策略围绕热路径设计：`incidents(service_id, fingerprint, status)` 支撑指纹合并查询；`escalation_jobs(status, due_at)` 支撑到期扫描；`notifications(status, next_attempt_at)` 与 `notifications(status, lease_until)` 支撑租约候选查询；`alerts(event_id)` 唯一索引保证事件级幂等；`audit_log(id)` 自增顺序即链顺序。

## 4. 核心流程

### 4.1 告警摄入：三层幂等与指纹合并

```mermaid
sequenceDiagram
    participant C as 告警源
    participant A as POST /api/alerts
    participant S as Service.ingest_alert
    participant D as SQLite 写事务
    C->>A: JSON + 可选 Idempotency-Key
    A->>A: 严格模型校验（422）
    A->>S: ingest_alert(data, now, key)
    S->>D: BEGIN IMMEDIATE
    alt 有 Idempotency-Key 且已存在
        D-->>S: body_sha256 一致 → 返回缓存状态/响应（replayed=True，HTTP 头 Idempotent-Replay）
        D-->>S: body_sha256 不一致 → 409 idempotency_conflict
    else event_id 已存在
        D-->>S: 返回旧 incident 的 duplicate_event=True（HTTP 200）
    else 同服务同指纹存在未解决事件
        D-->>S: 追加 alert、alert_count+1、severity 只升不降、写 alert.attached 与审计（HTTP 200）
    else 无未解决事件
        D-->>S: 生成策略快照 + 创建 incident + alert + 首个 escalation_job(round=0,step=0,due=now) + incident.triggered + 审计（HTTP 201）
    end
    S-->>C: 状态码 + 响应 + replayed 标记
```

三层语义的优先级是：`Idempotency-Key`（请求级，缓存响应）→ `event_id`（事件级，避免同一条外部事件重复入库）→ `(service_id, fingerprint)` 未解决事件（业务级，收敛告警风暴）。同键同体重放与业务同事务落库，因此不会出现"业务成功但幂等键没写"的裂缝。

### 4.2 升级推进：到期任务 + 策略快照 + 下一任务同事务

- 事件创建时把 `policies` 当前内容完整复制进 `incidents.policy_snapshot_json`（`policy_id / name / revision / rounds / steps`）。之后策略再改版，只影响新事件。
- 后台 `escalation worker` 每 `TOCSIN_TICK_INTERVAL`（默认 0.1s）调用 `advance_escalations(now)`：先只在读连接上挑出 `status='pending' AND due_at<=now` 的候选任务 ID，再逐个进入独立写事务处理。
- 处理一个到期任务时在同一事务内校验围栏：事件仍为 `triggered`、`escalation_state='running'`、`incident_epoch == job.incident_epoch`、游标 `(round, step)` 与任务一致。不满足则把任务标 `cancelled` 并计 `stale_cancelled`（不产生任何副作用）。
- 解析目标：`user` 直接查人员并要求 `active`；`schedule` 用 `resolve_oncall(conn, schedule_id, now)` 取**当前时刻**的值班人（含顶班覆盖），再要求其 `active`。目标不可用时写 `escalation.unresolved`（带原因）并记审计，然后**继续推进**到下一步，不阻塞整条升级链。
- 目标可用时创建通知（无 webhook → `recorded`；有 webhook → `pending`）与 `escalation.notified` 时间线，随后把当前任务标 `done`。若 `next_round < rounds` 则创建下一步 `pending` 任务（`due_at = now + steps[step].wait_sec`），更新事件游标与 `next_escalation_at`；否则事件标 `escalation_state='exhausted'`、`next_escalation_at=NULL`，写 `escalation.exhausted`。
- 审计 `escalation.step` 与上述所有写入在同一事务提交。`limit` 限制单次推进任务数，保证一轮 tick 不会长时间独占写锁。

> 等待语义：每一步的 `wait_sec` 是"通知该步响应人之后，等待多久确认"的时长。因此最后一步的 `wait_sec` 实际不影响耗尽时间（通知后立刻判定无下一轮 → exhausted）；中间步骤的等待时长决定下一步的 `due_at`。

### 4.3 确认/解决与并发围栏

`ack_incident` / `resolve_incident` 的关键是条件更新与同事务取消：

1. 校验事件存在、响应人存在且 `active`；
2. 条件更新事件：`UPDATE incidents SET status=..., escalation_epoch=escalation_epoch+1, escalation_state=CASE WHEN running THEN 'cancelled' ELSE escalation_state END, next_escalation_at=NULL ... WHERE id=? AND status=?`，校验 `rowcount == 1`，否则抛 409（`already_acknowledged` / `ack_conflict` / `already_resolved` / `resolve_conflict`）；
3. 同一事务内把该事件仍 `pending` 的 `escalation_jobs` 标为 `cancelled`，把 `pending`/`sending` 的 `notifications` 标为 `cancelled` 并清空租约；
4. 写时间线、审计，返回被取消的任务/通知数量。

两种到达顺序都安全：
- **确认先到**：事件状态离开 `triggered`，`escalation_epoch+1`，待执行任务被取消。随后到期的 worker 扫不到任务；即使读到旧任务，校验 `status/epoch/cursor` 失败也会标 `stale_cancelled`。
- **worker 先到**：worker 已在自己事务中创建通知并把任务标 `done`、写下一任务。随后确认事务把事件标 `acknowledged`、取消下一任务与通知（若通知处于 `sending`，租约被清空，稍后投递写回会因 `lease_token` 不匹配记为 `lost`）。

若事件已 `exhausted`，确认/解决会保持 `escalation_state='exhausted'`（不改写为 `cancelled`），避免丢失"升级已走完"的历史事实。

### 4.4 通知投递：租约、退避、死信与迟到写回

```mermaid
stateDiagram-v2
    [*] --> recorded: 值班人无 webhook（仅留记录）
    [*] --> pending: 值班人有 webhook
    pending --> sending: worker 领取（attempts+1，签发 lease_token/lease_until）
    sending --> delivered: 2xx（清租约，记录 delivered_at / status_code）
    sending --> pending: 非 2xx/异常且 attempts < max_attempts<br/>next_attempt_at = now + backoff_base·2^(attempts-1)
    sending --> dead: 非 2xx/异常且 attempts >= max_attempts
    sending --> pending: 租约过期（lease_until <= now 可被其它 worker 重领）
    sending --> dead: 租约过期且 attempts 已耗尽
    sending --> sending: 领取时 lease_token 轮换，旧持有者写回失败记 lost
    pending --> cancelled: 事件确认/解决
    sending --> cancelled: 事件确认/解决（清租约）
```

- 领取与写回是**两个独立写事务**，HTTP 调用发生在事务之外，避免网络耗时占用写锁。领取事务内重新读取行并校验状态与到期时间，再更新 `status='sending'`、`attempts+1`、`lease_token=随机值`、`lease_until=now+lease_sec`。
- 写回事务校验 `status='sending' AND lease_token == 本次令牌`。若通知已被确认/解决取消、或租约过期被其它 worker 重领，则本次结果丢弃，计 `lost`，不覆盖当前状态。
- `default_sender` 使用 `httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False)`：不跟随重定向、不读取环境代理、限制超时；任何异常转成可重试失败。
- 请求头：`X-Tocsin-Signature: t=<unix>,v1=<hex>`，其中 `v1 = HMAC-SHA256(secret, "<t>." + body)`；另有 `X-Tocsin-Notification` 便于接收端去重。验签函数 `verify_webhook_signature` 支持 ±300s 时间窗。
- 出站 URL 仅允许 `http/https`、不允许内嵌用户名/密码、默认仅允许回环主机（`127.0.0.1` / `localhost` / `::1`），可用 `TOCSIN_WEBHOOK_ALLOW_HOSTS` 逗号扩展；否则 422。
- 记录指标 `tocsin_notification_delivery_total{result}`（delivered/retry/dead/lost/recorded）供告警与观测。

### 4.5 值班表解析与临时顶班

- `rotation_window(schedule, at)`：按 `schedule.timezone` 的 IANA 时区，把 `anchor_date` 的本地交接时刻作为锚点，`daily` 每 24 小时一个班次（跨夏令时实际为 23h 或 25h 的挂钟日），`weekly` 每 7 天一个班次；`weekly` 要求锚点日期的星期与 `weekday` 一致（API 422 拒绝不一致配置）。
- 班次索引：以锚点为 0，`floor((at - anchor)/period)` 取模参与人数；交接前 `at` 属于上一班（`at == 交接点` 属于新班）。交接点用 `ZoneInfo` 计算本地墙上时间，正确处理 DST 跳变（例如 `America/New_York` 2026-03-08 仅 23h、2026-11-01 25h）。
- 顶班覆盖：所有满足 `start_at <= at < end_at` 的 override 中取 `max(created_at, id)` 生效；`current.source` 标 `override` 或 `rotation`，并返回 `rotation_responder` 供对账。`upcoming` 把当前周期结束点与所有未来 override 起止点作为候选边界，按时间排序并仅在响应人变化时产出交接项，最多 `max_upcoming=10` 条、默认向前看 `horizon=90 天`。
- 升级中的 `schedule` 步骤每步实时解析，因此顶班安排在步骤执行时即时生效（测试与演练均覆盖）。

## 5. 事务与并发控制

- **连接模型**：`Database` 为每个线程缓存一个 `sqlite3.Connection`（`check_same_thread=False`），设置 `journal_mode=WAL`（仅初始化时一次）、`busy_timeout=10000`、`synchronous=NORMAL`、`foreign_keys=ON`。读操作直接使用线程局部连接；写操作必须经过 `with db.write() as conn`。
- **写串行化**：进程级 `RLock` + `BEGIN IMMEDIATE`；支持嵌套 `with db.write()` 合并为最外层一个事务。这避免了 SQLite 在"先读后写"时由共享锁升级为排他锁引发的死锁与忙等抖动，也让"业务写 + 审计 + 队列/通知 + 幂等键"天然原子。
- **关键围栏**：
  - 升级任务：`(incident_id, round, step, incident_epoch)` 唯一 + 事务内校验事件状态/epoch/游标；重复推进/陈旧任务只会 `skipped` 或 `cancelled`。
  - 事件状态：条件 `UPDATE ... WHERE status=...` 并校验 `rowcount`，确认/解决/重复确认/重复解决互斥。
  - 通知：领取时 `attempts+1` + 随机 `lease_token`；写回校验 `status='sending' AND lease_token=?`。
  - 审计链：追加写与业务写同事务，链不会出现空洞。
- **竞态验证**：pytest 中使用 `threading.Barrier` 对齐 8 线程并发确认（仅 1 成功）、并发推进同一步（仅 1 条通知）、并发领取同一通知（仅 1 次外发）、并发同 `Idempotency-Key` 摄入（仅 1 个事件、7 次重放）；演练脚本用真实回环 Webhook 在接收端处理期间触发确认，验证迟到写回记 `lost`。

## 6. 安全模型

- **API Key**：格式 `sk_<8位hex前缀>.<secret>`，数据库只保存 `prefix` 与 `sha256(secret)`；校验用 `hmac.compare_digest`。Key 可绑定 `user_id` 成为该值班人的"响应身份"。
- **作用域**：`*`、`ingest`、`read`、`respond`、`admin`、`audit`、`metrics`。`admin` 管目录与 Key；`respond` 仅能确认/解决/备注；`ingest` 仅告警摄入；`audit` 读取审计；`metrics` 抓取指标；多作用域按"任一命中"判断，`*` 通过全部。目录写接口（人员/策略/值班表/顶班/服务/Key）要求 `admin`（`*` 自动满足），确认/解决/备注要求 `respond`，告警摄入要求 `ingest`。
- **响应人绑定**：绑定 Key 调用 ack/resolve 时，请求体 `responder_id` 若出现必须等于绑定用户（否则 403 `responder_mismatch`）；未绑定 Key 必须在请求体提供 `responder_id`（否则 422 `responder_required`）。`notes` 以 Key 身份记录 actor。
- **限流**：每个 Key 独立令牌桶（容量 `TOCSIN_RATE_CAPACITY` 默认 1200，补充速率 `TOCSIN_RATE_REFILL` 默认 600/s），超限 429 + `Retry-After` 整数秒 + JSON `retry_after`。鉴权在路由依赖内完成，未认证请求不消耗业务配额。
- **请求体上限**：`BodyLimitMiddleware` 仅拦截 POST/PUT/PATCH；有 `Content-Length` 时超限立即 413；否则边读边累计，超过 `TOCSIN_MAX_BODY_BYTES`（默认 1MiB）拒绝，防止超大请求占满内存；GET 不拦截。
- **严格输入**：Pydantic `extra="forbid"` + `strict=True`，拒绝未知字段与隐式类型转换（如 `"300"` 不会变成 `300`）；路径/查询参数用 `Query(ge=..., le=...)`；领域层再做业务校验（名称长度、邮箱、时区、wait_sec 范围等），统一 422 结构化错误。
- **出站安全**：Webhook 协议/主机白名单、禁内嵌凭据、禁重定向、强制超时、禁环境代理，详见 §4.4。
- **审计哈希链**：`hash = sha256(prev_hash|ts|actor|action|target|detail_json)`，`ts` 固定 6 位小数、`detail_json` 规范化 JSON 落库；校验直接对落库文本重算，避免浮点与键序重建误差。`/api/audit/verify` 与 `tocsin verify` 返回 `{ok, checked, broken_at}`。
- **Secret 处理**：`seed` 输出的明文令牌只展示一次并写入 0600 权限文件（临时文件 + `os.replace`），数据库不落明文；`GET /api/keys` 不返回 token/digest。

## 7. 可观测性

- `/metrics`（需 `metrics` 作用域）输出 Prometheus 文本格式（`text/plain; version=0.0.4`）：
  - Gauge：`tocsin_incidents_open{severity}`、`tocsin_incidents_status{status}`、`tocsin_escalation_jobs_pending`、`tocsin_notifications{status}`、`tocsin_active_overrides`。
  - Counter：`tocsin_escalation_steps_total{result=notified|unresolved|stale_cancelled}`、`tocsin_notification_delivery_total{result=delivered|retry|dead|lost|recorded}`、`tocsin_worker_ticks_total{worker=escalation|notification}`、`tocsin_worker_errors_total{worker}`。
  - 计数器零值在应用启动时预注册，`/metrics` 在首个请求前也可被抓取。
- `/api/overview`（`read`）聚合事件/通知/任务/顶班计数与当前各值班表实时值班人，供控制台与巡检脚本使用。
- 后台 worker 捕获异常、记录 `tocsin_worker_errors_total` 并通过 logging 输出堆栈，线程不会因单次失败退出；lifespan 关闭时设置 stop event 并 join 线程。
- 事件时间线（`incident_events`）记录触发、合并、每一步升级通知/未解析、耗尽、确认、解决、备注，支持事后复盘；控制台事件详情直接展示。

## 8. 失败模式与处理矩阵

| 失败/边界场景 | 系统行为 |
| --- | --- |
| 重复告警（同指纹、未解决） | 合并到既有事件，`alert_count+1`，严重级别只升不降，写 `alert.attached`，不新建任务/通知 |
| 同 `event_id` 重复投递 | HTTP 200 + `duplicate_event=true`，不重复入库 |
| 同 `Idempotency-Key` 同体重放 | 返回首次缓存的状态/响应，HTTP 头 `Idempotent-Replay: true` |
| 同 `Idempotency-Key` 异体 | 409 `idempotency_conflict`，不执行任何业务写入 |
| 服务停用 / 不存在 | 停用 409 `service_disabled`；不存在 404 `service_not_found` |
| 策略引用的目标被删除/停用 | 该步记 `escalation.unresolved`（reason `target_not_found`/`responder_inactive`/`schedule_not_found` 等），流程继续 |
| worker 崩溃/重启 | 升级任务与通知状态都在 SQLite；租约过期后其它 worker 可重领通知；到期任务下次 tick 继续推进 |
| Webhook 5xx/超时/连接错误 | 退避 `backoff_base·2^(attempts-1)` 后重试；达到 `max_attempts` 进 `dead`，不再自动尝试 |
| 通知投递在途时事件被确认/解决 | 通知被取消并清租约；迟到写回校验失败记 `lost`，不覆盖 `cancelled` |
| 通知租约过期且尝试次数耗尽 | 下次领取时直接标 `dead`，`last_error` 保留或补 `delivery lease expired` |
| 审计任一行被改 | `verify` 在首个断点返回 `ok=false, broken_at=<id>`；API 仍可查询 |
| 请求体过大 / 限流 / 校验失败 | 413 `payload_too_large` / 429 `rate_limited`（带 `Retry-After`）/ 422 结构化 `details` |
| 吊销最后一个管理员 Key | 409 `last_admin_key`，防止控制面自锁 |

## 9. 设计取舍

1. **策略快照而非实时引用策略**：事件触发时把策略完整钉在 `incidents.policy_snapshot_json`，代价是存储冗余，收益是进行中的升级行为确定、可审计、策略改版不影响在途事故。策略修订号仍保留用于对账。
2. **通知与升级同库同事务，但 HTTP 外发在事务外**：避免网络 I/O 占写锁；代价是投递至少一次（可能重复外发），所以引入 `X-Tocsin-Notification` 幂等标识与 HMAC 签名；通知状态机保证"取消/丢失"不会被迟到结果覆盖。
3. **轮询 worker 而非外部消息队列**：默认 0.1s/0.15s 间隔，SQLite 索引扫描 `(status, due_at)` 成本低，部署零依赖；缺点是单进程吞吐上限与秒级精度。需要多实例时可将 worker 拆为独立进程并以行级租约/`FOR UPDATE SKIP LOCKED` 竞争。
4. **SQLite + 进程写锁**：单机单进程下实现简单、事务语义完整、测试可复现；写操作串行化是吞吐上限（基准 ~500–650 req/s 级），但一致性/围栏逻辑直接映射到 PostgreSQL 事务即可迁移。
5. **回环白名单默认值**：默认仅允许回环 Webhook，避免 SSRF；接入真实通知渠道需显式配置 `TOCSIN_WEBHOOK_ALLOW_HOSTS`，并建议在出站代理层做二次限制。
6. **值班表轮值规则保守**：仅支持每日/每周固定本地交接时刻与顺序轮转、临时顶班；不支持任意 cron/交换班/节假日表，保持解析函数纯函数、可测试、可解释。交接序列最多向前看 90 天，避免超长循环计算。
7. **耗尽后确认保持 `exhausted`**：`escalation_state` 描述升级引擎是否走完，不随人工确认改写；事件自身 `status` 独立描述处理进度，便于区分"已确认但已无人可升级"与"已确认并取消后续升级"。

## 10. 目录结构

```
tocsin/
├── src/tocsin/
│   ├── api.py            # FastAPI 应用工厂、鉴权/限流/体积限制/异常映射/后台线程
│   ├── service.py        # 领域服务：目录、摄入、事件生命周期、升级推进、总览、审计、指标
│   ├── schedules.py      # 时区轮值与顶班解析
│   ├── notifications.py  # 白名单、签名、租约投递、退避/死信/围栏
│   ├── audit.py          # 追加式审计哈希链
│   ├── security.py       # API Key 摘要、Principal、令牌桶
│   ├── metrics.py        # 指标容器与 Prometheus 渲染
│   ├── db.py             # SQLite 连接、WAL、schema、可嵌套写事务
│   ├── config.py         # Settings（环境变量）
│   ├── clock.py          # Clock / ManualClock
│   ├── errors.py         # 领域异常与 HTTP 状态码
│   ├── ids.py            # ID 生成与规范 JSON
│   ├── bootstrap.py      # 启动引导管理员 Key
│   ├── seed.py           # 演示数据（事故时间线回放）
│   ├── cli.py            # serve / seed / trigger / oncall / verify
│   └── static/index.html # 原生 JS 单页控制台（无构建）
├── tests/                # 91 个 pytest 用例（单元 + HTTP 集成 + 并发 + CLI）
├── scripts/scenarios.py  # 71 项端到端场景演练（真实回环 Webhook）
├── scripts/bench.py      # HTTP 基准压测（read/ingest/cycle）
├── docs/                 # 架构说明与控制台截图
├── Dockerfile / docker-compose.yml / Makefile
├── pyproject.toml / README.md
```

## 11. 扩展路线

- **存储迁移**：将 `db.write()` 与 SQL 访问替换为 PostgreSQL 事务；`escalation_jobs` 用 `SELECT ... FOR UPDATE SKIP LOCKED` 支持多 worker；`notifications` 租约语义可直接映射为行锁/条件更新。
- **独立 worker 进程**：把升级推进与通知投递拆出 API 进程，通过行级租约或队列竞争，实现 API 横向扩展。
- **通知渠道插件化**：目前仅 HTTP Webhook；可在 `deliver_due` 前增加渠道适配层（邮件/IM/短信），复用签名、退避、死信与围栏。
- **值班表增强**：班次交换、节假日日历、多级值班表回退（主值班表无人时回退到备份表）；保持 `resolve_oncall` 纯函数与快照契约即可。
- **事件合并与抑制**：按服务依赖拓扑把下游告警抑制到根因事件；当前仅按 `(service_id, fingerprint)` 收敛。
- **控制台增强**：策略可视化编辑、事件合并历史图、值班表拖拽排班（当前控制台覆盖总览/事件/值班表/策略/服务/审计六个面板）。

## 12. 验证矩阵（2026-12-19 本地实测）

| 验证 | 命令 | 结果 |
| --- | --- | --- |
| 单元/集成/并发/CLI | `.venv/Scripts/python.exe -m pytest tests -o addopts='' -q` | **91 passed**（1 条第三方 TestClient httpx 弃用告警） |
| 静态检查 | `.venv/Scripts/python.exe -m pyflakes src/tocsin tests scripts` | 无输出（通过） |
| 端到端场景 | `.venv/Scripts/python.exe scripts/scenarios.py` | **71/71 通过**（真实回环 Webhook、HMAC 验签、退避/死信/在途确认 lost 围栏、陈旧任务取消、审计篡改定位） |
| 基准压测 | `scripts/bench.py --concurrency 1,4,8`（Windows 单进程，服务开启 worker，限流阈值调高） | read 518/582/477 req/s；ingest 446/637/591 req/s；cycle 369/462/634 req/s（约 123/154/211 闭环/s），全部 0 个 5xx/异常 |
| 打包校验 | `pip install --no-build-isolation --no-deps --target <dir> .` | `tocsin/static/index.html` 随包安装，非可编辑安装可用 |
| Compose 结构 | 临时 PyYAML 载入 `docker-compose.yml` | 结构校验通过（本机未安装 Docker，容器未实机运行） |
