# Tocsin — 值班告警与事件升级平台

> **Tocsin**（警钟）：把"告警风暴收敛、时区轮值、策略化多轮升级、通知投递围栏、并发确认互斥、审计可追溯"放进一个可运行的控制面。  
> 技术栈：Python 3.10+ · FastAPI · SQLite（WAL）· httpx · 原生 JS 单页控制台（无前端构建）。

---

## 1. 解决什么问题

值班响应的真实难点往往不是"发通知"，而是下面这些同时成立：

- **告警风暴**：同一故障反复上报不能生成几十个事故；但不同来源的重复请求又要安全重放。
- **值班表会变**：值班人按 IANA 时区轮值（夏令时会出现 23h/25h 的班次），临时顶班会覆盖轮值，升级步骤到期时必须取"此刻"的值班人。
- **策略会改版**：进行中的事故必须按触发时的策略走完，不能因为中途改策略导致升级节奏错乱或无法对账。
- **后台推进与人工确认竞态**：worker 正要发下一轮通知时，值班人恰好确认或解决了事件；两者不能同时生效，也不能出现"已取消通知被迟到的投递结果覆盖"。
- **外部通知不可靠**：Webhook 可能 5xx、超时、在途被确认、租约过期；需要签名、白名单、租约、指数退避、死信与围栏写回。
- **安全与审计**：最小作用域 API Key、每 Key 独立限流、防篡改审计哈希链、请求体上限与严格输入校验。

Tocsin 的定位是**值班与事故响应的控制面**：负责目录（人员/值班表/升级策略/服务）、告警摄入与合并、事件生命周期、策略升级推进、通知投递与审计；不承担指标采集、日志存储或聊天客户端。

---

## 2. 核心能力

| 能力 | 说明 |
| --- | --- |
| **告警三层幂等** | `Idempotency-Key`（请求级，同键同体重放并带 `Idempotent-Replay: true`，同键异体 409）→ `event_id`（事件级，重复投递返回 `duplicate_event`）→ `(service_id, fingerprint)` 未解决事件合并（告警计数 +1，严重级别只升不降） |
| **时区轮值与顶班** | 每日/每周轮值按 IANA `ZoneInfo` 本地交接时刻计算，覆盖 DST 23h/25h；`weekly` 校验锚点星期；临时顶班半开区间 `[start,end)` 优先于轮值，重叠时取最新创建者 |
| **策略快照升级引擎** | 事件触发时把策略完整快照钉在事件上；到期任务按快照逐步执行；`schedule` 目标实时解析当前值班人；目标停用/缺失记 `escalation.unresolved` 并继续；多轮（1..5）× 多步（1..10）后 `exhausted` |
| **并发确认/解决围栏** | 条件 UPDATE + `escalation_epoch+1`，同事务取消待执行升级任务与 `pending/sending` 通知；陈旧任务校验 `(status, epoch, 游标)` 失败只标 `cancelled`，不产生副作用 |
| **Webhook 通知投递** | 出站协议/主机白名单（默认仅回环，可扩展）、禁内嵌凭据/重定向/环境代理；`X-Tocsin-Signature: t=<unix>,v1=<hmac>`；租约领取（`attempts+1` + 随机 `lease_token`）；指数退避 `backoff_base·2^(attempts-1)`；达到上限进 `dead`；迟到写回校验租约失败记 `lost` |
| **安全** | API Key 仅存 `sha256(secret)` 与公开前缀；作用域 `* / ingest / read / respond / admin / audit / metrics`；Key 可绑定值班人作为响应身份；每 Key 令牌桶限流（429 + `Retry-After`）；请求体上限中间件（413）；Pydantic 严格模型拒绝未知字段与隐式类型转换（422） |
| **审计与可观测** | 追加式审计哈希链 `sha256(prev|ts|actor|action|target|detail_json)`，可全链校验并定位首个断点；手写 Prometheus 文本指标（gauge + counter）；事件不可变时间线；后台 worker 异常计数且不退出 |
| **控制台与 CLI** | 原生 JS 单页控制台 6 个面板（总览/事件/值班表/升级策略/服务/审计），支持 URL 深链 `?token=&tab=&incident=`；CLI 提供 `serve / seed / trigger / oncall / verify` |

---

## 3. 架构总览

```mermaid
flowchart LR
    subgraph 客户端
        UI[原生 JS 控制台]
        APIc[curl / 告警源 / 脚本]
        P[Prometheus]
    end

    subgraph 接口层
        M[BodyLimit 413] --> A[Bearer 鉴权 / 作用域 / 令牌桶]
        A --> V[严格模型校验]
        V --> R[REST 路由 + 错误映射]
    end

    subgraph 领域层
        S[Service<br/>目录编排 / 告警摄入 / 事件生命周期 / 升级推进 / 总览]
        SCH[schedules<br/>时区轮值与顶班]
        NTF[notifications<br/>签名 / 租约 / 退避 / 死信]
        AUD[audit<br/>哈希链]
        SEC[security<br/>Key / Principal / 限流]
        MET[metrics<br/>Prometheus 文本]
    end

    subgraph 运行时与存储
        DB[(SQLite WAL<br/>线程局部连接 + 进程写锁 + BEGIN IMMEDIATE)]
        W1[escalation worker]
        W2[notification worker]
    end

    UI --> M
    APIc --> M
    P --> M
    R --> S
    S --> SCH
    S --> NTF
    S --> AUD
    S --> SEC
    S --> MET
    S --> DB
    SCH --> DB
    NTF --> DB
    W1 --> S
    W2 --> NTF
```

完整分层、数据模型、时序图、状态机、失败矩阵与设计取舍见 [docs/architecture.md](docs/architecture.md)。

---

## 4. 快速开始

### 4.1 环境要求

- Python 3.10+（开发与验证使用 3.12.10）
- 依赖：`fastapi`、`uvicorn`、`pydantic` v2、`httpx`、`tzdata`；开发依赖 `pytest`、`pyflakes`
- 本机不需要 Redis / 消息队列 / Docker 即可运行

### 4.2 本地运行（Windows / macOS / Linux）

```bash
python -m venv .venv
# Windows（Git Bash）
.venv/Scripts/python.exe -m pip install -e ".[dev]"
# macOS / Linux
# source .venv/bin/activate && pip install -e ".[dev]"

# 1) 写入演示数据（要求空库；会输出管理员与 6 把演示令牌）
.venv/Scripts/python.exe -m tocsin.cli --db data/tocsin.db seed

# 2) 启动 API、控制台与后台 worker
.venv/Scripts/python.exe -m uvicorn tocsin.api:create_app --factory --host 127.0.0.1 --port 8080
```

启动后：

- 控制台：<http://127.0.0.1:8080/>（在弹窗中粘贴 `data/tocsin.token` 内容，或直接访问 `http://127.0.0.1:8080/?token=$(cat data/tocsin.token)`）
- Swagger / OpenAPI：<http://127.0.0.1:8080/docs>、<http://127.0.0.1:8080/openapi.json>
- 健康检查：`GET /healthz`；Prometheus 指标：`GET /metrics`（需要 `metrics` 作用域的 Key）

建议**先 seed 再启动服务**：`seed` 生成 `data/tocsin.token`（管理员）与 `data/demo_tokens.json`（全部演示令牌）。如果先启动服务，`bootstrap` 会创建 `bootstrap-admin` 并写入同一令牌文件；重启不会轮换已有 Key。

### 4.3 命令行（CLI）

```bash
# 写入演示数据（可指定 --token-file / --tokens-file）
.venv/Scripts/python.exe -m tocsin.cli --db data/tocsin.db seed

# 直接向库内服务注入告警（不经过 HTTP）；--advance 立即推进一次到期步骤
.venv/Scripts/python.exe -m tocsin.cli --db data/tocsin.db trigger \
  --service checkout-api --fingerprint demo.fp --title "手工演练告警" --advance

# 查看某时刻各值班表值班人
.venv/Scripts/python.exe -m tocsin.cli --db data/tocsin.db oncall --at 1797644039

# 校验审计哈希链（篡改时返回退出码 1 与 broken_at）
.venv/Scripts/python.exe -m tocsin.cli --db data/tocsin.db verify
```

`tocsin serve --db ... --host 127.0.0.1 --port 8080 [--no-workers]` 亦可直接启动服务；`--db` 可写在子命令前或后。

### 4.4 Docker / Compose

仓库提供 `Dockerfile`、`docker-compose.yml` 与 `.dockerignore`：

```bash
# 首次：初始化演示数据（数据卷 tocsin-data 挂在 /data）
docker compose build
docker compose run --rm tocsin seed
# 查看管理员令牌
docker compose run --rm --no-deps tocsin cat /data/tocsin.token   # 或启动后 docker compose exec tocsin cat /data/tocsin.token
# 启动服务（8080）
docker compose up -d
docker compose ps
docker compose down
```

> **如实说明**：本次交付环境未安装 Docker，因此**没有实机执行过 `docker build` / `docker compose up`**；已完成以下替代验证：
> 1. 使用 PyYAML 对 `docker-compose.yml` 做结构解析校验通过；
> 2. 执行 `pip install --no-build-isolation --no-deps --target <dir> .` 验证非可编辑安装会把 `tocsin/static/index.html` 一起打包（即容器内 `pip install .` 的路径）；
> 3. 容器内默认命令 `tocsin serve --host 0.0.0.0 --port 8080` 与本地 `python -m tocsin.cli serve` 使用同一入口，本地已验证。
>
> 首次构建需要容器能访问 PyPI 安装依赖。`HEALTHCHECK` 请求 `/healthz`。

---

## 5. 配置项（环境变量）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `TOCSIN_DB` | `data/tocsin.db` | SQLite 数据库路径 |
| `TOCSIN_TOKEN_FILE` | `<db 同名>.token` | 管理员令牌文件路径（默认如 `data/tocsin.token`） |
| `TOCSIN_HOST` / `TOCSIN_PORT` | `127.0.0.1` / `8080` | `tocsin serve` 监听地址与端口 |
| `TOCSIN_WORKERS` | `1` | `0/false/off` 关闭后台升级与投递线程（仅跑 HTTP） |
| `TOCSIN_TICK_INTERVAL` | `0.1` | 升级 worker tick 间隔（秒） |
| `TOCSIN_NOTIFY_INTERVAL` | `0.15` | 通知投递 worker tick 间隔（秒） |
| `TOCSIN_NOTIFY_THREADS` | `1` | 通知投递线程数（最小 1） |
| `TOCSIN_LEASE_SEC` | `15` | 通知投递租约时长（秒） |
| `TOCSIN_MAX_ATTEMPTS` | `3` | 单条通知最大投递尝试次数 |
| `TOCSIN_BACKOFF_BASE` | `1.0` | 退避基数：第 n 次失败后等待 `base·2^(n-1)` 秒 |
| `TOCSIN_WEBHOOK_SECRET` | `tocsin-dev-webhook-secret` | Webhook HMAC-SHA256 签名密钥（生产必须改） |
| `TOCSIN_WEBHOOK_ALLOW_HOSTS` | 空 | 逗号分隔的额外出站允许主机；回环 `127.0.0.1/localhost/::1` 始终允许 |
| `TOCSIN_RATE_CAPACITY` | `1200` | 每个 API Key 令牌桶容量 |
| `TOCSIN_RATE_REFILL` | `600` | 每个 API Key 每秒补充令牌数 |
| `TOCSIN_MAX_BODY_BYTES` | `1048576` | POST/PUT/PATCH 请求体上限（字节），超限 413 |
| `TOCSIN_STATIC_DIR` | 包内 `static/` | 控制台静态文件目录 |

---

## 6. 演示数据与令牌

`seed` 要求数据库为空（人员表为空），按逻辑时间回放近两小时场景：

- **6 位值班人**：林夏（Asia/Shanghai）、周远（Asia/Shanghai）、苏晴（Asia/Shanghai）、陈拓（UTC）、顾言（Europe/Berlin）、沈舟（America/Los_Angeles）
- **3 张值班表**：平台值班（每日 09:00 Asia/Shanghai，3 人）、数据库值班（每周一 01:00 UTC，2 人）、业务线值班（每日 08:00 Asia/Shanghai，2 人）
- **3 条策略**：核心服务多轮升级（3 步 × 2 轮）、数据库紧急升级（3 步 × 1 轮）、标准值守轮询（1 步 × 2 轮）
- **4 个服务**：`checkout-api`（critical）、`ledger-db`（high）、`notify-gateway`、`search-indexer`
- **4 个事件**：已解决（search-indexer）、已确认（notify-gateway）、升级中（checkout-api，已走完第 1 轮三步并合并 1 条重复告警，下一轮待执行）、刚触发（ledger-db 副本延迟）；共 5 条告警、6 条通知记录、10 个升级任务、38 条审计
- **1 条当前生效顶班**：周远顶替平台值班（当前时刻起约 3 小时）
- **6 把 API Key**（明文只输出一次，写入 `data/demo_tokens.json`）：

| 名称 | 作用域 | 绑定值班人 | 用途 |
| --- | --- | --- | --- |
| `admin` | `*` | — | 全量管理与演示 |
| `ingest` | `ingest` | — | 告警源接入 |
| `viewer` | `read` | — | 只读大屏 / 控制台 |
| `responder_linxia` | `read`, `respond` | 林夏 | 绑定身份的响应 Key |
| `auditor` | `audit` | — | 审计查询与校验 |
| `metrics` | `metrics` | — | Prometheus 抓取 |

> 演示令牌是公开写入 README 的本地演示数据，**不要用于生产**；生产请通过 `POST /api/keys` 创建并妥善保管 `data/*.token`、`data/demo_tokens.json`（seed 以 0600 权限写文件，且已加入 `.gitignore`）。

---

## 7. 使用示例（curl）

```bash
BASE=http://127.0.0.1:8080
ADMIN=$(cat data/tocsin.token)
INGEST=$(python -c "import json;print(json.load(open('data/demo_tokens.json'))['tokens']['ingest'])")
VIEWER=$(python -c "import json;print(json.load(open('data/demo_tokens.json'))['tokens']['viewer'])")
RESP=$(python -c "import json;print(json.load(open('data/demo_tokens.json'))['tokens']['responder_linxia'])")
```

### 7.1 摄入告警（带幂等键）

```bash
curl -s -X POST "$BASE/api/alerts" \
  -H "Authorization: Bearer $INGEST" -H "Content-Type: application/json" \
  -H "Idempotency-Key: demo-001" \
  -d '{
    "event_id": "evt-20261219-001",
    "service_id": "<checkout-api 的服务 ID>",
    "fingerprint": "checkout.p99_latency",
    "title": "结算接口 P99 突破 2s",
    "description": "P99 2.4s，错误率 1.8%",
    "severity": "critical",
    "labels": {"env": "prod", "region": "shanghai"}
  }'
```

首次返回 `201`（`incident_created: true`）；同 `Idempotency-Key` 同体重放返回首次缓存结果并带响应头 `Idempotent-Replay: true`；同键异体返回 `409 idempotency_conflict`；同 `event_id` 返回 `200 duplicate_event: true`；同指纹未解决事件返回 `200 attached: true` 并合并计数。

### 7.2 查看事件并确认 / 解决

```bash
curl -s "$BASE/api/incidents?status=triggered" -H "Authorization: Bearer $VIEWER"
INC=<上一步返回的 incident_id>
# 绑定林夏的 Key：无需在 body 指定 responder_id
curl -s -X POST "$BASE/api/incidents/$INC/ack" \
  -H "Authorization: Bearer $RESP" -H "Content-Type: application/json" \
  -d '{"note": "已接手排查"}'
curl -s -X POST "$BASE/api/incidents/$INC/resolve" \
  -H "Authorization: Bearer $RESP" -H "Content-Type: application/json" \
  -d '{"note": "已恢复"}'
```

未绑定值班人的 `respond` Key 必须在 body 中提供 `"responder_id": "usr_..."`；绑定 Key 若提供不同的 `responder_id` 会返回 `403 responder_mismatch`。

### 7.3 值班表与顶班

```bash
# 查询某时刻（Unix 秒，可省略=当前时刻）的值班人与交接序列
curl -s "$BASE/api/schedules/<值班表 ID>/oncall?at=1796182800" -H "Authorization: Bearer $VIEWER"
curl -s "$BASE/api/oncall" -H "Authorization: Bearer $VIEWER"

# 安排临时顶班（半开区间 [start_at, end_at)，Unix 秒）
curl -s -X POST "$BASE/api/schedules/<值班表 ID>/overrides" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"responder_id": "<user_id>", "start_at": 1796182800, "end_at": 1796186400, "note": "午间交接"}'
```

---

## 8. API 参考

统一约定：

- 鉴权：`Authorization: Bearer sk_<8hex>.<secret>`；无令牌或无效令牌 `401`，作用域不足 `403 insufficient_scope`，触发限流 `429 rate_limited`（带 `Retry-After` 与 `retry_after`）。
- 错误体：`{"error": "<code>", "message": "..."}`；Pydantic 校验错误为 `422 {"error": "validation_error", "message": "...", "details": [...]}`。
- 时间：所有业务时间戳为 Unix 秒（浮点数），由服务端可注入时钟提供；`at` 查询参数接受有限数值，否则 422 `invalid_at`。
- 请求体上限：POST/PUT/PATCH 超过 `TOCSIN_MAX_BODY_BYTES` 返回 `413 {"error": "payload_too_large", ...}`。

### 8.1 基础与可观测

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `GET /healthz` | 公开 | 健康检查 `{status, version, time}` |
| `GET /` | 公开 | 单页控制台 HTML（缺失时 404 `console_missing`） |
| `GET /docs`、`/openapi.json` | 公开 | Swagger UI 与 OpenAPI 文档 |
| `GET /metrics` | `metrics` | Prometheus 文本指标 |
| `GET /api/overview` | `read` | 总览：事件/任务/通知统计、当前值班、最近事件、目录计数 |
| `GET /api/audit?limit=&offset=` | `audit` | 审计列表（limit 1..500） |
| `GET /api/audit/verify` | `audit` | 全链校验 `{ok, checked, broken_at}` |

### 8.2 目录

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `GET /api/users`、`GET /api/users/{id}` | `read` | 人员列表/详情 |
| `POST /api/users` | `admin` | 创建值班人（`name/email/timezone/webhook_url`，邮箱唯一） |
| `PATCH /api/users/{id}` | `admin` | 修改 `name/timezone/webhook_url/active`；`webhook_url: null` 表示清空 |
| `GET /api/policies`、`GET /api/policies/{id}` | `read` | 升级策略 |
| `POST /api/policies` | `admin` | 创建策略（`steps` 1..10，`rounds` 1..5） |
| `PATCH /api/policies/{id}` | `admin` | 修改策略（`revision` 递增；只影响新事件） |
| `GET /api/schedules`、`GET /api/schedules/{id}` | `read` | 值班表（含参与顺序与顶班记录） |
| `POST /api/schedules` | `admin` | 创建值班表（daily/weekly、时区、交接时刻、锚点） |
| `PATCH /api/schedules/{id}` | `admin` | 修改值班表（`revision` 递增） |
| `GET /api/schedules/{id}/oncall?at=` | `read` | 某时刻值班人、当前班次、下次交接与后续交接序列 |
| `GET /api/oncall?at=` | `read` | 全部值班表在 `at` 时刻的值班视图 |
| `POST /api/schedules/{id}/overrides` | `admin` | 安排顶班（`responder_id/start_at/end_at/note`） |
| `DELETE /api/schedules/{id}/overrides/{override_id}` | `admin` | 删除顶班 |
| `GET /api/services`、`GET /api/services/{id}` | `read` | 服务目录 |
| `POST /api/services` | `admin` | 创建服务（名称唯一、绑定策略、默认严重级别） |
| `PATCH /api/services/{id}` | `admin` | 修改服务（`name/description/policy_id/default_severity/enabled`） |

### 8.3 API Key

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `GET /api/keys` | `admin` | Key 列表（不返回 token/digest） |
| `POST /api/keys` | `admin` | 创建 Key（`name/scopes/user_id`），响应仅此一次返回明文 `token` |
| `POST /api/keys/{prefix}/revoke` | `admin` | 吊销 Key；禁止吊销最后一个管理员 Key（409 `last_admin_key`） |

### 8.4 告警与事件

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `POST /api/alerts` | `ingest` | 摄入告警；可选请求头 `Idempotency-Key`；响应 201 新建 / 200 合并、重复事件或幂等重放（`Idempotent-Replay: true`） |
| `GET /api/incidents?status=&service_id=&severity=&limit=&offset=` | `read` | 事件列表（limit 1..200，按创建时间倒序） |
| `GET /api/incidents/{id}` | `read` | 事件详情：`incident`（含 `policy_snapshot`）、`events`、`notifications`、`jobs`、`alerts` |
| `POST /api/incidents/{id}/ack` | `respond` | 确认事件并取消后续升级；body `{responder_id?, note?}` |
| `POST /api/incidents/{id}/resolve` | `respond` | 解决事件（可直接从 triggered 解决）并取消后续升级；body `{responder_id?, note?}` |
| `POST /api/incidents/{id}/notes` | `respond` | 追加备注（1..2000 字），返回 201 |

### 8.5 关键状态与语义

- **事件状态**：`triggered → acknowledged → resolved`；`resolve` 允许从 `triggered` 直接到 `resolved`。重复确认 409 `already_acknowledged`，重复解决 409 `already_resolved`，已解决再确认 409 `incident_resolved`。
- **升级状态** `escalation_state`：`running → exhausted`（走完所有轮次）或 `running → cancelled`（在 `running` 时被确认/解决）；若已 `exhausted`，之后确认/解决**保持** `exhausted`。
- **升级游标**：`incident.escalation_round/escalation_step` 是下一个待执行步骤的 0 基游标；通知记录与时间线里的 `round/step` 是从 1 开始的人类编号。`next_escalation_at` 为下一任务到期时间，耗尽/取消后为 `null`。
- **策略快照**：`incident.policy_snapshot` 包含 `policy_id/name/revision/rounds/steps`；修改策略只让新事件使用新版本。
- **通知状态**：`recorded`（值班人无 Webhook，仅记录）/ `pending`（待投递）/ `sending`（已被领取并持有租约）/ `delivered`（2xx）/ `dead`（尝试耗尽）/ `cancelled`（事件被确认/解决时取消）。`attempts` 在领取时 +1；退避 `next_attempt_at = now + backoff_base·2^(attempts-1)`。
- **Webhook 签名**：`X-Tocsin-Signature: t=<unix>,v1=<hex>`，`v1 = HMAC_SHA256(secret, "<t>." + raw_body)`；另有 `X-Tocsin-Notification: <notification_id>` 便于接收端去重。接收端应校验时间窗（默认 ±300s）与签名后再处理。
- **指标名**：`tocsin_incidents_open{severity}`、`tocsin_incidents_status{status}`、`tocsin_escalation_jobs_pending`、`tocsin_notifications{status}`、`tocsin_active_overrides`、`tocsin_escalation_steps_total{result}`、`tocsin_notification_delivery_total{result}`、`tocsin_worker_ticks_total{worker}`、`tocsin_worker_errors_total{worker}`。

---

## 9. 控制台截图

控制台为单文件原生 JS（`src/tocsin/static/index.html`），无构建步骤；令牌与当前操作人保存在浏览器 `localStorage`，每 15 秒静默刷新总览，支持 `?token=<令牌>&tab=incident&incident=<事件ID>` 深链。

| 总览 | 事件详情（时间线、策略快照、通知投递记录） |
| --- | --- |
| ![总览](docs/console-overview.png) | ![事件详情](docs/console-incident.png) |

| 值班表与顶班 | 升级策略 |
| --- | --- |
| ![值班表](docs/console-oncall.png) | ![升级策略](docs/console-policies.png) |

| 服务目录 | 审计哈希链 |
| --- | --- |
| ![服务目录](docs/console-services.png) | ![审计](docs/console-audit.png) |

---

## 10. 测试、演练与基准

所有命令在项目根目录执行（Windows 示例；其他平台将 `.venv/Scripts/python.exe` 换成 `.venv/bin/python`）：

```bash
# 单元 / HTTP 集成 / 并发 / CLI：91 个用例
.venv/Scripts/python.exe -m pytest tests -o addopts='' -q

# 静态检查（pyflakes）
.venv/Scripts/python.exe -m pyflakes src/tocsin tests scripts

# 端到端场景演练：71 项断言，使用真实回环 HTTP Webhook 接收端
.venv/Scripts/python.exe scripts/scenarios.py

# HTTP 基准压测（先启动服务并 seed；详见 scripts/bench.py 文件头注释）
.venv/Scripts/python.exe scripts/bench.py --base-url http://127.0.0.1:8080 \
  --token-file data/tocsin.token --concurrency 1,4,8
```

本地实测结果（2026-12-19，Windows 单进程，Python 3.12.10，FastAPI 0.168.3，SQLite WAL）：

| 项目 | 结果 |
| --- | --- |
| pytest | **91 passed**（1 条第三方 Starlette TestClient httpx 弃用告警） |
| pyflakes | 无输出 |
| `scripts/scenarios.py` | **71/71 通过**：鉴权/作用域、时区与顶班边界、幂等重放与冲突、指纹合并、绑定响应人、确认/解决围栏、多轮升级与耗尽、陈旧任务取消、真实 Webhook HMAC 验签、500 退避（1s→3s）、死信、在途确认 lost 围栏、总览/指标、审计链完整与篡改定位 |
| 并发测试（pytest 内） | 8 线程并发确认仅 1 成功；并发推进同一步仅 1 条通知；并发领取同一通知仅 1 次外发；8 线程同 `Idempotency-Key` 摄入仅 1 个事件、7 次重放 |
| 基准 `read`（overview/incidents/detail/oncall 混合） | c=1/4/8：**518 / 582 / 477 req/s**，p50 1.55 / 5.88 / 14.11 ms，p99 9.63 / 15.90 / 38.45 ms |
| 基准 `ingest`（每次新建指纹事件） | c=1/4/8：**446 / 637 / 591 req/s**，p50 1.58 / 4.78 / 11.47 ms，p99 10.76 / 19.73 / 24.05 ms |
| 基准 `cycle`（告警→确认→解决，3 请求/闭环） | c=1/4/8：**369 / 462 / 634 req/s**（约 123 / 154 / 211 闭环/s），p50 2.02 / 8.01 / 11.47 ms，0 个 5xx/异常 |

> 压测在 Windows 单进程、服务开启后台 worker 的条件下进行；吞吐随并发不升反降、延迟线性上升，符合单进程 GIL 饱和特征，不代表架构上限。基准脚本每个线程复用独立 `httpx.Client`，在 Barrier 前预热 `/healthz`，只统计负载窗口。

---

## 11. 目录结构

```
tocsin/
├── src/tocsin/
│   ├── api.py            # FastAPI 应用工厂、鉴权、限流、请求体上限、异常映射、后台线程
│   ├── service.py        # 领域服务：目录/告警摄入/事件生命周期/升级推进/总览/审计/指标
│   ├── schedules.py      # IANA 时区轮值、顶班覆盖、交接序列
│   ├── notifications.py  # Webhook 白名单、HMAC 签名、租约投递、退避/死信/围栏
│   ├── audit.py          # 追加式审计哈希链与校验
│   ├── security.py       # API Key 摘要、Principal、令牌桶
│   ├── metrics.py        # 线程安全计数器与 Prometheus 文本渲染
│   ├── db.py             # SQLite WAL、线程局部连接、schema、可嵌套写事务
│   ├── config.py         # Settings / 环境变量
│   ├── clock.py          # Clock / ManualClock
│   ├── errors.py / ids.py
│   ├── bootstrap.py      # 首次启动引导管理员 Key
│   ├── seed.py           # 演示数据与事故时间线回放
│   ├── cli.py            # serve / seed / trigger / oncall / verify
│   └── static/index.html # 原生 JS 单页控制台
├── tests/                # 91 个 pytest 用例（含 HTTP、并发、CLI）
├── scripts/
│   ├── scenarios.py      # 71 项端到端场景演练
│   └── bench.py          # HTTP 基准压测
├── docs/
│   ├── architecture.md   # 详细架构说明（数据模型/时序/围栏/取舍/扩展路线）
│   └── console-*.png     # 6 张控制台截图
├── Dockerfile / docker-compose.yml / .dockerignore
├── Makefile
├── pyproject.toml
└── README.md
```

---

## 12. 设计取舍与边界

- **策略快照**：以少量存储冗余换取进行中升级的确定性与可追溯性；策略可继续改版并递增 `revision`。
- **通知外发不在写事务内**：HTTP 调用在事务外执行，网络耗时不会占用写锁；语义为"至少一次"，接收端可用 `X-Tocsin-Notification` 去重，并通过 HMAC 确认来源与完整性。
- **轮询 worker 而非外部队列**：零额外依赖、部署简单，代价是秒级触发精度与单进程吞吐上限；升级任务与通知表的条件更新/租约设计已为多 worker（含 PostgreSQL `SKIP LOCKED` 迁移）留好边界。
- **SQLite + 进程写锁**：单机单进程下事务边界清晰、测试与演练可复现；写路径串行化是吞吐瓶颈；读路径走 WAL 并发。
- **默认最小出站面**：Webhook 默认仅允许回环地址，避免 SSRF；接入外部渠道需显式配置 `TOCSIN_WEBHOOK_ALLOW_HOSTS`，并建议配合出站代理/网络策略。
- **值班规则保持纯函数与可解释**：支持每日/每周固定交接时刻、顺序轮转与顶班；暂不支持节假日表、班次交换、任意 cron。`weekly` 锚点星期不匹配会在创建/更新时直接拒绝。
- **不随人工动作改写 `exhausted`**：`escalation_state` 记录升级引擎是否走完；事件 `status` 记录人工处理进度，二者独立。
- **Docker 未实机验证**：本机无 Docker，仅完成 Compose YAML 校验、非可编辑安装打包验证与本地等价启动；详见 §4.4。
- **单进程演示安全密钥**：默认 `TOCSIN_WEBHOOK_SECRET` 仅用于本地体验，生产部署必须通过环境变量覆盖，并替换演示令牌。

更完整的数据表说明、状态机、时序与失败矩阵见 [docs/architecture.md](docs/architecture.md)。

---

## License

MIT
