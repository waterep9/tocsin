"""FastAPI 接口层：鉴权、作用域、限流、请求体上限、严格模型校验与错误映射。

路由只做协议转换；领域规则全部在 `service.Service`，CLI、演练脚本与 pytest 可绕过 HTTP
直接调用同一套领域方法，也可通过 TestClient 走完整 HTTP 栈。
"""

from __future__ import annotations

import json
import logging
import math
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from . import __version__
from .bootstrap import ensure_admin_key
from .clock import Clock
from .config import Settings
from .db import Database
from .errors import Forbidden, Invalid, RateLimited, TocsinError, Unauthorized
from .security import Principal, RateLimiter
from .service import Service

log = logging.getLogger("tocsin.worker")


# ---------------------------------------------------------------------------
# 严格请求模型：拒绝 "1"→1、true→1 等隐式强转，拒绝未知字段
# ---------------------------------------------------------------------------


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class UserIn(StrictModel):
    name: str
    email: str
    timezone: str = "UTC"
    webhook_url: str = ""


class UserPatch(StrictModel):
    name: str | None = None
    timezone: str | None = None
    webhook_url: str | None = None
    active: bool | None = None


class PolicyStepIn(StrictModel):
    target_type: str
    target_id: str
    wait_sec: int = Field(ge=1, le=86400)


class PolicyIn(StrictModel):
    name: str
    steps: list[PolicyStepIn] = Field(min_length=1, max_length=10)
    rounds: int = Field(default=1, ge=1, le=5)


class PolicyPatch(StrictModel):
    name: str | None = None
    steps: list[PolicyStepIn] | None = None
    rounds: int | None = None


class ScheduleIn(StrictModel):
    name: str
    timezone: str
    rotation_kind: str
    handoff_hour: int = Field(ge=0, le=23)
    handoff_minute: int = Field(ge=0, le=59)
    weekday: int = Field(default=0, ge=0, le=6)
    anchor_date: str
    participants: list[str] = Field(min_length=1, max_length=50)


class SchedulePatch(StrictModel):
    name: str | None = None
    timezone: str | None = None
    rotation_kind: str | None = None
    handoff_hour: int | None = None
    handoff_minute: int | None = None
    weekday: int | None = None
    anchor_date: str | None = None
    participants: list[str] | None = None


class OverrideIn(StrictModel):
    responder_id: str
    start_at: float | int
    end_at: float | int
    note: str = ""


class ServiceIn(StrictModel):
    name: str
    description: str = ""
    policy_id: str
    default_severity: str = "medium"


class ServicePatch(StrictModel):
    name: str | None = None
    description: str | None = None
    policy_id: str | None = None
    default_severity: str | None = None
    enabled: bool | None = None


class AlertIn(StrictModel):
    event_id: str | None = None
    service_id: str
    fingerprint: str
    title: str
    description: str = ""
    severity: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)


class AckIn(StrictModel):
    responder_id: str | None = None
    note: str = ""


class NoteIn(StrictModel):
    note: str


class KeyIn(StrictModel):
    name: str
    scopes: list[str]
    user_id: str | None = None


# ---------------------------------------------------------------------------
# ASGI 中间件：请求体上限（Content-Length 早退 + 实际读取计数）
# ---------------------------------------------------------------------------


class BodyLimitMiddleware:
    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = int(max_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("method") not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        raw_cl = headers.get("content-length")
        if raw_cl:
            try:
                if int(raw_cl) > self.max_bytes:
                    await self._reject(send)
                    return
            except ValueError:
                pass
        chunks: list[bytes] = []
        total = 0
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_bytes:
                await self._reject(send)
                return
            chunks.append(chunk)
            more = bool(message.get("more_body", False))
        full = b"".join(chunks)
        sent = False

        async def replay() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": full, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(send: Any) -> None:
        body = json.dumps({"error": "payload_too_large", "message": "请求体超过大小限制"}, ensure_ascii=False).encode("utf-8")
        await send({
            "type": "http.response.start", "status": 413,
            "headers": [(b"content-type", b"application/json; charset=utf-8"), (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})


# ---------------------------------------------------------------------------
# 后台线程
# ---------------------------------------------------------------------------


def _escalation_loop(svc: Service, clock: Clock, settings: Settings, stop: threading.Event) -> None:
    interval = max(0.01, settings.tick_interval)
    while not stop.wait(interval):
        try:
            svc.metrics.inc("tocsin_worker_ticks_total", {"worker": "escalation"})
            svc.advance_escalations(clock.now())
        except Exception:
            svc.metrics.inc("tocsin_worker_errors_total", {"worker": "escalation"})
            log.exception("escalation worker tick failed")


def _notification_loop(svc: Service, clock: Clock, settings: Settings, stop: threading.Event) -> None:
    interval = max(0.01, settings.notify_interval)
    while not stop.wait(interval):
        try:
            svc.metrics.inc("tocsin_worker_ticks_total", {"worker": "notification"})
            svc.deliver_notifications(clock.now(), max_jobs=20)
        except Exception:
            svc.metrics.inc("tocsin_worker_errors_total", {"worker": "notification"})
            log.exception("notification worker tick failed")


# ---------------------------------------------------------------------------
# 应用工厂
# ---------------------------------------------------------------------------


def create_app(settings: Settings | None = None, clock: Clock | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    clock = clock or Clock()
    db = Database(settings.db_path)
    svc = Service(db, clock=clock, settings=settings)
    limiter = RateLimiter(settings.rate_capacity, settings.rate_refill)
    svc.metrics.inc("tocsin_worker_errors_total", {"worker": "escalation"}, 0.0)
    svc.metrics.inc("tocsin_worker_errors_total", {"worker": "notification"}, 0.0)

    ensure_admin_key(svc, settings.resolved_token_file, now=clock.now())

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop = threading.Event()
        started: list[threading.Thread] = []
        app.state.stop_event = stop
        app.state.worker_threads = started
        if settings.start_workers:
            t = threading.Thread(target=_escalation_loop, args=(svc, clock, settings, stop),
                                 name="tocsin-escalation", daemon=True)
            t.start()
            started.append(t)
            for idx in range(max(1, settings.notify_threads)):
                nt = threading.Thread(target=_notification_loop, args=(svc, clock, settings, stop),
                                      name=f"tocsin-notify-{idx}", daemon=True)
                nt.start()
                started.append(nt)
        try:
            yield
        finally:
            stop.set()
            for t in started:
                t.join(timeout=2.0)

    app = FastAPI(
        title="Tocsin — 值班告警与事件升级平台",
        version=__version__,
        description="值班表轮值与顶班、告警去重、策略快照驱动的多轮升级、租约通知投递与并发确认围栏。",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.clock = clock
    app.state.db = db
    app.state.svc = svc
    app.state.limiter = limiter
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)

    # ---------------- 依赖：鉴权 + 限流 + 作用域 ----------------
    def require(*scopes: str):
        def dep(request: Request) -> Principal:
            header = request.headers.get("authorization", "")
            if not header.lower().startswith("bearer "):
                raise Unauthorized("missing_token", "需要 Authorization: Bearer <API Key>")
            token = header[7:].strip()
            principal = svc.authenticate(token)
            if principal is None:
                raise Unauthorized("invalid_token", "无效或已吊销的 API Key")
            ok, wait = request.app.state.limiter.check(principal.prefix, clock.now())
            if not ok:
                raise RateLimited("API Key 触发限流", retry_after=wait)
            if not principal.allows(scopes):
                raise Forbidden("insufficient_scope", f"缺少作用域: {' 或 '.join(scopes)}")
            return principal
        return dep

    # ---------------- 异常映射 ----------------
    @app.exception_handler(TocsinError)
    async def handle_tocsin(_request: Request, exc: TocsinError) -> JSONResponse:
        headers: dict[str, str] = {}
        if isinstance(exc, RateLimited):
            headers["Retry-After"] = str(max(1, int(math.ceil(exc.retry_after))))
        return JSONResponse(status_code=exc.status_code, content=exc.as_dict(), headers=headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        for err in exc.errors()[:20]:
            details.append({"loc": [str(x) for x in err.get("loc", [])], "msg": str(err.get("msg", "")),
                            "type": str(err.get("type", ""))})
        return JSONResponse(status_code=422, content={"error": "validation_error", "message": "请求参数校验失败",
                                                      "details": details})

    # ---------------- 工具函数 ----------------
    def now() -> float:
        return clock.now()

    def patch_dict(model: BaseModel, nullable: tuple[str, ...] = ()) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for field in model.model_fields_set:
            value = getattr(model, field)
            if value is None:
                if field in nullable:
                    out[field] = ""
                    continue
                raise Invalid("invalid_field", f"字段 {field} 不能为 null")
            out[field] = value
        if not out:
            raise Invalid("no_changes", "没有需要更新的字段")
        return out

    def parse_at(raw: str | None) -> float:
        if raw is None or raw == "":
            return now()
        try:
            value = float(raw)
        except ValueError:
            raise Invalid("invalid_at", "at 必须是 Unix 秒时间戳")
        if value != value or value in (float("inf"), float("-inf")):
            raise Invalid("invalid_at", "at 必须是有限数值")
        return value

    def responder_for(principal: Principal, body_responder: str | None) -> str:
        if principal.user_id:
            if body_responder and body_responder != principal.user_id:
                raise Forbidden("responder_mismatch", "该 Key 已绑定值班人，不能以其他人的身份响应")
            return principal.user_id
        if not body_responder:
            raise Invalid("responder_required", "未绑定值班人的 Key 必须在请求体提供 responder_id")
        return body_responder

    # ---------------- 基础 ----------------
    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "time": now()}

    @app.get("/", include_in_schema=False)
    def index() -> Any:
        path = Path(settings.static_dir) / "index.html"
        if not path.exists():
            return JSONResponse(status_code=404, content={"error": "console_missing", "message": "控制台静态文件不存在"})
        return FileResponse(str(path), media_type="text/html; charset=utf-8",
                            headers={"Cache-Control": "no-cache"})

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(principal: Principal = Depends(require("metrics"))) -> PlainTextResponse:
        return PlainTextResponse(svc.metrics_text(now()), media_type="text/plain; version=0.0.4; charset=utf-8")

    # ---------------- 总览 ----------------
    @app.get("/api/overview")
    def overview(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.overview(now())

    # ---------------- 人员 ----------------
    @app.get("/api/users")
    def list_users(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return {"items": svc.list_users()}

    @app.post("/api/users", status_code=201)
    def create_user(body: UserIn, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.create_user(body.name, body.email, body.timezone, body.webhook_url,
                               actor=principal.actor, now=now())

    @app.get("/api/users/{user_id}")
    def get_user(user_id: str, principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.get_user(user_id)

    @app.patch("/api/users/{user_id}")
    def update_user(user_id: str, body: UserPatch, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.update_user(user_id, patch_dict(body, nullable=("webhook_url",)), actor=principal.actor, now=now())

    # ---------------- 升级策略 ----------------
    @app.get("/api/policies")
    def list_policies(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return {"items": svc.list_policies()}

    @app.post("/api/policies", status_code=201)
    def create_policy(body: PolicyIn, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        steps = [s.model_dump() for s in body.steps]
        return svc.create_policy(body.name, steps, body.rounds, actor=principal.actor, now=now())

    @app.get("/api/policies/{policy_id}")
    def get_policy(policy_id: str, principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.get_policy(policy_id)

    @app.patch("/api/policies/{policy_id}")
    def update_policy(policy_id: str, body: PolicyPatch, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        changes = patch_dict(body)
        if "steps" in changes:
            changes["steps"] = [s.model_dump() for s in changes["steps"]]
        return svc.update_policy(policy_id, changes, actor=principal.actor, now=now())

    # ---------------- 值班表 ----------------
    @app.get("/api/schedules")
    def list_schedules(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return {"items": svc.list_schedules()}

    @app.post("/api/schedules", status_code=201)
    def create_schedule(body: ScheduleIn, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.create_schedule(body.name, body.timezone, body.rotation_kind, body.handoff_hour,
                                   body.handoff_minute, body.weekday, body.anchor_date, body.participants,
                                   actor=principal.actor, now=now())

    @app.get("/api/schedules/{schedule_id}")
    def get_schedule(schedule_id: str, principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.get_schedule(schedule_id)

    @app.patch("/api/schedules/{schedule_id}")
    def update_schedule(schedule_id: str, body: SchedulePatch, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.update_schedule(schedule_id, patch_dict(body), actor=principal.actor, now=now())

    @app.get("/api/schedules/{schedule_id}/oncall")
    def schedule_oncall(schedule_id: str, at: str | None = None,
                        principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.oncall(schedule_id, parse_at(at))

    @app.post("/api/schedules/{schedule_id}/overrides", status_code=201)
    def add_override(schedule_id: str, body: OverrideIn, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.add_override(schedule_id, body.responder_id, float(body.start_at), float(body.end_at),
                                body.note, actor=principal.actor, now=now())

    @app.delete("/api/schedules/{schedule_id}/overrides/{override_id}")
    def delete_override(schedule_id: str, override_id: str, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.delete_override(schedule_id, override_id, actor=principal.actor, now=now())

    @app.get("/api/oncall")
    def oncall_all(at: str | None = None, principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.oncall_all(parse_at(at))

    # ---------------- 服务目录 ----------------
    @app.get("/api/services")
    def list_services(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return {"items": svc.list_services()}

    @app.post("/api/services", status_code=201)
    def create_service(body: ServiceIn, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.create_service(body.name, body.description, body.policy_id, body.default_severity,
                                  actor=principal.actor, now=now())

    @app.get("/api/services/{service_id}")
    def get_service(service_id: str, principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.get_service(service_id)

    @app.patch("/api/services/{service_id}")
    def update_service(service_id: str, body: ServicePatch, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.update_service(service_id, patch_dict(body), actor=principal.actor, now=now())

    # ---------------- API Key ----------------
    @app.get("/api/keys")
    def list_keys(principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return {"items": svc.list_keys()}

    @app.post("/api/keys", status_code=201)
    def create_key(body: KeyIn, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        public, token = svc.create_key(body.name, body.scopes, body.user_id, actor=principal.actor, now=now())
        return {"key": public, "token": token}

    @app.post("/api/keys/{prefix}/revoke")
    def revoke_key(prefix: str, principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return svc.revoke_key(prefix, actor=principal.actor, now=now())

    # ---------------- 告警摄入 ----------------
    @app.post("/api/alerts")
    def ingest_alert(body: AlertIn, request: Request, principal: Principal = Depends(require("ingest"))) -> JSONResponse:
        idem = request.headers.get("idempotency-key")
        if idem is not None:
            idem = idem.strip() or None
        status, payload, replayed = svc.ingest_alert(
            body.model_dump(), actor=principal.actor, now=now(), idempotency_key=idem,
        )
        headers = {"Idempotent-Replay": "true"} if replayed else None
        return JSONResponse(status_code=status, content=payload, headers=headers)

    # ---------------- 事件 ----------------
    @app.get("/api/incidents")
    def list_incidents(status: str | None = None, service_id: str | None = None, severity: str | None = None,
                       limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                       principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return {"items": svc.list_incidents(status=status, service_id=service_id, severity=severity,
                                             limit=limit, offset=offset)}

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str, principal: Principal = Depends(require("read"))) -> dict[str, Any]:
        return svc.get_incident(incident_id)

    @app.post("/api/incidents/{incident_id}/ack")
    def ack_incident(incident_id: str, body: AckIn, principal: Principal = Depends(require("respond"))) -> dict[str, Any]:
        responder_id = responder_for(principal, body.responder_id)
        return svc.ack_incident(incident_id, responder_id, body.note, actor=principal.actor, now=now())

    @app.post("/api/incidents/{incident_id}/resolve")
    def resolve_incident(incident_id: str, body: AckIn, principal: Principal = Depends(require("respond"))) -> dict[str, Any]:
        responder_id = responder_for(principal, body.responder_id)
        return svc.resolve_incident(incident_id, responder_id, body.note, actor=principal.actor, now=now())

    @app.post("/api/incidents/{incident_id}/notes", status_code=201)
    def add_note(incident_id: str, body: NoteIn, principal: Principal = Depends(require("respond"))) -> dict[str, Any]:
        return svc.add_note(incident_id, principal.actor, body.note, now=now())

    # ---------------- 审计 ----------------
    @app.get("/api/audit")
    def audit_list(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                   principal: Principal = Depends(require("audit"))) -> dict[str, Any]:
        return svc.audit_list(limit, offset)

    @app.get("/api/audit/verify")
    def audit_verify(principal: Principal = Depends(require("audit"))) -> dict[str, Any]:
        return svc.verify_audit()

    return app
