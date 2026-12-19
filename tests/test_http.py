"""HTTP 层集成测试：鉴权/作用域/限流/请求体上限/严格校验/幂等/响应人绑定/后台线程。"""

from __future__ import annotations

import asyncio
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from conftest import BASE_NOW, TEST_SECRET
from helpers import alert_payload, fetch, make_catalog
from tocsin.api import BodyLimitMiddleware, create_app
from tocsin.clock import ManualClock
from tocsin.config import Settings


def H(token: str, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", **extra}


@contextmanager
def make_client(tmp_path, clock=None, **overrides):
    clock = clock or ManualClock(BASE_NOW)
    params = dict(
        db_path=str(tmp_path / "tocsin.db"),
        token_file=str(tmp_path / "admin.token"),
        start_workers=False,
        webhook_secret=TEST_SECRET,
        rate_capacity=10000.0,
        rate_refill=5000.0,
    )
    params.update(overrides)
    settings = Settings(**params)
    app = create_app(settings=settings, clock=clock)
    with TestClient(app) as client:
        token = Path(settings.token_file).read_text(encoding="utf-8").strip()
        yield SimpleNamespace(client=client, app=app, clock=clock, token=token, settings=settings,
                              svc=app.state.svc, db=app.state.db, tmp=tmp_path,
                              db_path=settings.db_path)
    app.state.db.close()


def test_health_root_openapi_and_bootstrap(env):
    r = env.client.get("/healthz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["version"] == "1.0.0" and body["time"] == BASE_NOW

    root = env.client.get("/")
    assert root.status_code == 200 and root.headers["content-type"].startswith("text/html")
    assert "<title>Tocsin" in root.text and "localStorage" in root.text

    spec = env.client.get("/openapi.json").json()
    assert "Tocsin" in spec["info"]["title"]
    for path in ("/healthz", "/metrics", "/api/overview", "/api/users", "/api/policies", "/api/schedules",
                 "/api/schedules/{schedule_id}/oncall", "/api/schedules/{schedule_id}/overrides",
                 "/api/oncall", "/api/services", "/api/keys", "/api/alerts", "/api/incidents",
                 "/api/incidents/{incident_id}", "/api/incidents/{incident_id}/ack",
                 "/api/incidents/{incident_id}/resolve", "/api/incidents/{incident_id}/notes",
                 "/api/audit", "/api/audit/verify"):
        assert path in spec["paths"], path
    assert env.token.startswith("sk_") and len(env.token) > 20


def test_auth_401_and_scope_403(env):
    c = env.client
    assert c.get("/api/overview").status_code == 401
    assert c.get("/api/overview", headers={"Authorization": "Basic abc"}).json()["error"] == "missing_token"
    bad = c.get("/api/overview", headers=H("sk_zzzzzzzz.nope"))
    assert bad.status_code == 401 and bad.json()["error"] == "invalid_token"
    malformed = c.get("/api/overview", headers=H("not-a-token"))
    assert malformed.status_code == 401 and malformed.json()["error"] == "invalid_token"

    _k, read_token = env.svc.create_key("只读", ["read"], actor="t", now=BASE_NOW)
    _k, ingest_token = env.svc.create_key("接入", ["ingest"], actor="t", now=BASE_NOW)
    _k, metrics_token = env.svc.create_key("指标", ["metrics"], actor="t", now=BASE_NOW)
    _k, audit_token = env.svc.create_key("审计", ["audit"], actor="t", now=BASE_NOW)

    ok = c.get("/api/overview", headers=H(read_token))
    assert ok.status_code == 200 and ok.json()["generated_at"] == BASE_NOW
    for method, path in (("post", "/api/alerts"), ("get", "/api/keys"), ("post", "/api/users"),
                         ("get", "/api/audit"), ("get", "/metrics")):
        resp = getattr(c, method)(path, headers=H(read_token))
        assert resp.status_code == 403, (method, path, resp.text)
        assert resp.json()["error"] == "insufficient_scope"

    assert c.get("/api/incidents", headers=H(ingest_token)).status_code == 403
    assert c.get("/api/overview", headers=H(ingest_token)).status_code == 403

    metrics = c.get("/metrics", headers=H(metrics_token))
    assert metrics.status_code == 200 and metrics.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert "tocsin_incidents_open{severity=" in metrics.text
    assert 'tocsin_incidents_status{status="triggered"} 0' in metrics.text
    assert "# TYPE tocsin_worker_ticks_total counter" in metrics.text
    assert c.get("/api/overview", headers=H(metrics_token)).status_code == 403

    audit = c.get("/api/audit", headers=H(audit_token))
    assert audit.status_code == 200
    audit_data = audit.json()
    assert audit_data["total"] == 5 and audit_data["items"][0]["action"] == "key.created"
    verified = c.get("/api/audit/verify", headers=H(audit_token)).json()
    assert verified == {"ok": True, "checked": 5, "broken_at": None}
    assert c.get("/api/incidents", headers=H(audit_token)).status_code == 403

    # 未带 Bearer 前缀或空令牌
    assert c.get("/api/overview", headers={"Authorization": "Bearer "}).status_code == 401


def test_rate_limit_429_retry_after_and_per_key_isolation(tmp_path):
    with make_client(tmp_path, rate_capacity=2.0, rate_refill=0.0) as ns:
        c = ns.client
        assert c.get("/api/overview", headers=H(ns.token)).status_code == 200
        assert c.get("/api/overview", headers=H(ns.token)).status_code == 200
        limited = c.get("/api/overview", headers=H(ns.token))
        assert limited.status_code == 429
        body = limited.json()
        assert body["error"] == "rate_limited" and body["retry_after"] == 1.0
        assert limited.headers["retry-after"] == "1"
        # 配额按 Key 独立：另一个 Key 仍有自己的桶
        _k, other = ns.svc.create_key("另一个只读", ["read"], actor="t", now=BASE_NOW)
        assert c.get("/api/overview", headers=H(other)).status_code == 200
        assert c.get("/api/overview", headers=H(other)).status_code == 200
        assert c.get("/api/overview", headers=H(other)).status_code == 429


def test_body_limit_content_length_and_streaming(tmp_path):
    with make_client(tmp_path, max_body_bytes=256) as ns:
        c = ns.client
        payload = alert_payload("svc_missing", description="x" * 400)
        resp = c.post("/api/alerts", json=payload, headers=H(ns.token))
        assert resp.status_code == 413
        assert resp.json() == {"error": "payload_too_large", "message": "请求体超过大小限制"}
        # 小请求仍会进入业务层（这里是 404 service_not_found，而不是 413）
        small = c.post("/api/alerts", json=alert_payload("svc_missing"), headers=H(ns.token))
        assert small.status_code == 404 and small.json()["error"] == "service_not_found"

    async def run_mw(chunks, headers=None, inner_calls=None, inner_status=200, method="POST"):
        calls = inner_calls if inner_calls is not None else []
        sent = []

        async def inner(scope, receive, send):
            calls.append(True)
            msg = await receive()
            assert msg["type"] == "http.request"
            await send({"type": "http.response.start", "status": inner_status, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = BodyLimitMiddleware(inner, 10)
        scope = {"type": "http", "method": method, "headers": headers or []}
        queue = list(chunks)

        async def receive():
            return queue.pop(0) if queue else {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await mw(scope, receive, send)
        return sent, calls

    # Content-Length 早退：不读取请求体、不进入下游
    sent, calls = asyncio.run(run_mw([{"type": "http.request", "body": b"x" * 50, "more_body": False}],
                                     headers=[(b"content-length", b"50")]))
    assert sent[0]["status"] == 413 and calls == []
    # 无 Content-Length 的分块流：累计超过上限后拒绝，下游不被调用
    sent, calls = asyncio.run(run_mw([
        {"type": "http.request", "body": b"123456", "more_body": True},
        {"type": "http.request", "body": b"78901", "more_body": False},
    ]))
    assert sent[0]["status"] == 413 and calls == []
    # 恰好等于上限通过并完整回放给下游
    sent, calls = asyncio.run(run_mw([
        {"type": "http.request", "body": b"1234", "more_body": True},
        {"type": "http.request", "body": b"567890", "more_body": False},
    ]))
    assert calls == [True] and sent[0]["status"] == 200
    # GET 不经过中间件
    sent, calls = asyncio.run(run_mw([{"type": "http.request", "body": b"x" * 99, "more_body": False}],
                                     headers=[(b"content-length", b"99")], method="GET"))
    assert calls == [True] and sent[0]["status"] == 200


def test_validation_errors_422(env):
    c = env.client
    _k, read_token = env.svc.create_key("只读", ["read"], actor="t", now=BASE_NOW)
    # 缺字段 / 未知字段 / 类型不严格
    r = c.post("/api/alerts", json={"service_id": "svc_x"}, headers=H(env.token))
    assert r.status_code == 422 and r.json()["error"] == "validation_error"
    locs = {d["loc"][-1] for d in r.json()["details"]}
    assert {"fingerprint", "title"} <= locs

    r = c.post("/api/alerts", json={**alert_payload("svc_x"), "unknown": 1}, headers=H(env.token))
    assert r.status_code == 422 and r.json()["error"] == "validation_error"

    r = c.post("/api/policies", json={"name": "p", "steps": [
        {"target_type": "user", "target_id": "u", "wait_sec": "300"},
    ]}, headers=H(env.token))
    assert r.status_code == 422
    r = c.post("/api/policies", json={"name": "p", "steps": []}, headers=H(env.token))
    assert r.status_code == 422
    r = c.post("/api/policies", json={"name": "p", "steps": [
        {"target_type": "user", "target_id": "u", "wait_sec": 0},
    ]}, headers=H(env.token))
    assert r.status_code == 422

    assert c.get("/api/incidents?limit=0", headers=H(read_token)).status_code == 422
    assert c.get("/api/incidents?limit=201", headers=H(read_token)).status_code == 422
    assert c.get("/api/incidents?offset=-1", headers=H(read_token)).status_code == 422
    assert c.get("/api/audit?limit=0", headers=H(env.token)).status_code == 422
    for bad_at in ("abc", "nan", "inf", "-inf"):
        resp = c.get(f"/api/oncall?at={bad_at}", headers=H(read_token))
        assert resp.status_code == 422 and resp.json()["error"] == "invalid_at", bad_at

    # 领域层 422 也保持结构化错误体
    cat = make_catalog(env.svc, BASE_NOW)
    r = c.patch(f"/api/users/{cat['users'][0]['id']}", json={"name": None}, headers=H(env.token))
    assert r.status_code == 422 and r.json()["error"] == "invalid_field"
    r = c.patch(f"/api/users/{cat['users'][0]['id']}", json={}, headers=H(env.token))
    assert r.status_code == 422 and r.json()["error"] == "no_changes"
    r = c.patch(f"/api/users/{cat['users'][0]['id']}", json={"webhook_url": None}, headers=H(env.token))
    assert r.status_code == 200 and r.json()["webhook_url"] == ""
    r = c.patch(f"/api/services/{cat['service']['id']}", json={"name": None}, headers=H(env.token))
    assert r.status_code == 422 and r.json()["error"] == "invalid_field"
    r = c.get("/api/incidents?status=bogus", headers=H(read_token))
    assert r.status_code == 422 and r.json()["error"] == "invalid_status"
    r = c.get("/api/incidents?severity=bogus", headers=H(read_token))
    assert r.status_code == 422 and r.json()["error"] == "invalid_severity"
    r = c.get("/api/incidents/inc_missing", headers=H(read_token))
    assert r.status_code == 404 and r.json()["error"] == "incident_not_found"


def test_idempotency_replay_and_conflict_over_http(env):
    svc, now = env.svc, BASE_NOW
    cat = make_catalog(svc, now)
    _pub, ingest = svc.create_key("接入", ["ingest"], actor="t", now=now)
    payload = alert_payload(cat["service"]["id"], fingerprint="http-fp")
    headers = H(ingest, **{"Idempotency-Key": "idem-http-1"})

    first = env.client.post("/api/alerts", json=payload, headers=headers)
    assert first.status_code == 201 and "idempotent-replay" not in first.headers
    assert first.json()["incident_created"] is True

    replay = env.client.post("/api/alerts", json=payload, headers=headers)
    assert replay.status_code == first.status_code
    assert replay.headers.get("idempotent-replay") == "true"
    assert replay.json() == first.json()

    changed = dict(payload, title="标题变了")
    conflict = env.client.post("/api/alerts", json=changed, headers=headers)
    assert conflict.status_code == 409 and conflict.json()["error"] == "idempotency_conflict"

    # 空白键按未提供处理
    blank = env.client.post("/api/alerts", json=payload, headers=H(ingest, **{"Idempotency-Key": "   "}))
    assert blank.status_code == 200 and blank.json()["attached"] is True
    assert "idempotent-replay" not in blank.headers
    # 重复 event_id 的事件级幂等在 HTTP 层返回 200 + duplicate_event
    assert blank.json()["incident_id"] == first.json()["incident_id"]
    counts = fetch("incidents", env.db_path)
    assert len(counts) == 1 and counts[0]["alert_count"] == 2


def test_responder_binding_ack_resolve_and_notes_http(env):
    c, svc, now = env.client, env.svc, BASE_NOW
    u1 = c.post("/api/users", json={"name": "甲", "email": "jia@example.com", "timezone": "UTC"},
                headers=H(env.token))
    assert u1.status_code == 201
    uid1 = u1.json()["id"]
    u2 = c.post("/api/users", json={"name": "乙", "email": "yi@example.com", "timezone": "UTC"},
                headers=H(env.token)).json()
    uid2 = u2["id"]
    sched = c.post("/api/schedules", json={
        "name": "主值班", "timezone": "UTC", "rotation_kind": "daily", "handoff_hour": 0,
        "handoff_minute": 0, "weekday": 0, "anchor_date": "2026-12-01", "participants": [uid1, uid2],
    }, headers=H(env.token))
    assert sched.status_code == 201
    sid = sched.json()["id"]
    pol = c.post("/api/policies", json={
        "name": "两步两轮", "rounds": 2, "steps": [
            {"target_type": "schedule", "target_id": sid, "wait_sec": 60},
            {"target_type": "user", "target_id": uid2, "wait_sec": 120},
        ],
    }, headers=H(env.token))
    assert pol.status_code == 201
    svc_http = c.post("/api/services", json={"name": "checkout-api", "description": "结算", "policy_id": pol.json()["id"],
                                             "default_severity": "high"}, headers=H(env.token))
    assert svc_http.status_code == 201
    _p, ingest = svc.create_key("接入", ["ingest"], actor="t", now=now)
    _p, read = svc.create_key("只读", ["read"], actor="t", now=now)
    alert = c.post("/api/alerts", json=alert_payload(svc_http.json()["id"]), headers=H(ingest)).json()
    inc_id = alert["incident_id"]
    assert alert["status"] == "triggered" and alert["escalation_state"] == "running"

    # 只读 Key 不能确认
    assert c.post(f"/api/incidents/{inc_id}/ack", json={}, headers=H(read)).status_code == 403

    # 绑定甲的值班响应 Key
    key_resp = c.post("/api/keys", json={"name": "甲响应", "scopes": ["read", "respond"], "user_id": uid1},
                      headers=H(env.token))
    assert key_resp.status_code == 201
    bound = key_resp.json()["token"]
    assert key_resp.json()["key"]["user_id"] == uid1 and "digest" not in key_resp.json()["key"]
    mismatch = c.post(f"/api/incidents/{inc_id}/ack", json={"responder_id": uid2, "note": "冒名"},
                      headers=H(bound))
    assert mismatch.status_code == 403 and mismatch.json()["error"] == "responder_mismatch"
    acked = c.post(f"/api/incidents/{inc_id}/ack", json={"note": "已接手"}, headers=H(bound))
    assert acked.status_code == 200
    data = acked.json()
    assert data["status"] == "acknowledged" and data["acked_by"] == uid1
    assert data["escalation_state"] == "cancelled" and data["next_escalation_at"] is None
    assert data["cancelled_jobs"] == 1
    again = c.post(f"/api/incidents/{inc_id}/ack", json={}, headers=H(bound))
    assert again.status_code == 409 and again.json()["error"] == "already_acknowledged"

    # 未绑定 Key 必须在请求体里给 responder_id
    _p, respond = svc.create_key("机动响应", ["respond"], actor="t", now=now)
    missing = c.post(f"/api/incidents/{inc_id}/resolve", json={"note": "无响应人"}, headers=H(respond))
    assert missing.status_code == 422 and missing.json()["error"] == "responder_required"
    unknown = c.post(f"/api/incidents/{inc_id}/resolve", json={"responder_id": "usr_missing"},
                     headers=H(respond))
    assert unknown.status_code == 422 and unknown.json()["error"] == "responder_not_found"
    # 停用人员不能确认/解决
    c.patch(f"/api/users/{uid2}", json={"active": False}, headers=H(env.token))
    inactive = c.post(f"/api/incidents/{inc_id}/resolve", json={"responder_id": uid2}, headers=H(respond))
    assert inactive.status_code == 422 and inactive.json()["error"] == "responder_inactive"
    c.patch(f"/api/users/{uid2}", json={"active": True}, headers=H(env.token))
    resolved = c.post(f"/api/incidents/{inc_id}/resolve", json={"responder_id": uid2, "note": "已修复"},
                      headers=H(respond))
    assert resolved.status_code == 200
    rdata = resolved.json()
    assert rdata["status"] == "resolved" and rdata["resolved_by"] == uid2
    assert rdata["escalation_state"] == "cancelled"
    assert c.post(f"/api/incidents/{inc_id}/resolve", json={"responder_id": uid2},
                  headers=H(respond)).json()["error"] == "already_resolved"
    assert c.post(f"/api/incidents/{inc_id}/ack", json={"responder_id": uid2},
                  headers=H(respond)).json()["error"] == "incident_resolved"
    assert c.post("/api/incidents/inc_missing/ack", json={}, headers=H(bound)).status_code == 404

    # 备注
    assert c.post(f"/api/incidents/{inc_id}/notes", json={"note": "x"}, headers=H(read)).status_code == 403
    bad_note = c.post(f"/api/incidents/{inc_id}/notes", json={"note": "   "}, headers=H(respond))
    assert bad_note.status_code == 422 and bad_note.json()["error"] == "invalid_note"
    note = c.post(f"/api/incidents/{inc_id}/notes", json={"note": "复盘补充"}, headers=H(respond))
    assert note.status_code == 201 and note.json()["kind"] == "note.added"
    detail = c.get(f"/api/incidents/{inc_id}", headers=H(read)).json()
    assert set(detail) == {"incident", "events", "notifications", "jobs", "alerts"}
    assert detail["incident"]["policy_snapshot"]["revision"] == 1
    assert [e["kind"] for e in detail["events"]] == [
        "incident.triggered", "incident.acknowledged", "incident.resolved", "note.added",
    ]
    assert detail["alerts"][0]["event_id"] is None and detail["jobs"][0]["status"] == "cancelled"
    listed = c.get("/api/incidents?status=resolved&severity=high", headers=H(read)).json()["items"]
    assert [i["id"] for i in listed] == [inc_id]


def test_key_lifecycle_and_last_admin_protection_http(env):
    c = env.client
    bad = c.post("/api/keys", json={"name": "坏作用域", "scopes": ["bogus"]}, headers=H(env.token))
    assert bad.status_code == 422 and bad.json()["error"] == "invalid_scopes"
    empty = c.post("/api/keys", json={"name": "空作用域", "scopes": []}, headers=H(env.token))
    assert empty.status_code == 422 and empty.json()["error"] == "invalid_scopes"
    bad_user = c.post("/api/keys", json={"name": "坏绑定", "scopes": ["read"], "user_id": "usr_missing"},
                      headers=H(env.token))
    assert bad_user.status_code == 422 and bad_user.json()["error"] == "user_not_found"
    long_name = c.post("/api/keys", json={"name": "k" * 65, "scopes": ["read"]}, headers=H(env.token))
    assert long_name.status_code == 422 and long_name.json()["error"] == "invalid_name"

    created = c.post("/api/keys", json={"name": "新只读", "scopes": ["read", "read"]}, headers=H(env.token))
    assert created.status_code == 201
    key, token = created.json()["key"], created.json()["token"]
    assert key["scopes"] == ["read"] and key["active"] is True and "digest" not in key
    assert token.startswith("sk_" + key["prefix"] + ".")
    assert c.get("/api/overview", headers=H(token)).status_code == 200

    listed = c.get("/api/keys", headers=H(env.token)).json()["items"]
    assert any(k["prefix"] == key["prefix"] for k in listed)
    assert "token" not in listed[0] and "digest" not in listed[0]

    revoked = c.post(f"/api/keys/{key['prefix']}/revoke", headers=H(env.token))
    assert revoked.status_code == 200 and revoked.json()["active"] is False
    assert c.get("/api/overview", headers=H(token)).status_code == 401
    again = c.post(f"/api/keys/{key['prefix']}/revoke", headers=H(env.token))
    assert again.status_code == 409 and again.json()["error"] == "key_already_revoked"
    missing = c.post("/api/keys/sk_deadbeef/revoke", headers=H(env.token))
    assert missing.status_code == 404 and missing.json()["error"] == "key_not_found"

    # 不能吊销最后一个管理员 Key；新建另一个管理员后可吊销旧的
    admin_prefix = env.token.split("_", 1)[1].split(".", 1)[0]
    blocked = c.post(f"/api/keys/{admin_prefix}/revoke", headers=H(env.token))
    assert blocked.status_code == 409 and blocked.json()["error"] == "last_admin_key"
    second = c.post("/api/keys", json={"name": "第二管理员", "scopes": ["admin", "read", "audit", "metrics",
                                                                      "ingest", "respond"]}, headers=H(env.token))
    assert second.status_code == 201
    assert c.post(f"/api/keys/{admin_prefix}/revoke", headers=H(env.token)).status_code == 200
    assert c.get("/api/keys", headers=H(env.token)).status_code == 401
    assert c.get("/api/keys", headers=H(second.json()["token"])).status_code == 200


def test_oncall_overview_metrics_and_catalog_endpoints(env):
    c, svc, now = env.client, env.svc, BASE_NOW
    cat = make_catalog(svc, now, wait=100, rounds=2)
    _p, read = svc.create_key("只读", ["read"], actor="t", now=now)
    _p, metrics = svc.create_key("指标", ["metrics"], actor="t", now=now)
    t0 = now + 1000
    svc.ingest_alert(alert_payload(cat["service"]["id"], severity="critical"), actor="t", now=t0)
    svc.advance_escalations(t0)

    oncall = c.get(f"/api/oncall?at={t0}", headers=H(read))
    assert oncall.status_code == 200
    oc = oncall.json()
    assert oc["at"] == t0 and len(oc["schedules"]) == 1
    view = oc["schedules"][0]
    assert view["schedule"]["id"] == cat["schedule"]["id"] and view["current"]["responder"]["id"]
    assert view["next_change_at"] > t0 and view["current"]["source"] == "rotation"
    one = c.get(f"/api/schedules/{cat['schedule']['id']}/oncall?at={t0}", headers=H(read)).json()
    assert one["current"]["responder"]["id"] == view["current"]["responder"]["id"]

    ov = c.get("/api/overview", headers=H(read)).json()
    assert ov["generated_at"] == now
    assert ov["incidents"]["total"] == 1 and ov["incidents"]["open"] == 1
    assert ov["incidents"]["status"] == {"triggered": 1, "acknowledged": 0, "resolved": 0}
    assert ov["incidents"]["open_by_severity"]["critical"] == 1
    assert ov["notifications"]["status"]["recorded"] == 1 and ov["notifications"]["total"] == 1
    assert ov["jobs"]["pending"] == 1 and ov["catalog"] == {"users": 3, "services": 1, "policies": 1, "schedules": 1}
    assert len(ov["recent_incidents"]) == 1 and ov["recent_incidents"][0]["service_name"] == "checkout"
    assert len(ov["oncall"]) == 1

    text = c.get("/metrics", headers=H(metrics)).text
    assert 'tocsin_incidents_open{severity="critical"} 1' in text
    assert 'tocsin_incidents_status{status="triggered"} 1' in text
    assert "tocsin_escalation_jobs_pending 1" in text
    assert 'tocsin_notifications{status="recorded"} 1' in text
    assert "tocsin_active_overrides 0" in text
    assert 'tocsin_escalation_steps_total{result="notified"} 1' in text
    assert 'tocsin_worker_ticks_total{worker="escalation"} 0' in text
    assert text.endswith("\n")

    for path in ("/api/users", "/api/policies", "/api/schedules", "/api/services"):
        resp = c.get(path, headers=H(read))
        assert resp.status_code == 200 and isinstance(resp.json()["items"], list) and resp.json()["items"], path
    assert c.get(f"/api/services/{cat['service']['id']}", headers=H(read)).json()["name"] == "checkout"
    assert c.get("/api/users/usr_missing", headers=H(read)).status_code == 404
    assert c.get("/api/schedules/{}/oncall".format("sch_missing"), headers=H(read)).status_code == 404


def test_background_workers_drive_escalation_and_shutdown(tmp_path):
    clock = ManualClock(BASE_NOW)
    with make_client(tmp_path, clock=clock, start_workers=True, tick_interval=0.01,
                     notify_interval=0.01) as ns:
        svc = ns.svc
        cat = make_catalog(svc, BASE_NOW, wait=10, rounds=2)
        status, body, _ = svc.ingest_alert(alert_payload(cat["service"]["id"]), actor="t", now=BASE_NOW)
        assert status == 201
        inc_id = body["incident_id"]

        def wait_for(predicate, timeout=4.0):
            deadline = time.time() + timeout
            while time.time() < deadline:
                row = fetch("incidents", ns.db_path, "id=?", (inc_id,))[0]
                if predicate(row):
                    return row
                time.sleep(0.02)
            raise AssertionError(f"等待超时，当前状态: {fetch('incidents', ns.db_path, 'id=?', (inc_id,))[0]}")

        row = wait_for(lambda r: r["escalation_round"] == 1)
        assert row["escalation_state"] == "running" and row["next_escalation_at"] == BASE_NOW + 10
        assert len(fetch("notifications", ns.db_path, "incident_id=?", (inc_id,))) == 1

        clock.advance(10)
        row = wait_for(lambda r: r["escalation_state"] == "exhausted")
        assert row["status"] == "triggered" and row["next_escalation_at"] is None
        notifs = fetch("notifications", ns.db_path, "incident_id=? ORDER BY round, step", (inc_id,))
        assert len(notifs) == 2 and notifs[1]["round"] == 2 and notifs[1]["step"] == 1

        threads = list(ns.app.state.worker_threads)
        assert len(threads) == 2 and all(t.is_alive() for t in threads)
        assert svc.metrics.get("tocsin_worker_ticks_total", {"worker": "escalation"}) >= 1
        assert svc.metrics.get("tocsin_worker_ticks_total", {"worker": "notification"}) >= 1
        assert svc.metrics.get("tocsin_worker_errors_total", {"worker": "escalation"}) == 0
        assert svc.metrics.get("tocsin_worker_errors_total", {"worker": "notification"}) == 0
        assert svc.verify_audit()["ok"] is True
    assert ns.app.state.stop_event.is_set()
    assert all(not t.is_alive() for t in threads)
