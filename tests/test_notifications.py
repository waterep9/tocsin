"""通知投递测试：出站白名单、HMAC 签名、租约领取、退避/死信与写回围栏。"""

from __future__ import annotations

import json
import time

import pytest

from conftest import BASE_NOW, TEST_SECRET
from helpers import alert_payload, exec_sql, fetch, make_catalog
from tocsin.errors import Invalid
from tocsin.notifications import (
    parse_allow_hosts,
    sign_webhook,
    validate_webhook_url,
    verify_webhook_signature,
)


def _pending_with_webhook(box, *, wait=100, rounds=2, webhook="http://127.0.0.1:9/hook"):
    svc, now = box.svc, BASE_NOW
    user = svc.create_user("甲", "jia@example.com", "UTC", webhook, actor="t", now=now)
    policy = svc.create_policy("直接通知", [
        {"target_type": "user", "target_id": user["id"], "wait_sec": wait},
    ], rounds=rounds, actor="t", now=now + 1)
    service = svc.create_service("svc-a", "测试服务", policy["id"], "high", actor="t", now=now + 2)
    t0 = now + 1000
    status, body, _ = svc.ingest_alert(alert_payload(service["id"]), actor="t", now=t0)
    assert status == 201
    counts = svc.advance_escalations(t0)
    assert counts["notified"] == 1 and counts["scheduled"] == 1
    notif = fetch("notifications", box.db_path, "incident_id=?", (body["incident_id"],))[0]
    assert notif["status"] == "pending" and notif["attempts"] == 0
    return {"user": user, "incident_id": body["incident_id"], "notification_id": notif["id"], "t0": t0}


def test_webhook_url_allowlist_rules():
    assert validate_webhook_url("http://127.0.0.1:8080/a", frozenset()) == "http://127.0.0.1:8080/a"
    assert validate_webhook_url("https://localhost/x", frozenset()) == "https://localhost/x"
    assert validate_webhook_url("http://[::1]:9000/x", frozenset()).startswith("http://[::1]:9000")
    assert validate_webhook_url("https://hooks.example.com/x", frozenset({"hooks.example.com"})) == "https://hooks.example.com/x"
    assert parse_allow_hosts(" A.example.com, b.example.com ,,") == frozenset({"a.example.com", "b.example.com"})
    assert parse_allow_hosts("") == frozenset()

    bad = [
        ("", "invalid_webhook_url"),
        ("ftp://127.0.0.1/x", "invalid_webhook_url"),
        ("http://user:pass@127.0.0.1/x", "invalid_webhook_url"),
        ("http://127.0.0.1.evil.com/x", "webhook_host_not_allowed"),
        ("https://hooks.example.com/x", "webhook_host_not_allowed"),
        ("http://127.0.0.1/" + "a" * 1000, "invalid_webhook_url"),
    ]
    for url, code in bad:
        with pytest.raises(Invalid) as exc:
            validate_webhook_url(url, frozenset())
        assert exc.value.code == code


def test_sign_and_verify_webhook_signature():
    body = b'{"incident_id":"inc_1"}'
    header = sign_webhook(TEST_SECRET, 1800000000, body)
    assert header.startswith("t=1800000000,v1=")
    assert verify_webhook_signature(TEST_SECRET, header, body, now=1800000010)
    assert not verify_webhook_signature(TEST_SECRET, header, body + b" ", now=1800000010)
    assert not verify_webhook_signature("other-secret", header, body, now=1800000010)
    assert not verify_webhook_signature(TEST_SECRET, header, body, now=1800000000 + 301)
    assert not verify_webhook_signature(TEST_SECRET, "", body, now=1800000000)
    assert not verify_webhook_signature(TEST_SECRET, "t=abc,v1=deadbeef", body, now=1800000000)
    assert not verify_webhook_signature(TEST_SECRET, "garbage", body, now=1800000000)


def test_deliver_success_with_signature_and_lease_clear(box):
    ctx = _pending_with_webhook(box)
    calls = []

    def sender(url, body, headers):
        calls.append((url, body, headers))
        return 200, None

    res = box.svc.deliver_notifications(ctx["t0"], sender=sender)
    assert res == {"claimed": 1, "delivered": 1, "retry": 0, "dead": 0, "lost": 0}
    assert len(calls) == 1
    url, body, headers = calls[0]
    assert url == "http://127.0.0.1:9/hook"
    row = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert body == row["payload_json"].encode("utf-8")
    payload = json.loads(body)
    assert payload["notification_id"] == ctx["notification_id"] and payload["round"] == 1
    assert verify_webhook_signature(TEST_SECRET, headers["X-Tocsin-Signature"], body, now=ctx["t0"])
    assert headers["X-Tocsin-Notification"] == ctx["notification_id"]
    assert headers["Content-Type"] == "application/json"
    assert row["status"] == "delivered" and row["attempts"] == 1 and row["delivered_at"] == ctx["t0"]
    assert row["last_status_code"] == 200 and row["last_error"] is None
    assert row["lease_token"] is None and row["lease_until"] is None
    assert box.svc.deliver_notifications(ctx["t0"] + 1, sender=sender)["claimed"] == 0
    assert box.svc.metrics.get("tocsin_notification_delivery_total", {"result": "delivered"}) == 1


def test_recorded_notification_is_never_claimed(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now, wait=100, rounds=2)
    t0 = now + 1000
    status, body, _ = svc.ingest_alert(alert_payload(cat["service"]["id"]), actor="t", now=t0)
    assert status == 201
    svc.advance_escalations(t0)
    row = fetch("notifications", box.db_path)[0]
    assert row["status"] == "recorded" and row["webhook_url"] == ""

    def sender(url, payload, headers):  # pragma: no cover - 不应被调用
        raise AssertionError("recorded 通知不应触发外发")

    assert svc.deliver_notifications(t0, sender=sender) == {"claimed": 0, "delivered": 0, "retry": 0,
                                                            "dead": 0, "lost": 0}


def test_exponential_backoff_then_dead(box):
    ctx = _pending_with_webhook(box)
    calls = []

    def failing(url, body, headers):
        calls.append(url)
        return 503, None

    r1 = box.svc.deliver_notifications(ctx["t0"], sender=failing)
    assert r1["retry"] == 1 and r1["claimed"] == 1
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "pending" and n["attempts"] == 1 and n["next_attempt_at"] == pytest.approx(ctx["t0"] + 1.0)
    assert n["last_status_code"] == 503 and n["last_error"] == "HTTP 503"
    assert n["lease_token"] is None

    assert box.svc.deliver_notifications(ctx["t0"] + 0.99, sender=failing)["claimed"] == 0
    r2 = box.svc.deliver_notifications(ctx["t0"] + 1.0, sender=failing)
    assert r2["retry"] == 1
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["attempts"] == 2 and n["next_attempt_at"] == pytest.approx(ctx["t0"] + 3.0)

    assert box.svc.deliver_notifications(ctx["t0"] + 2.9, sender=failing)["claimed"] == 0
    r3 = box.svc.deliver_notifications(ctx["t0"] + 3.0, sender=failing)
    assert r3["dead"] == 1 and r3["claimed"] == 1
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "dead" and n["attempts"] == 3
    assert len(calls) == 3 and box.svc.deliver_notifications(ctx["t0"] + 1000, sender=failing)["claimed"] == 0
    assert box.svc.metrics.get("tocsin_notification_delivery_total", {"result": "dead"}) == 1
    assert box.svc.metrics.get("tocsin_notification_delivery_total", {"result": "retry"}) == 2


def test_sender_exception_is_retryable_with_error_text(box):
    ctx = _pending_with_webhook(box)

    def boom(url, body, headers):
        raise RuntimeError("connection reset")

    res = box.svc.deliver_notifications(ctx["t0"], sender=boom)
    assert res["retry"] == 1
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "pending" and n["last_status_code"] is None
    assert "RuntimeError" in n["last_error"] and "connection reset" in n["last_error"]


def test_expired_lease_is_reclaimed_with_new_token(box):
    ctx = _pending_with_webhook(box)
    t0 = ctx["t0"]
    exec_sql(box.db_path,
             "UPDATE notifications SET status='sending', attempts=1, lease_token='old-token', lease_until=? WHERE id=?",
             (t0 + 5.0, ctx["notification_id"]))
    seen = []

    def sender(url, body, headers):
        seen.append(fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0])
        return 204, None

    assert box.svc.deliver_notifications(t0 + 4.0, sender=sender)["claimed"] == 0
    res = box.svc.deliver_notifications(t0 + 5.0, sender=sender)
    assert res["claimed"] == 1 and res["delivered"] == 1
    assert len(seen) == 1 and seen[0]["lease_token"] not in (None, "old-token")
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "delivered" and n["attempts"] == 2 and n["last_status_code"] == 204


def test_expired_lease_with_exhausted_attempts_goes_dead(box):
    ctx = _pending_with_webhook(box)
    t0 = ctx["t0"]
    exec_sql(box.db_path,
             "UPDATE notifications SET status='sending', attempts=3, lease_token='tok', lease_until=? WHERE id=?",
             (t0, ctx["notification_id"]))

    def sender(url, body, headers):  # pragma: no cover
        raise AssertionError("尝试次数耗尽后不应再发送")

    res = box.svc.deliver_notifications(t0, sender=sender)
    assert res == {"claimed": 0, "delivered": 0, "retry": 0, "dead": 1, "lost": 0}
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "dead" and n["attempts"] == 3
    assert n["lease_token"] is None and n["last_error"] == "delivery lease expired"


def test_inflight_ack_cancels_notification_and_late_write_is_lost(box):
    ctx = _pending_with_webhook(box)
    t0 = ctx["t0"]
    responder = box.svc.create_user("乙", "yi@example.com", "UTC", "", actor="t", now=BASE_NOW + 5)
    observed = {}

    def sender(url, body, headers):
        # 投递在途时值班人确认事件：通知应在同一事务里被置为 cancelled 并清空租约
        observed["ack"] = box.svc.ack_incident(ctx["incident_id"], responder["id"], "已接手", now=t0 + 0.5)
        observed["row"] = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
        return 200, None

    start = time.perf_counter()
    res = box.svc.deliver_notifications(t0, sender=sender)
    assert time.perf_counter() - start < 3.0
    assert observed["ack"]["cancelled_notifications"] == 1
    assert observed["row"]["status"] == "cancelled" and observed["row"]["lease_token"] is None
    assert res["lost"] == 1 and res["delivered"] == 0 and res["claimed"] == 1
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "cancelled" and n["delivered_at"] is None
    assert n["attempts"] == 1  # 领取时已记一次尝试，但迟到结果无法覆盖已取消状态
    assert box.svc.metrics.get("tocsin_notification_delivery_total", {"result": "lost"}) == 1


def test_pending_notifications_cancelled_on_resolve(box):
    ctx = _pending_with_webhook(box)
    t0 = ctx["t0"]
    responder = box.svc.create_user("乙", "yi@example.com", "UTC", "", actor="t", now=BASE_NOW + 5)
    out = box.svc.resolve_incident(ctx["incident_id"], responder["id"], "已修复", now=t0 + 2)
    assert out["status"] == "resolved" and out["cancelled_notifications"] == 1
    assert out["escalation_state"] == "cancelled" and out["next_escalation_at"] is None
    n = fetch("notifications", box.db_path, "id=?", (ctx["notification_id"],))[0]
    assert n["status"] == "cancelled"
    assert box.svc.deliver_notifications(t0 + 100, sender=lambda *a: (200, None))["claimed"] == 0
