"""并发与竞态测试：确认/升级/投递/幂等摄入在真实线程竞争下保持单次生效。"""

from __future__ import annotations

import threading

from conftest import BASE_NOW
from helpers import alert_payload, fetch, make_catalog
from tocsin.errors import Conflict


def _burst(fn, n=8):
    barrier = threading.Barrier(n)
    results: list = [None] * n
    errors: list = [None] * n

    def worker(idx: int) -> None:
        barrier.wait()
        try:
            results[idx] = fn(idx)
        except Exception as exc:  # noqa: BLE001 - 测试收集全部异常
            errors[idx] = exc

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert all(not t.is_alive() for t in threads)
    return results, errors


def test_concurrent_ack_only_one_wins(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now, wait=60, rounds=2)
    t0 = now + 1000
    status, body, _ = svc.ingest_alert(alert_payload(cat["service"]["id"]), actor="t", now=t0)
    assert status == 201
    inc_id = body["incident_id"]
    svc.advance_escalations(t0)
    responder = cat["users"][0]["id"]

    results, errors = _burst(lambda i: svc.ack_incident(inc_id, responder, f"并发确认 {i}", actor=f"t{i}",
                                                        now=t0 + 1.0))
    ok = [r for r in results if r is not None]
    assert len(ok) == 1 and ok[0]["status"] == "acknowledged"
    assert len([e for e in errors if e is not None]) == 7
    assert all(isinstance(e, Conflict) for e in errors if e is not None)
    assert {e.code for e in errors if e is not None} <= {"already_acknowledged", "ack_conflict"}

    inc = fetch("incidents", box.db_path, "id=?", (inc_id,))[0]
    assert inc["status"] == "acknowledged" and inc["escalation_epoch"] == 2
    assert inc["escalation_state"] == "cancelled" and inc["next_escalation_at"] is None
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,))
    assert sorted(j["status"] for j in jobs) == ["cancelled", "done"]
    detail = svc.get_incident(inc_id)
    assert [e["kind"] for e in detail["events"]].count("incident.acknowledged") == 1
    assert svc.verify_audit()["ok"] is True


def test_concurrent_advance_same_step_executes_once(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now, wait=30, rounds=2)
    t0 = now + 1000
    status, body, _ = svc.ingest_alert(alert_payload(cat["service"]["id"]), actor="t", now=t0)
    assert status == 201
    inc_id = body["incident_id"]

    results, errors = _burst(lambda _i: svc.advance_escalations(t0), n=8)
    assert all(e is None for e in errors)
    assert sum(r["processed"] for r in results) == 1
    assert sum(r["notified"] for r in results) == 1
    assert sum(r["scheduled"] for r in results) == 1
    assert sum(r["cancelled"] for r in results) == 0
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_id,))) == 1
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,))
    assert sorted(j["status"] for j in jobs) == ["done", "pending"]

    # 第二轮同刻竞争：仍然只产生一条通知并最终耗尽
    results, errors = _burst(lambda _i: svc.advance_escalations(t0 + 30), n=8)
    assert all(e is None for e in errors)
    assert sum(r["processed"] for r in results) == 1
    assert sum(r["exhausted"] for r in results) == 1
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_id,))) == 2
    inc = fetch("incidents", box.db_path, "id=?", (inc_id,))[0]
    assert inc["escalation_state"] == "exhausted" and inc["status"] == "triggered"
    assert len([j for j in fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,)) if j["status"] == "done"]) == 2
    assert svc.verify_audit()["ok"] is True


def test_concurrent_delivery_claims_notification_once(box):
    svc, now = box.svc, BASE_NOW
    user = svc.create_user("甲", "jia@example.com", "UTC", "http://127.0.0.1:9/hook", actor="t", now=now)
    policy = svc.create_policy("直接通知", [
        {"target_type": "user", "target_id": user["id"], "wait_sec": 100},
    ], rounds=2, actor="t", now=now + 1)
    service = svc.create_service("svc-a", "测试", policy["id"], "high", actor="t", now=now + 2)
    t0 = now + 1000
    status, body, _ = svc.ingest_alert(alert_payload(service["id"]), actor="t", now=t0)
    assert status == 201
    svc.advance_escalations(t0)
    calls: list[str] = []
    calls_lock = threading.Lock()

    def sender(url, payload, headers):
        with calls_lock:
            calls.append(url)
        return 200, None

    results, errors = _burst(lambda _i: svc.deliver_notifications(t0, sender=sender), n=8)
    assert all(e is None for e in errors)
    assert sum(r["claimed"] for r in results) == 1
    assert sum(r["delivered"] for r in results) == 1
    assert len(calls) == 1
    notif = fetch("notifications", box.db_path, "incident_id=?", (body["incident_id"],))[0]
    assert notif["status"] == "delivered" and notif["attempts"] == 1 and notif["delivered_at"] == t0


def test_concurrent_idempotent_ingest_creates_single_incident(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    payload = alert_payload(cat["service"]["id"], fingerprint="burst-fp")
    t0 = now + 1000

    results, errors = _burst(
        lambda _i: svc.ingest_alert(payload, actor="ingest:burst", now=t0, idempotency_key="burst-key"), n=8
    )
    assert all(e is None for e in errors)
    assert all(r[0] == 201 for r in results)
    replayed = [r[2] for r in results]
    assert replayed.count(False) == 1 and replayed.count(True) == 7
    bodies = [r[1] for r in results]
    assert len({b["incident_id"] for b in bodies}) == 1
    assert len(fetch("incidents", box.db_path)) == 1
    assert len(fetch("alerts", box.db_path)) == 1
    assert len(fetch("escalation_jobs", box.db_path)) == 1
    detail = svc.get_incident(bodies[0]["incident_id"])
    assert [e["kind"] for e in detail["events"]] == ["incident.triggered"]
    assert svc.verify_audit()["ok"] is True
