import pytest

from conftest import BASE_NOW
from helpers import alert_payload, fetch, json_col, make_catalog
from tocsin.errors import Conflict, Invalid, NotFound


def test_first_alert_creates_incident_job_timeline_audit(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    t0 = now + 1000
    status, body, replayed = svc.ingest_alert(
        alert_payload(cat["service"]["id"], event_id="evt-1"), actor="ingest:test", now=t0,
    )
    assert (status, replayed) == (201, False)
    assert body["incident_created"] is True and body["attached"] is False and body["duplicate_event"] is False
    assert body["severity"] == "high" and body["status"] == "triggered" and body["escalation_state"] == "running"
    inc = fetch("incidents", box.db_path, "id=?", (body["incident_id"],))[0]
    assert inc["status"] == "triggered" and inc["policy_revision"] == 1
    assert inc["escalation_epoch"] == 1 and inc["escalation_round"] == 0 and inc["escalation_step"] == 0
    assert inc["escalation_state"] == "running" and inc["next_escalation_at"] == t0
    assert inc["alert_count"] == 1 and inc["first_alert_at"] == t0 and inc["last_alert_at"] == t0
    assert inc["title"] == "接口延迟升高" and inc["description"] == "P99 超过阈值"
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=?", (body["incident_id"],))
    assert len(jobs) == 1
    assert (jobs[0]["status"], jobs[0]["round"], jobs[0]["step"], jobs[0]["incident_epoch"], jobs[0]["due_at"]) == (
        "pending", 0, 0, 1, t0)
    alert = fetch("alerts", box.db_path, "id=?", (body["alert_id"],))[0]
    assert alert["event_id"] == "evt-1" and json_col(alert, "labels_json") == {"env": "prod"}
    detail = svc.get_incident(body["incident_id"])
    assert [e["kind"] for e in detail["events"]] == ["incident.triggered"]
    assert detail["events"][0]["actor"] == "ingest:test"
    audit = svc.audit_list()["items"]
    assert audit[0]["action"] == "incident.triggered" and audit[0]["target"] == body["incident_id"]
    assert svc.verify_audit() == {"ok": True, "checked": len(audit), "broken_at": None}


def test_default_severity_used_when_missing(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    payload = alert_payload(cat["service"]["id"])
    payload["severity"] = None
    status, body, _ = svc.ingest_alert(payload, actor="t", now=now + 100)
    assert status == 201 and body["severity"] == "medium"
    inc = fetch("incidents", box.db_path, "id=?", (body["incident_id"],))[0]
    assert inc["severity"] == "medium"


def test_duplicate_event_id_is_idempotent(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    first = svc.ingest_alert(alert_payload(cat["service"]["id"], event_id="evt-dup"), actor="t", now=now + 100)
    second = svc.ingest_alert(alert_payload(cat["service"]["id"], fingerprint="another", event_id="evt-dup"), actor="t", now=now + 200)
    assert first[0] == 201
    assert second[0] == 200 and second[2] is False
    assert second[1]["duplicate_event"] is True and second[1]["attached"] is False and second[1]["incident_created"] is False
    assert second[1]["incident_id"] == first[1]["incident_id"] and second[1]["alert_id"] == first[1]["alert_id"]
    assert len(fetch("alerts", box.db_path)) == 1
    assert len(fetch("incidents", box.db_path)) == 1
    inc = fetch("incidents", box.db_path, "id=?", (first[1]["incident_id"],))[0]
    assert inc["alert_count"] == 1


def test_same_fingerprint_merges_and_only_upgrades_severity(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid = cat["service"]["id"]
    p1 = alert_payload(sid, event_id="e1")
    p1["severity"] = None  # 服务默认 medium
    first = svc.ingest_alert(p1, actor="t", now=now + 100)
    inc_id = first[1]["incident_id"]
    second = svc.ingest_alert(alert_payload(sid, event_id="e2", title="延迟继续升高", severity="critical"), actor="t", now=now + 150)
    assert second[0] == 200
    assert second[1]["incident_created"] is False and second[1]["attached"] is True
    assert second[1]["incident_id"] == inc_id and second[1]["severity"] == "critical"
    third = svc.ingest_alert(alert_payload(sid, event_id="e3", severity="low"), actor="t", now=now + 180)
    assert third[0] == 200 and third[1]["severity"] == "critical"
    inc = fetch("incidents", box.db_path, "id=?", (inc_id,))[0]
    assert inc["alert_count"] == 3 and inc["severity"] == "critical"
    assert inc["title"] == "接口延迟升高"  # 标题保持首次告警
    assert inc["first_alert_at"] == now + 100 and inc["last_alert_at"] == now + 180 and inc["created_at"] == now + 100
    assert len(fetch("incidents", box.db_path)) == 1
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,))
    assert len(jobs) == 1  # 不因合并告警重复建升级任务
    events = svc.get_incident(inc_id)["events"]
    assert [e["kind"] for e in events] == ["incident.triggered", "alert.attached", "alert.attached"]
    assert events[1]["data"]["severity_upgraded"] is True and events[2]["data"]["severity_upgraded"] is False
    assert events[2]["data"]["alert_count"] == 3
    audit = svc.audit_list()["items"]
    assert [a["action"] for a in audit[:2]] == ["incident.alert_attached", "incident.alert_attached"]
    assert svc.verify_audit()["ok"] is True


def test_acknowledged_incident_absorbs_duplicate_without_new_job(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid = cat["service"]["id"]
    t0 = now + 100
    first = svc.ingest_alert(alert_payload(sid, event_id="e1"), actor="t", now=t0)
    inc_id = first[1]["incident_id"]
    svc.advance_escalations(t0)
    svc.ack_incident(inc_id, cat["users"][0]["id"], "处理中", now=t0 + 10)
    second = svc.ingest_alert(alert_payload(sid, event_id="e2", severity="critical"), actor="t", now=t0 + 20)
    assert second[0] == 200 and second[1]["attached"] is True
    assert second[1]["incident_id"] == inc_id and second[1]["status"] == "acknowledged"
    assert second[1]["severity"] == "critical" and second[1]["escalation_state"] == "cancelled"
    inc = fetch("incidents", box.db_path, "id=?", (inc_id,))[0]
    assert inc["status"] == "acknowledged" and inc["alert_count"] == 2 and inc["severity"] == "critical"
    assert fetch("escalation_jobs", box.db_path, "incident_id=? AND status='pending'", (inc_id,)) == []
    assert len(fetch("incidents", box.db_path)) == 1


def test_resolved_incident_does_not_absorb_new_alert(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid, uid = cat["service"]["id"], cat["users"][0]["id"]
    first = svc.ingest_alert(alert_payload(sid, event_id="e1"), actor="t", now=now + 100)
    old_id = first[1]["incident_id"]
    svc.resolve_incident(old_id, uid, "已恢复", now=now + 200)
    second = svc.ingest_alert(alert_payload(sid, event_id="e2", title="再次发生"), actor="t", now=now + 300)
    assert second[0] == 201 and second[1]["incident_created"] is True
    new_id = second[1]["incident_id"]
    assert new_id != old_id
    assert fetch("incidents", box.db_path, "id=?", (old_id,))[0]["alert_count"] == 1
    new_inc = fetch("incidents", box.db_path, "id=?", (new_id,))[0]
    assert new_inc["status"] == "triggered" and new_inc["alert_count"] == 1 and new_inc["next_escalation_at"] == now + 300
    assert len(fetch("escalation_jobs", box.db_path, "incident_id=? AND status='pending'", (new_id,))) == 1


def test_idempotency_key_replay_and_conflict(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    payload = alert_payload(cat["service"]["id"])
    status, body, replayed = svc.ingest_alert(payload, actor="t", now=now + 100, idempotency_key="idem-1")
    assert status == 201 and replayed is False
    audit_count = len(fetch("audit_log", box.db_path))
    payload_reordered = dict(reversed(list(payload.items())))
    s2, b2, r2 = svc.ingest_alert(payload_reordered, actor="t", now=now + 200, idempotency_key="idem-1")
    assert (s2, r2) == (201, True) and b2 == body
    assert len(fetch("alerts", box.db_path)) == 1 and len(fetch("incidents", box.db_path)) == 1
    assert len(fetch("audit_log", box.db_path)) == audit_count  # 重放不再写审计
    changed = dict(payload, title="不同的标题")
    with pytest.raises(Conflict) as exc:
        svc.ingest_alert(changed, actor="t", now=now + 300, idempotency_key="idem-1")
    assert exc.value.code == "idempotency_conflict"
    # 不同键、相同 event_id 仍走事件级去重
    with pytest.raises(Invalid) as exc:
        svc.ingest_alert(payload, actor="t", now=now, idempotency_key="")
    assert exc.value.code == "invalid_idempotency_key"
    with pytest.raises(Invalid) as exc:
        svc.ingest_alert(payload, actor="t", now=now, idempotency_key="k" * 129)
    assert exc.value.code == "invalid_idempotency_key"


def test_idempotency_and_event_dedupe_interaction(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid = cat["service"]["id"]
    payload = alert_payload(sid, event_id="same-event")
    first = svc.ingest_alert(payload, actor="t", now=now + 100, idempotency_key="k1")
    replay = svc.ingest_alert(payload, actor="t", now=now + 110, idempotency_key="k1")
    other_key = svc.ingest_alert(payload, actor="t", now=now + 120, idempotency_key="k2")
    assert first[2] is False and replay[2] is True and other_key[2] is False
    assert other_key[0] == 200 and other_key[1]["duplicate_event"] is True
    assert len(fetch("alerts", box.db_path)) == 1


def test_disabled_and_unknown_service(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid = cat["service"]["id"]
    svc.update_service(sid, {"enabled": False}, actor="t", now=now + 1)
    with pytest.raises(Conflict) as exc:
        svc.ingest_alert(alert_payload(sid), actor="t", now=now + 2)
    assert exc.value.code == "service_disabled"
    with pytest.raises(NotFound) as exc:
        svc.ingest_alert(alert_payload("svc_missing"), actor="t", now=now + 3)
    assert exc.value.code == "service_not_found"
    assert fetch("incidents", box.db_path) == []


def test_alert_validation_errors(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid = cat["service"]["id"]
    cases = [
        ({"service_id": ""}, "invalid_service"),
        ({"fingerprint": ""}, "invalid_fingerprint"),
        ({"fingerprint": "x" * 129}, "invalid_fingerprint"),
        ({"title": ""}, "invalid_title"),
        ({"title": "x" * 201}, "invalid_title"),
        ({"description": "x" * 4001}, "invalid_description"),
        ({"severity": "urgent"}, "invalid_severity"),
        ({"labels": ["a"]}, "invalid_labels"),
        ({"labels": {f"k{i}": "v" for i in range(31)}}, "invalid_labels"),
        ({"labels": {"k": 1}}, "invalid_labels"),
        ({"labels": {"k" * 65: "v"}}, "invalid_labels"),
        ({"labels": {"k": "v" * 201}}, "invalid_labels"),
        ({"event_id": "e" * 129}, "invalid_event_id"),
    ]
    for patch, code in cases:
        payload = alert_payload(sid)
        payload.update(patch)
        with pytest.raises(Invalid) as exc:
            svc.ingest_alert(payload, actor="t", now=now + 1)
        assert exc.value.code == code, patch
    assert fetch("incidents", box.db_path) == [] and fetch("alerts", box.db_path) == []


def test_labels_boundaries_accepted_and_stored(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    labels = {f"k{i}": "v" * 200 for i in range(29)}
    labels["k" * 64] = "ok"
    status, body, _ = svc.ingest_alert(alert_payload(cat["service"]["id"], labels=labels), actor="t", now=now + 1)
    assert status == 201
    alert = fetch("alerts", box.db_path, "id=?", (body["alert_id"],))[0]
    assert json_col(alert, "labels_json") == labels


def test_alert_without_description_and_labels_defaults(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    payload = {"service_id": cat["service"]["id"], "fingerprint": "fp-min", "title": "最小告警"}
    status, body, _ = svc.ingest_alert(payload, actor="t", now=now + 1)
    assert status == 201 and body["severity"] == "medium"
    detail = svc.get_incident(body["incident_id"])
    assert detail["incident"]["description"] == ""
    assert detail["alerts"][0]["labels"] == {}
