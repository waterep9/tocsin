import pytest

from conftest import BASE_NOW
from helpers import alert_payload, exec_sql, fetch, make_catalog
from tocsin.errors import Conflict, Invalid, NotFound
from tocsin.ids import new_id


def setup_case(box, *, wait=300, rounds=2, steps=None):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now, wait=wait, rounds=rounds)
    if steps is not None:
        svc.update_policy(cat["policy"]["id"], {"steps": steps, "rounds": rounds}, actor="t", now=now + 20)
    return cat


def trigger(svc, cat, t0, fingerprint="fp-1", **kw):
    payload = alert_payload(cat["service"]["id"], fingerprint=fingerprint, **kw)
    status, body, _ = svc.ingest_alert(payload, actor="t", now=t0)
    assert status == 201
    return body["incident_id"]


def test_advance_first_step_and_due_time(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    early = svc.advance_escalations(t0 - 0.1)
    assert early["processed"] == 0 and fetch("notifications", box.db_path) == []
    counts = svc.advance_escalations(t0)
    assert counts == {"processed": 1, "notified": 1, "unresolved": 0, "scheduled": 1, "exhausted": 0,
                      "cancelled": 0, "skipped": 0}
    notifs = fetch("notifications", box.db_path)
    assert len(notifs) == 1
    n = notifs[0]
    expected = svc.oncall(cat["schedule"]["id"], t0)["current"]["responder"]
    assert n["responder_id"] == expected["id"] and n["target_type"] == "schedule"
    assert n["target_id"] == cat["schedule"]["id"] and n["step"] == 1 and n["round"] == 1
    assert n["status"] == "recorded" and n["attempts"] == 0 and n["webhook_url"] == ""
    payload = __import__("json").loads(n["payload_json"])
    assert payload["incident_id"] == inc_id and payload["step"] == 1 and payload["round"] == 1
    assert payload["message"] == "[HIGH] 接口延迟升高（第 1 轮 · 第 1 步）"
    assert payload["responder"]["id"] == expected["id"]
    inc = fetch("incidents", box.db_path, "id=?", (inc_id,))[0]
    # escalation_round/escalation_step 是「下一个待执行步骤」的 0 基游标
    assert inc["escalation_round"] == 1 and inc["escalation_step"] == 0
    assert inc["next_escalation_at"] == t0 + 300 and inc["escalation_state"] == "running"
    jobs = sorted(fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,)),
                  key=lambda j: (j["round"], j["step"]))
    assert [(j["status"], j["round"], j["step"]) for j in jobs] == [("done", 0, 0), ("pending", 1, 0)]
    assert jobs[1]["due_at"] == t0 + 300
    assert jobs[0]["finished_at"] == t0
    events = svc.get_incident(inc_id)["events"]
    assert [e["kind"] for e in events] == ["incident.triggered", "escalation.notified"]
    assert events[1]["data"]["delivery_status"] == "recorded"
    assert svc.audit_list()["items"][0]["action"] == "escalation.step"
    assert svc.advance_escalations(t0)["processed"] == 0  # 重复推进安全
    assert len(fetch("notifications", box.db_path)) == 1
    assert svc.metrics.get("tocsin_escalation_steps_total", {"result": "notified"}) == 1


def test_multi_round_exhaustion(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    p = svc.update_policy(cat["policy"]["id"], {"rounds": 2, "steps": [
        {"target_type": "schedule", "target_id": cat["schedule"]["id"], "wait_sec": 100},
        {"target_type": "user", "target_id": cat["users"][0]["id"], "wait_sec": 200},
    ]}, actor="t", now=now + 20)
    assert p["revision"] == 2
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    assert svc.advance_escalations(t0)["scheduled"] == 1
    assert svc.advance_escalations(t0 + 99)["processed"] == 0
    assert svc.advance_escalations(t0 + 100)["scheduled"] == 1
    assert svc.advance_escalations(t0 + 300)["scheduled"] == 1
    final = svc.advance_escalations(t0 + 400)
    assert final["exhausted"] == 1 and final["scheduled"] == 0 and final["processed"] == 1
    notifs = fetch("notifications", box.db_path, "incident_id=? ORDER BY created_at, rowid", (inc_id,))
    assert [(n["round"], n["step"], n["target_type"], n["responder_id"]) for n in notifs] == [
        (1, 1, "schedule", svc.oncall(cat["schedule"]["id"], t0)["current"]["responder"]["id"]),
        (1, 2, "user", cat["users"][0]["id"]),
        (2, 1, "schedule", svc.oncall(cat["schedule"]["id"], t0 + 300)["current"]["responder"]["id"]),
        (2, 2, "user", cat["users"][0]["id"]),
    ]
    assert [n["created_at"] for n in notifs] == [t0, t0 + 100, t0 + 300, t0 + 400]
    inc = fetch("incidents", box.db_path, "id=?", (inc_id,))[0]
    assert inc["escalation_state"] == "exhausted" and inc["next_escalation_at"] is None
    assert inc["status"] == "triggered" and inc["escalation_epoch"] == 1
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,))
    assert len(jobs) == 4 and all(j["status"] == "done" for j in jobs)
    events = svc.get_incident(inc_id)["events"]
    assert events[-1]["kind"] == "escalation.exhausted" and events[-1]["data"] == {"rounds": 2, "steps_per_round": 2}
    assert svc.advance_escalations(t0 + 99999)["processed"] == 0


def test_schedule_target_resolves_override_live(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=100, rounds=2)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    svc.advance_escalations(t0)
    first = fetch("notifications", box.db_path, "incident_id=?", (inc_id,))[0]
    assert first["status"] == "recorded" and first["round"] == 1 and first["step"] == 1
    svc.add_override(cat["schedule"]["id"], cat["users"][2]["id"], t0 + 100, t0 + 500, "顶班", actor="t", now=t0 + 50)
    svc.advance_escalations(t0 + 100)
    notifs = fetch("notifications", box.db_path, "incident_id=? ORDER BY created_at, rowid", (inc_id,))
    assert len(notifs) == 2
    assert notifs[1]["responder_id"] == cat["users"][2]["id"]
    assert notifs[1]["round"] == 2 and notifs[1]["step"] == 1


def test_policy_snapshot_immutable_for_existing_incident(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=100, rounds=2)
    t0 = now + 1000
    inc_a = trigger(svc, cat, t0, fingerprint="old")
    svc.advance_escalations(t0)
    svc.update_policy(cat["policy"]["id"], {"name": "改版策略", "rounds": 1, "steps": [
        {"target_type": "user", "target_id": cat["users"][1]["id"], "wait_sec": 1000},
    ]}, actor="t", now=t0 + 50)
    # 旧事件继续按 v1 快照执行第二轮的值班表步骤
    svc.advance_escalations(t0 + 100)
    old_notifs = fetch("notifications", box.db_path, "incident_id=? ORDER BY created_at, rowid", (inc_a,))
    assert len(old_notifs) == 2
    assert old_notifs[1]["target_type"] == "schedule" and old_notifs[1]["round"] == 2 and old_notifs[1]["step"] == 1
    assert old_notifs[1]["responder_id"] == svc.oncall(cat["schedule"]["id"], t0 + 100)["current"]["responder"]["id"]
    # 旧事件第 2 轮（最后一轮）在 t0+100 结束即耗尽
    old_inc = fetch("incidents", box.db_path, "id=?", (inc_a,))[0]
    assert old_inc["escalation_state"] == "exhausted" and old_inc["policy_revision"] == 1
    assert fetch("escalation_jobs", box.db_path, "incident_id=? AND status='pending'", (inc_a,)) == []
    # 新事件钉住 v2：单人单轮，直接通知乙并在一步后耗尽
    inc_b = trigger(svc, cat, t0 + 150, fingerprint="new")
    detail_b = svc.get_incident(inc_b)["incident"]
    assert detail_b["policy_revision"] == 2 and detail_b["policy_snapshot"]["name"] == "改版策略"
    assert detail_b["policy_snapshot"]["rounds"] == 1
    svc.advance_escalations(t0 + 150)
    new_notifs = fetch("notifications", box.db_path, "incident_id=?", (inc_b,))
    assert len(new_notifs) == 1 and new_notifs[0]["target_type"] == "user"
    assert new_notifs[0]["responder_id"] == cat["users"][1]["id"] and new_notifs[0]["step"] == 1 and new_notifs[0]["round"] == 1
    assert fetch("incidents", box.db_path, "id=?", (inc_b,))[0]["escalation_state"] == "exhausted"
    # 两个事件都已耗尽，之后推进无事可做，且旧事件仍保持 v1 快照语义
    later = svc.advance_escalations(t0 + 200)
    assert later["processed"] == 0 and later["exhausted"] == 0
    assert fetch("incidents", box.db_path, "id=?", (inc_a,))[0]["escalation_state"] == "exhausted"
    assert fetch("incidents", box.db_path, "id=?", (inc_a,))[0]["policy_revision"] == 1


def test_inactive_user_target_unresolved_then_next_step(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    svc.update_policy(cat["policy"]["id"], {"rounds": 1, "steps": [
        {"target_type": "user", "target_id": cat["users"][0]["id"], "wait_sec": 50},
        {"target_type": "user", "target_id": cat["users"][1]["id"], "wait_sec": 50},
    ]}, actor="t", now=now)
    svc.update_user(cat["users"][0]["id"], {"active": False}, actor="t", now=now)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    first = svc.advance_escalations(t0)
    assert first["unresolved"] == 1 and first["notified"] == 0 and first["scheduled"] == 1
    assert fetch("notifications", box.db_path) == []
    events = svc.get_incident(inc_id)["events"]
    assert events[-1]["kind"] == "escalation.unresolved" and events[-1]["data"]["reason"] == "responder_inactive"
    second = svc.advance_escalations(t0 + 50)
    assert second["notified"] == 1 and second["exhausted"] == 1
    notifs = fetch("notifications", box.db_path)
    assert len(notifs) == 1 and notifs[0]["responder_id"] == cat["users"][1]["id"] and notifs[0]["step"] == 2
    assert svc.audit_list()["items"][0]["detail"]["result"] == "notified"
    assert any(a["detail"].get("result") == "unresolved" for a in svc.audit_list()["items"])


def test_inactive_schedule_responder_unresolved(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=50, rounds=1)
    t0 = now + 1000
    oncall_uid = svc.oncall(cat["schedule"]["id"], t0)["current"]["responder"]["id"]
    svc.update_user(oncall_uid, {"active": False}, actor="t", now=t0 - 10)
    inc_id = trigger(svc, cat, t0)
    res = svc.advance_escalations(t0)
    assert res["unresolved"] == 1 and res["exhausted"] == 1 and res["notified"] == 0
    assert fetch("notifications", box.db_path) == []
    events = svc.get_incident(inc_id)["events"]
    assert events[1]["kind"] == "escalation.unresolved" and events[1]["data"]["reason"] == "responder_inactive"
    assert fetch("incidents", box.db_path, "id=?", (inc_id,))[0]["escalation_state"] == "exhausted"


def test_ack_stops_future_escalation_and_cancels_job(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    svc.advance_escalations(t0)
    t_ack = t0 + 50
    res = svc.ack_incident(inc_id, cat["users"][1]["id"], "已接管", actor="t", now=t_ack)
    assert res["status"] == "acknowledged" and res["acked_by"] == cat["users"][1]["id"] and res["acked_at"] == t_ack
    assert res["escalation_state"] == "cancelled" and res["next_escalation_at"] is None
    assert res["escalation_epoch"] == 2 and res["cancelled_jobs"] == 1 and res["cancelled_notifications"] == 0
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=? ORDER BY created_at, rowid", (inc_id,))
    assert [j["status"] for j in jobs] == ["done", "cancelled"]
    assert jobs[1]["finished_at"] == t_ack
    later = svc.advance_escalations(t0 + 300)
    assert later["processed"] == 0
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_id,))) == 1
    events = svc.get_incident(inc_id)["events"]
    assert events[-1]["kind"] == "incident.acknowledged" and events[-1]["data"]["by"] == cat["users"][1]["id"]
    assert events[-1]["data"]["note"] == "已接管" and events[-1]["data"]["cancelled_jobs"] == 1
    with pytest.raises(Conflict) as exc:
        svc.ack_incident(inc_id, cat["users"][0]["id"], now=t_ack + 1)
    assert exc.value.code == "already_acknowledged"
    with pytest.raises(NotFound):
        svc.ack_incident("inc_missing", cat["users"][0]["id"], now=t_ack)
    with pytest.raises(Invalid) as exc:
        svc.ack_incident(inc_id, "usr_missing", now=t_ack)
    assert exc.value.code == "responder_not_found"
    assert svc.verify_audit()["ok"] is True


def test_ack_after_due_but_before_worker_cancels_pending_job(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=3)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    svc.advance_escalations(t0)
    res = svc.ack_incident(inc_id, cat["users"][0]["id"], "", now=t0 + 500)
    assert res["cancelled_jobs"] == 1
    assert svc.advance_escalations(t0 + 500)["processed"] == 0
    jobs = fetch("escalation_jobs", box.db_path, "incident_id=?", (inc_id,))
    assert sorted(j["status"] for j in jobs) == ["cancelled", "done"]
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_id,))) == 1


def test_ack_cancels_pending_webhook_notifications(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    t0 = now + 1000
    oncall_uid = svc.oncall(cat["schedule"]["id"], t0)["current"]["responder"]["id"]
    svc.update_user(oncall_uid, {"webhook_url": "http://127.0.0.1:9/hook"}, actor="t", now=t0 - 10)
    inc_id = trigger(svc, cat, t0)
    svc.advance_escalations(t0)
    n = fetch("notifications", box.db_path, "incident_id=?", (inc_id,))[0]
    assert n["status"] == "pending" and n["webhook_url"] == "http://127.0.0.1:9/hook"
    res = svc.ack_incident(inc_id, cat["users"][0]["id"], "", now=t0 + 10)
    assert res["cancelled_jobs"] == 1 and res["cancelled_notifications"] == 1
    n2 = fetch("notifications", box.db_path, "incident_id=?", (inc_id,))[0]
    assert n2["status"] == "cancelled" and n2["lease_token"] is None
    calls = []
    out = svc.deliver_notifications(t0 + 20, sender=lambda *a: calls.append(a) or (200, None))
    assert out["claimed"] == 0 and calls == []


def test_race_orders_both_safe(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=4)
    # 顺序 A：到点后升级先跑，随后确认 —— 确认取消后续步骤，不再有第三轮
    t0 = now + 1000
    inc_a = trigger(svc, cat, t0, fingerprint="a")
    svc.advance_escalations(t0)
    t_due = t0 + 300
    svc.advance_escalations(t_due)
    before_ack = len(fetch("notifications", box.db_path, "incident_id=?", (inc_a,)))
    assert before_ack == 2
    ack_a = svc.ack_incident(inc_a, cat["users"][0]["id"], "", now=t_due + 1)
    assert ack_a["cancelled_jobs"] == 1
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_a,))) == 2
    assert svc.advance_escalations(t_due + 300)["processed"] == 0
    # 顺序 B：到点后先确认，升级线程迟到 —— 任务已取消，不产生通知
    inc_b = trigger(svc, cat, t0, fingerprint="b")
    svc.advance_escalations(t0)
    ack_b = svc.ack_incident(inc_b, cat["users"][0]["id"], "", now=t_due)
    assert ack_b["cancelled_jobs"] == 1
    assert svc.advance_escalations(t_due)["processed"] == 0
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_b,))) == 1
    assert fetch("incidents", box.db_path, "id=?", (inc_b,))[0]["escalation_epoch"] == 2


def test_stale_job_wrong_epoch_cancelled_without_side_effects(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    stale_id = new_id("job")
    with svc.db.write() as conn:
        conn.execute(
            "INSERT INTO escalation_jobs(id, incident_id, round, step, incident_epoch, due_at, status, created_at) "
            "VALUES (?,?,0,0,0,?,'pending',?)",
            (stale_id, inc_id, t0 - 10, t0 - 10),
        )
    res = svc.advance_escalations(t0)
    assert res["processed"] == 1 and res["cancelled"] == 1 and res["notified"] == 1
    stale = fetch("escalation_jobs", box.db_path, "id=?", (stale_id,))[0]
    assert stale["status"] == "cancelled" and stale["finished_at"] == t0
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_id,))) == 1
    assert svc.metrics.get("tocsin_escalation_steps_total", {"result": "stale_cancelled"}) == 1


def test_resolve_without_ack_notes_after_resolve(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    svc.advance_escalations(t0)
    res = svc.resolve_incident(inc_id, cat["users"][0]["id"], "已回滚", actor="t", now=t0 + 20)
    assert res["status"] == "resolved" and res["escalation_state"] == "cancelled" and res["cancelled_jobs"] == 1
    with pytest.raises(Conflict) as exc:
        svc.resolve_incident(inc_id, cat["users"][0]["id"], "", now=t0 + 21)
    assert exc.value.code == "already_resolved"
    note = svc.add_note(inc_id, "key:abc", "复盘：补充容量告警", now=t0 + 30)
    assert note["kind"] == "note.added" and note["actor"] == "key:abc"
    detail = svc.get_incident(inc_id)
    assert detail["incident"]["status"] == "resolved" and detail["incident"]["resolved_by"] == cat["users"][0]["id"]
    assert [e["kind"] for e in detail["events"]][-2:] == ["incident.resolved", "note.added"]
    with pytest.raises(Invalid) as exc:
        svc.add_note(inc_id, "key:abc", "   ", now=t0 + 31)
    assert exc.value.code == "invalid_note"
    with pytest.raises(Invalid) as exc:
        svc.add_note(inc_id, "key:abc", "x" * 2001, now=t0 + 31)
    assert exc.value.code == "invalid_note"
    with pytest.raises(NotFound):
        svc.add_note("inc_missing", "key:abc", "hi", now=t0)
    with pytest.raises(NotFound):
        svc.resolve_incident("inc_missing", cat["users"][0]["id"], "", now=t0)
    with pytest.raises(Invalid) as exc:
        svc.resolve_incident(inc_id, "usr_missing", "", now=t0)
    assert exc.value.code == "responder_not_found"
    with pytest.raises(Conflict) as exc:
        svc.ack_incident(inc_id, cat["users"][0]["id"], "", now=t0 + 33)
    assert exc.value.code == "incident_resolved"


def test_ack_and_resolve_responder_validation_on_triggered(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=1)
    inc_id = trigger(svc, cat, now + 1000)
    with pytest.raises(Invalid) as exc:
        svc.ack_incident(inc_id, "usr_missing", "", now=now + 1001)
    assert exc.value.code == "responder_not_found"
    with pytest.raises(Invalid) as exc:
        svc.ack_incident(inc_id, "", "", now=now + 1001)
    assert exc.value.code == "responder_required"
    svc.update_user(cat["users"][0]["id"], {"active": False}, actor="t", now=now + 1000)
    with pytest.raises(Invalid) as exc:
        svc.ack_incident(inc_id, cat["users"][0]["id"], "", now=now + 1001)
    assert exc.value.code == "responder_inactive"
    with pytest.raises(Invalid) as exc:
        svc.resolve_incident(inc_id, cat["users"][0]["id"], "", now=now + 1001)
    assert exc.value.code == "responder_inactive"
    # 仍处于 triggered，合法响应人可确认
    assert svc.ack_incident(inc_id, cat["users"][1]["id"], "", now=now + 1002)["status"] == "acknowledged"


def test_exhausted_then_ack_and_resolve_keep_exhausted_state(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=50, rounds=1)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    assert svc.advance_escalations(t0)["exhausted"] == 1
    ack = svc.ack_incident(inc_id, cat["users"][0]["id"], "", now=t0 + 10)
    assert ack["status"] == "acknowledged" and ack["escalation_state"] == "exhausted" and ack["cancelled_jobs"] == 0
    res = svc.resolve_incident(inc_id, cat["users"][0]["id"], "", now=t0 + 20)
    assert res["status"] == "resolved" and res["escalation_state"] == "exhausted"
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc_id,))) == 1


def test_incident_list_filters_and_pagination(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    svc.update_policy(cat["policy"]["id"], {"rounds": 1, "steps": [
        {"target_type": "user", "target_id": cat["users"][0]["id"], "wait_sec": 50},
    ]}, actor="t", now=now)
    svc2 = svc.create_service("ledger", "", cat["policy"]["id"], "low", actor="t", now=now + 1)
    t0 = now + 1000
    inc_a = trigger(svc, cat, t0, fingerprint="a", severity="critical")
    inc_b = trigger(svc, cat, t0 + 10, fingerprint="b", severity="high")
    inc_c = trigger(svc, cat, t0 + 20, fingerprint="c", severity="high")
    inc_d = trigger(svc, dict(cat, service=svc2), t0 + 30, fingerprint="d", severity="low")
    svc.ack_incident(inc_b, cat["users"][0]["id"], "", now=t0 + 40)
    svc.resolve_incident(inc_c, cat["users"][0]["id"], "", now=t0 + 50)
    all_items = svc.list_incidents()
    assert [i["id"] for i in all_items] == [inc_d, inc_c, inc_b, inc_a]
    assert all_items[0]["service_name"] == "ledger" and all_items[1]["service_name"] == "checkout"
    assert [i["id"] for i in svc.list_incidents(status="triggered")] == [inc_d, inc_a]
    assert [i["id"] for i in svc.list_incidents(status="acknowledged")] == [inc_b]
    assert [i["id"] for i in svc.list_incidents(service_id=cat["service"]["id"], severity="high")] == [inc_c, inc_b]
    assert [i["id"] for i in svc.list_incidents(limit=2, offset=1)] == [inc_c, inc_b]
    for kwargs, code in [
        ({"status": "bogus"}, "invalid_status"),
        ({"severity": "urgent"}, "invalid_severity"),
        ({"limit": 0}, "invalid_pagination"),
        ({"limit": 201}, "invalid_pagination"),
        ({"offset": -1}, "invalid_pagination"),
    ]:
        with pytest.raises(Invalid) as exc:
            svc.list_incidents(**kwargs)
        assert exc.value.code == code


def test_get_incident_detail_structure_and_404(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now, wait=100, rounds=2)
    t0 = now + 1000
    inc_id = trigger(svc, cat, t0)
    svc.advance_escalations(t0)
    detail = svc.get_incident(inc_id)
    assert set(detail.keys()) == {"incident", "events", "notifications", "jobs", "alerts"}
    inc = detail["incident"]
    assert inc["id"] == inc_id and inc["service_name"] == "checkout"
    assert inc["policy_snapshot"]["policy_id"] == cat["policy"]["id"]
    assert inc["policy_snapshot"]["rounds"] == 2 and len(inc["policy_snapshot"]["steps"]) == 1
    assert len(detail["notifications"]) == 1
    assert detail["notifications"][0]["payload"]["incident_id"] == inc_id
    assert detail["notifications"][0]["responder_name"] in ("甲", "乙")
    assert sorted(j["status"] for j in detail["jobs"]) == ["done", "pending"]
    assert len(detail["alerts"]) == 1 and detail["alerts"][0]["labels"] == {"env": "prod"}
    with pytest.raises(NotFound):
        svc.get_incident("inc_missing")


def test_overview_counts_and_oncall(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    t0 = now + 1000
    inc1 = trigger(svc, cat, t0, fingerprint="a", severity="critical")
    inc2 = trigger(svc, cat, t0 + 10, fingerprint="b", severity="high")
    inc3 = trigger(svc, cat, t0 + 20, fingerprint="c", severity="low")
    svc.advance_escalations(t0)
    svc.ack_incident(inc2, cat["users"][0]["id"], "", now=t0 + 30)
    svc.resolve_incident(inc3, cat["users"][0]["id"], "", now=t0 + 40)
    svc.add_override(cat["schedule"]["id"], cat["users"][2]["id"], t0 - 10, t0 + 1000, "", actor="t", now=t0 - 20)
    ov = svc.overview(t0 + 50)
    assert ov["generated_at"] == t0 + 50
    assert ov["incidents"]["total"] == 3 and ov["incidents"]["open"] == 2
    assert ov["incidents"]["status"] == {"triggered": 1, "acknowledged": 1, "resolved": 1}
    assert ov["incidents"]["open_by_severity"] == {"low": 0, "medium": 0, "high": 1, "critical": 1}
    assert ov["jobs"]["pending"] == 1  # inc1 第二轮待执行；inc2 已取消，inc3 已取消
    assert ov["notifications"]["status"]["recorded"] == 1
    assert ov["active_overrides"] == 1
    assert len(ov["oncall"]) == 1 and ov["oncall"][0]["current"]["responder"]["id"] == cat["users"][2]["id"]
    assert len(ov["recent_incidents"]) == 3 and ov["recent_incidents"][0]["id"] == inc3
    assert ov["catalog"] == {"users": 3, "services": 1, "policies": 1, "schedules": 1}
    _ = inc1


def test_audit_pagination_and_tamper_detection(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    inc_id = trigger(svc, cat, now + 1000)
    svc.advance_escalations(now + 1000)
    svc.ack_incident(inc_id, cat["users"][0]["id"], "", now=now + 1001)
    verify = svc.verify_audit()
    total = verify["checked"]
    assert verify == {"ok": True, "checked": total, "broken_at": None}
    page = svc.audit_list(limit=3, offset=1)
    assert page["total"] == total and len(page["items"]) == 3
    assert page["items"][0]["id"] == total - 1  # 最新一条是 id=total（确认），offset=1 后为 total-1（升级步进）
    assert page["items"][0]["action"] == "escalation.step"
    assert svc.audit_list(limit=1, offset=0)["items"][0]["action"] == "incident.acknowledged"
    for kwargs, code in [({"limit": 0}, "invalid_pagination"), ({"limit": 501}, "invalid_pagination"), ({"offset": -1}, "invalid_pagination")]:
        with pytest.raises(Invalid) as exc:
            svc.audit_list(**kwargs)
        assert exc.value.code == code
    target = fetch("audit_log", box.db_path, "action='incident.triggered'")[0]["id"]
    exec_sql(box.db_path, "UPDATE audit_log SET detail_json='{}' WHERE id=?", (target,))
    broken = svc.verify_audit()
    assert broken["ok"] is False and broken["broken_at"] == target and broken["checked"] == target


def test_metrics_text_gauges_and_counters(box):
    svc, now = box.svc, BASE_NOW
    cat = setup_case(box, wait=300, rounds=2)
    inc_id = trigger(svc, cat, now + 1000, severity="critical")
    svc.advance_escalations(now + 1000)
    text = svc.metrics_text(now + 1000)
    assert text.endswith("\n")
    assert '# TYPE tocsin_incidents_open gauge' in text
    assert 'tocsin_incidents_open{severity="critical"} 1' in text
    assert 'tocsin_incidents_open{severity="low"} 0' in text
    assert 'tocsin_incidents_status{status="triggered"} 1' in text
    assert "tocsin_escalation_jobs_pending 1" in text
    assert 'tocsin_notifications{status="recorded"} 1' in text
    assert '# TYPE tocsin_escalation_steps_total counter' in text
    assert 'tocsin_escalation_steps_total{result="notified"} 1' in text
    assert 'tocsin_notification_delivery_total{result="recorded"} 1' in text
    assert "tocsin_worker_ticks_total" in text
    _ = inc_id


def test_advance_limit_and_due_order(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    t0 = now + 1000
    inc1 = trigger(svc, cat, t0, fingerprint="a")
    inc2 = trigger(svc, cat, t0 + 1, fingerprint="b")
    inc3 = trigger(svc, cat, t0 + 2, fingerprint="c")
    first = svc.advance_escalations(t0 + 10, limit=1)
    assert first["processed"] == 1
    assert len(fetch("notifications", box.db_path, "incident_id=?", (inc1,))) == 1
    assert fetch("notifications", box.db_path, "incident_id=?", (inc2,)) == []
    rest = svc.advance_escalations(t0 + 10, limit=10)
    assert rest["processed"] == 2
    assert len(fetch("notifications", box.db_path)) == 3
    _ = inc3


def test_ack_note_validation(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    inc_id = trigger(svc, cat, now + 1000)
    with pytest.raises(Invalid) as exc:
        svc.ack_incident(inc_id, cat["users"][0]["id"], "x" * 2001, now=now + 1001)
    assert exc.value.code == "invalid_note"
    with pytest.raises(Invalid) as exc:
        svc.resolve_incident(inc_id, cat["users"][0]["id"], "x" * 2001, now=now + 1001)
    assert exc.value.code == "invalid_note"
