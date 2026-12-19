from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from conftest import BASE_NOW
from helpers import make_catalog
from tocsin.errors import Conflict, Invalid, NotFound
from tocsin.schedules import resolve_oncall, rotation_window, validate_timezone


def ts(y, mo, d, h=0, mi=0, tz="Asia/Shanghai"):
    return datetime(y, mo, d, h, mi, tzinfo=ZoneInfo(tz)).timestamp()


@pytest.fixture
def sched(box):
    svc, now = box.svc, BASE_NOW
    people = [
        svc.create_user("甲", "jia@example.com", "Asia/Shanghai", actor="t", now=now),
        svc.create_user("乙", "yi@example.com", "Asia/Shanghai", actor="t", now=now + 1),
        svc.create_user("丙", "bing@example.com", "Asia/Shanghai", actor="t", now=now + 2),
    ]
    schedule = svc.create_schedule(
        "主值班", "Asia/Shanghai", "daily", 9, 0, 0, "2026-12-01",
        [people[0]["id"], people[1]["id"], people[2]["id"]], actor="t", now=now + 3,
    )
    return {"svc": svc, "people": people, "schedule": schedule, "ids": [p["id"] for p in people]}


def test_daily_rotation_boundaries_and_cycle(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    cases = [
        (ts(2026, 12, 1, 9, 0), 0, ids[0]),
        (ts(2026, 12, 1, 23, 59), 0, ids[0]),
        (ts(2026, 12, 2, 8, 59), 0, ids[0]),
        (ts(2026, 12, 2, 9, 0), 1, ids[1]),
        (ts(2026, 12, 3, 9, 1), 2, ids[2]),
        (ts(2026, 12, 4, 9, 0), 3, ids[0]),
    ]
    for at, shift, uid in cases:
        view = resolve_oncall(svc.db.conn(), sid, at)
        assert view["current"]["responder"]["id"] == uid
        assert view["current"]["shift_index"] == shift
        assert view["current"]["source"] == "rotation"


def test_daily_period_bounds(sched):
    svc, sid = sched["svc"], sched["schedule"]["id"]
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 8, 59))
    assert view["period"]["start_at"] == ts(2026, 12, 1, 9, 0)
    assert view["period"]["end_at"] == ts(2026, 12, 2, 9, 0)
    assert view["next_change_at"] == ts(2026, 12, 2, 9, 0)
    assert view["next_responder"]["id"] == sched["ids"][1]
    assert view["upcoming"][0]["at"] == ts(2026, 12, 2, 9, 0)
    assert view["upcoming"][0]["source"] == "rotation"


def test_daily_boundary_in_utc(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    # Asia/Shanghai 09:00 == UTC 01:00
    assert resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 0, 59, "UTC"))["current"]["responder"]["id"] == ids[0]
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 1, 0, "UTC"))
    assert view["current"]["responder"]["id"] == ids[1]
    assert view["period"]["start_at"] == ts(2026, 12, 2, 1, 0, "UTC")


def test_weekly_rotation_and_period(box):
    svc, now = box.svc, BASE_NOW
    a = svc.create_user("甲", "a@example.com", "UTC", actor="t", now=now)
    b = svc.create_user("乙", "b@example.com", "UTC", actor="t", now=now)
    sch = svc.create_schedule("周值班", "UTC", "weekly", 1, 0, 0, "2026-11-30", [a["id"], b["id"]], actor="t", now=now)
    sid = sch["id"]
    v_before = resolve_oncall(svc.db.conn(), sid, ts(2026, 11, 30, 0, 59, "UTC"))
    assert v_before["current"]["responder"]["id"] == b["id"]  # 上一周，索引 -1
    v_start = resolve_oncall(svc.db.conn(), sid, ts(2026, 11, 30, 1, 0, "UTC"))
    assert v_start["current"]["responder"]["id"] == a["id"]
    assert v_start["period"]["end_at"] - v_start["period"]["start_at"] == 7 * 86400
    v_mid = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 3, 12, 0, "UTC"))
    assert v_mid["current"]["responder"]["id"] == a["id"]
    assert v_mid["next_change_at"] == ts(2026, 12, 7, 1, 0, "UTC")
    v_next = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 7, 1, 0, "UTC"))
    assert v_next["current"]["responder"]["id"] == b["id"]
    assert v_next["current"]["shift_index"] == 1


def test_weekly_anchor_weekday_mismatch_rejected(box):
    svc, now = box.svc, BASE_NOW
    a = svc.create_user("甲", "a@example.com", "UTC", actor="t", now=now)
    # 2026-12-01 是周二，不是周一
    with pytest.raises(Invalid) as exc:
        svc.create_schedule("周值班", "UTC", "weekly", 1, 0, 0, "2026-12-01", [a["id"]], actor="t", now=now)
    assert exc.value.code == "anchor_weekday_mismatch"


def test_weekly_any_monday_anchor_accepted(box):
    svc, now = box.svc, BASE_NOW
    a = svc.create_user("甲", "a@example.com", "UTC", actor="t", now=now)
    sch = svc.create_schedule("周值班", "UTC", "weekly", 1, 0, 0, "2026-11-23", [a["id"]], actor="t", now=now)
    view = resolve_oncall(svc.db.conn(), sch["id"], ts(2026, 11, 30, 2, 0, "UTC"))
    assert view["current"]["shift_index"] == 1


def test_daily_dst_spring_forward_period_23h(box):
    svc, now = box.svc, BASE_NOW
    a = svc.create_user("甲", "a@example.com", "America/New_York", actor="t", now=now)
    b = svc.create_user("乙", "b@example.com", "America/New_York", actor="t", now=now)
    sch = svc.create_schedule("NY", "America/New_York", "daily", 9, 0, 0, "2026-03-01", [a["id"], b["id"]], actor="t", now=now)
    row = svc.db.conn().execute("SELECT * FROM schedules WHERE id=?", (sch["id"],)).fetchone()
    at = ts(2026, 3, 7, 12, 0, "America/New_York")  # 夏令时切换前一天中午
    window = rotation_window(row, at)
    assert window["period_end_at"] - window["period_start_at"] == 23 * 3600
    view = resolve_oncall(svc.db.conn(), sch["id"], at)
    nxt = datetime.fromtimestamp(view["next_change_at"], tz=ZoneInfo("America/New_York"))
    assert (nxt.year, nxt.month, nxt.day, nxt.hour, nxt.minute) == (2026, 3, 8, 9, 0)


def test_daily_dst_fall_back_period_25h(box):
    svc, now = box.svc, BASE_NOW
    a = svc.create_user("甲", "a@example.com", "America/New_York", actor="t", now=now)
    b = svc.create_user("乙", "b@example.com", "America/New_York", actor="t", now=now)
    sch = svc.create_schedule("NY", "America/New_York", "daily", 9, 0, 0, "2026-03-01", [a["id"], b["id"]], actor="t", now=now)
    row = svc.db.conn().execute("SELECT * FROM schedules WHERE id=?", (sch["id"],)).fetchone()
    at = ts(2026, 10, 31, 12, 0, "America/New_York")
    window = rotation_window(row, at)
    assert window["period_end_at"] - window["period_start_at"] == 25 * 3600
    view = resolve_oncall(svc.db.conn(), sch["id"], at)
    nxt = datetime.fromtimestamp(view["next_change_at"], tz=ZoneInfo("America/New_York"))
    assert (nxt.year, nxt.month, nxt.day, nxt.hour) == (2026, 11, 1, 9)


def test_override_precedence_and_half_open_boundaries(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    svc.add_override(sid, ids[2], ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 12, 0), "顶班", actor="t", now=ts(2026, 12, 1, 12))
    conn = svc.db.conn()
    before = resolve_oncall(conn, sid, ts(2026, 12, 2, 9, 59))
    assert before["current"]["source"] == "rotation" and before["current"]["responder"]["id"] == ids[1]
    start = resolve_oncall(conn, sid, ts(2026, 12, 2, 10, 0))
    assert start["current"]["source"] == "override" and start["current"]["responder"]["id"] == ids[2]
    assert start["current"]["rotation_responder"]["id"] == ids[1]
    assert start["active_override"]["note"] == "顶班"
    inside = resolve_oncall(conn, sid, ts(2026, 12, 2, 11, 59))
    assert inside["current"]["source"] == "override"
    end = resolve_oncall(conn, sid, ts(2026, 12, 2, 12, 0))
    assert end["current"]["source"] == "rotation" and end["current"]["responder"]["id"] == ids[1]


def test_override_next_change_sequence(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    svc.add_override(sid, ids[2], ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 12, 0), "", actor="t", now=ts(2026, 12, 1, 12))
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 9, 0))
    assert view["current"]["responder"]["id"] == ids[1]
    assert view["next_change_at"] == ts(2026, 12, 2, 10, 0)
    assert view["next_responder"]["id"] == ids[2]
    seq = [(u["at"], u["responder"]["id"], u["source"]) for u in view["upcoming"]]
    assert seq[0] == (ts(2026, 12, 2, 10, 0), ids[2], "override")
    assert seq[1] == (ts(2026, 12, 2, 12, 0), ids[1], "rotation")
    assert seq[2] == (ts(2026, 12, 3, 9, 0), ids[2], "rotation")


def test_override_latest_created_wins(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    ts0 = ts(2026, 12, 1, 12)
    svc.add_override(sid, ids[2], ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 14, 0), "长顶班", actor="t", now=ts0)
    svc.add_override(sid, ids[1], ts(2026, 12, 2, 11, 0), ts(2026, 12, 2, 12, 0), "短顶班", actor="t", now=ts0 + 10)
    conn = svc.db.conn()
    assert resolve_oncall(conn, sid, ts(2026, 12, 2, 10, 30))["current"]["responder"]["id"] == ids[2]
    second = resolve_oncall(conn, sid, ts(2026, 12, 2, 11, 30))
    assert second["current"]["responder"]["id"] == ids[1]
    assert second["active_override"]["note"] == "短顶班"
    backed = resolve_oncall(conn, sid, ts(2026, 12, 2, 12, 30))
    assert backed["current"]["responder"]["id"] == ids[2]
    assert backed["active_override"]["note"] == "长顶班"
    after = resolve_oncall(conn, sid, ts(2026, 12, 2, 14, 0))
    assert after["current"]["source"] == "rotation" and after["current"]["responder"]["id"] == ids[1]
    view = resolve_oncall(conn, sid, ts(2026, 12, 2, 10, 30))
    seq = [(u["at"], u["responder"]["id"]) for u in view["upcoming"][:3]]
    assert seq == [
        (ts(2026, 12, 2, 11, 0), ids[1]),
        (ts(2026, 12, 2, 12, 0), ids[2]),
        (ts(2026, 12, 2, 14, 0), ids[1]),
    ]


def test_override_same_as_rotation_does_not_create_false_handoff(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    # 12-02 09:00 起轮值人为乙；让乙在同一时段顶班，不应制造虚假交接点
    svc.add_override(sid, ids[1], ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 11, 0), "", actor="t", now=ts(2026, 12, 1, 12))
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 10, 30))
    assert view["current"]["source"] == "override" and view["current"]["responder"]["id"] == ids[1]
    assert view["next_change_at"] == ts(2026, 12, 3, 9, 0)
    assert view["next_responder"]["id"] == ids[2]


def test_override_spanning_rotation_boundary(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    svc.add_override(sid, ids[2], ts(2026, 12, 2, 8, 0), ts(2026, 12, 2, 11, 0), "", actor="t", now=ts(2026, 12, 1, 12))
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 8, 30))
    assert view["current"]["responder"]["id"] == ids[2]
    assert view["current"]["rotation_responder"]["id"] == ids[0]
    # 09:00 轮值换成乙，但顶班仍在，实际换人推迟到 11:00
    assert view["next_change_at"] == ts(2026, 12, 2, 11, 0)
    assert view["next_responder"]["id"] == ids[1]


def test_override_temporary_restore(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    # 12-02 09:30 轮值人为乙；丙在 10:00-10:30 临时顶班，之后恢复为乙，次日 09:00 交给丙
    svc.add_override(sid, ids[2], ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 10, 30), "", actor="t", now=ts(2026, 12, 1, 12))
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 9, 30))
    seq = [(u["at"], u["responder"]["id"], u["source"]) for u in view["upcoming"][:3]]
    assert seq[0] == (ts(2026, 12, 2, 10, 0), ids[2], "override")
    assert seq[1] == (ts(2026, 12, 2, 10, 30), ids[1], "rotation")
    assert seq[2] == (ts(2026, 12, 3, 9, 0), ids[2], "rotation")


def test_horizon_limits_next_change(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    # 丙 顶班覆盖 80 天，期间轮值多次换人但都被顶班遮蔽
    svc.add_override(sid, ids[2], ts(2026, 12, 2, 10, 0), ts(2027, 2, 20, 10, 0), "", actor="t", now=ts(2026, 12, 1, 12))
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 2, 11, 0), horizon=86400)
    assert view["current"]["responder"]["id"] == ids[2]
    assert view["next_change_at"] is None
    assert view["upcoming"] == []


def test_add_override_validation(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid, uids = cat["schedule"]["id"], [u["id"] for u in cat["users"]]
    with pytest.raises(Invalid) as exc:
        svc.add_override(sid, uids[0], 2000, 1000, "", actor="t", now=now)
    assert exc.value.code == "invalid_override_window"
    with pytest.raises(Invalid) as exc:
        svc.add_override(sid, uids[0], 0, 91 * 86400, "", actor="t", now=now)
    assert exc.value.code == "invalid_override_window"
    with pytest.raises(Invalid) as exc:
        svc.add_override(sid, "usr_nope", 0, 100, "", actor="t", now=now)
    assert exc.value.code == "responder_not_found"
    with pytest.raises(Invalid) as exc:
        svc.add_override(sid, uids[0], 0, 100, "x" * 501, actor="t", now=now)
    assert exc.value.code == "invalid_note"
    with pytest.raises(NotFound):
        svc.add_override("sch_nope", uids[0], 0, 100, "", actor="t", now=now)
    svc.update_user(uids[0], {"active": False}, actor="t", now=now)
    with pytest.raises(Invalid) as exc:
        svc.add_override(sid, uids[0], 0, 100, "", actor="t", now=now)
    assert exc.value.code == "responder_inactive"


def test_delete_override_restores_rotation(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid, uids = cat["schedule"]["id"], [u["id"] for u in cat["users"]]
    start, end = ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 12, 0)
    ov = svc.add_override(sid, uids[2], start, end, "顶班", actor="t", now=now)
    assert resolve_oncall(svc.db.conn(), sid, start)["current"]["responder"]["id"] == uids[2]
    res = svc.delete_override(sid, ov["id"], actor="t", now=now + 1)
    assert res == {"deleted": True, "id": ov["id"]}
    assert resolve_oncall(svc.db.conn(), sid, start)["current"]["source"] == "rotation"
    with pytest.raises(NotFound):
        svc.delete_override(sid, ov["id"], actor="t", now=now + 2)


def test_schedule_validation_errors(box):
    svc, now = box.svc, BASE_NOW
    a = svc.create_user("甲", "a@example.com", "UTC", actor="t", now=now)
    base = dict(name="S", timezone="UTC", rotation_kind="daily", handoff_hour=9, handoff_minute=0,
                weekday=0, anchor_date="2026-12-01", participants=[a["id"]])
    bad_cases = [
        ({"timezone": "Mars/Phobos"}, Invalid, "invalid_timezone"),
        ({"timezone": "../UTC"}, Invalid, "invalid_timezone"),
        ({"rotation_kind": "monthly"}, Invalid, "invalid_rotation"),
        ({"handoff_hour": 24}, Invalid, "invalid_handoff"),
        ({"handoff_hour": True}, Invalid, "invalid_handoff"),
        ({"handoff_minute": 60}, Invalid, "invalid_handoff"),
        ({"rotation_kind": "weekly", "weekday": 7}, Invalid, "invalid_weekday"),
        ({"anchor_date": "2026/12/01"}, Invalid, "invalid_anchor_date"),
        ({"participants": []}, Invalid, "invalid_participants"),
        ({"participants": [a["id"], a["id"]]}, Invalid, "invalid_participants"),
        ({"participants": ["usr_nope"]}, Invalid, "participant_not_found"),
        ({"name": ""}, Invalid, "invalid_name"),
    ]
    for patch, exc_type, code in bad_cases:
        params = dict(base)
        params.update(patch)
        with pytest.raises(exc_type) as exc:
            svc.create_schedule(actor="t", now=now, **params)
        assert exc.value.code == code, patch
    svc.create_schedule(actor="t", now=now, **base)
    with pytest.raises(Conflict) as exc:
        svc.create_schedule(actor="t", now=now, **base)
    assert exc.value.code == "schedule_name_exists"


def test_validate_timezone_helpers():
    assert validate_timezone("Asia/Shanghai").key == "Asia/Shanghai"
    for bad in ["", "Mars/Phobos", "../UTC", "x" * 70]:
        with pytest.raises(Invalid):
            validate_timezone(bad)


def test_update_schedule_revision_and_participants(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid, uids = cat["schedule"]["id"], [u["id"] for u in cat["users"]]
    updated = svc.update_schedule(sid, {"handoff_hour": 10, "participants": [uids[2], uids[0]]}, actor="t", now=now + 5)
    assert updated["revision"] == 2
    assert [p["id"] for p in updated["participants"]] == [uids[2], uids[0]]
    # 10:00 之前仍是前一日 10:00 开始的班次（索引 17），17 % 2 == 1 → 甲（新顺序第二位）
    view = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 19, 9, 30))
    assert view["current"]["responder"]["id"] == uids[0]
    view2 = resolve_oncall(svc.db.conn(), sid, ts(2026, 12, 19, 10, 0))
    assert view2["current"]["responder"]["id"] == uids[2]
    with pytest.raises(Invalid) as exc:
        svc.update_schedule(sid, {}, actor="t", now=now)
    assert exc.value.code == "no_changes"
    with pytest.raises(Invalid) as exc:
        svc.update_schedule(sid, {"bogus": 1}, actor="t", now=now)
    assert exc.value.code == "invalid_fields"
    with pytest.raises(NotFound):
        svc.update_schedule("sch_nope", {"handoff_hour": 8}, actor="t", now=now)


def test_update_schedule_name_conflict_and_weekly_switch(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid, uids = cat["schedule"]["id"], [u["id"] for u in cat["users"]]
    other = svc.create_schedule("副值班", "UTC", "daily", 8, 0, 0, "2026-12-01", [uids[0]], actor="t", now=now)
    with pytest.raises(Conflict) as exc:
        svc.update_schedule(sid, {"name": "副值班"}, actor="t", now=now)
    assert exc.value.code == "schedule_name_exists"
    # 2026-12-01 是周二；改成 weekly 且 weekday=1（周二）可行
    updated = svc.update_schedule(sid, {"rotation_kind": "weekly", "weekday": 1}, actor="t", now=now)
    assert updated["rotation"]["kind"] == "weekly" and updated["rotation"]["weekday"] == 1
    with pytest.raises(Invalid) as exc:
        svc.update_schedule(sid, {"weekday": 0}, actor="t", now=now)
    assert exc.value.code == "anchor_weekday_mismatch"
    assert other["id"] != sid


def test_get_schedule_lists_overrides_and_oncall_all(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    sid, uids = cat["schedule"]["id"], [u["id"] for u in cat["users"]]
    ov = svc.add_override(sid, uids[2], 1000, 2000, "note", actor="t", now=now)
    full = svc.get_schedule(sid)
    assert full["overrides"][0]["id"] == ov["id"]
    assert svc.list_schedules()[0]["name"] == "主值班"
    allv = svc.oncall_all(1500)
    assert allv["at"] == 1500 and allv["schedules"][0]["current"]["responder"]["id"] == uids[2]
    with pytest.raises(NotFound):
        svc.oncall("sch_missing", 1500)


def test_override_responder_deactivated_still_resolves_with_flag(sched):
    svc, sid, ids = sched["svc"], sched["schedule"]["id"], sched["ids"]
    start, end = ts(2026, 12, 2, 10, 0), ts(2026, 12, 2, 12, 0)
    svc.add_override(sid, ids[2], start, end, "", actor="t", now=ts(2026, 12, 1, 12))
    svc.update_user(ids[2], {"active": False}, actor="t", now=ts(2026, 12, 1, 13))
    view = resolve_oncall(svc.db.conn(), sid, start)
    assert view["current"]["responder"]["id"] == ids[2]
    assert view["current"]["responder"]["active"] is False
