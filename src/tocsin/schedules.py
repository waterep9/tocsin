"""值班表：按时区轮值 + 临时顶班（override）+ 下一次交接点计算。

轮值边界按值班表所在时区（IANA）的本地墙上时间计算：
- daily：每天 `handoff_hour:handoff_minute` 交接，班次序号 = (班次起始日 - anchor_date).days；
- weekly：每周 `weekday`（0=周一）的 `handoff_hour:handoff_minute` 交接，
  anchor_date 必须落在该 weekday，班次序号 = (班次起始日 - anchor_date).days // 7；
- 班次起始日转换为 UTC 时间戳时使用 ZoneInfo，因此跨夏令时切换时区偏移自动正确；
- 顶班 override 优先级高于轮值；多个顶班重叠时 `created_at` 最新者生效（同刻按 id 降序）。
"""

from __future__ import annotations

import sqlite3
from datetime import date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from .errors import Invalid, NotFound

DAY = 86400.0
DEFAULT_HORIZON = 90 * DAY


def validate_timezone(name: str) -> ZoneInfo:
    if not isinstance(name, str) or not name or len(name) > 64:
        raise Invalid("invalid_timezone", "timezone 必须是合法的 IANA 时区名")
    try:
        return ZoneInfo(name)
    except Exception:
        raise Invalid("invalid_timezone", f"未知时区: {name}")


def _local_ts(day: date, hour: int, minute: int, tz: ZoneInfo) -> float:
    return datetime.combine(day, time(hour, minute), tzinfo=tz).timestamp()


def rotation_window(schedule: Any, at: float) -> dict[str, Any]:
    """返回 `at` 所在班次的序号、起始和结束 UTC 时间戳。"""
    tz = validate_timezone(schedule["timezone"])
    local = datetime.fromtimestamp(float(at), tz=tz)
    hour, minute = int(schedule["handoff_hour"]), int(schedule["handoff_minute"])
    anchor = date.fromisoformat(schedule["anchor_date"])

    if schedule["rotation_kind"] == "daily":
        candidate = datetime.combine(local.date(), time(hour, minute), tzinfo=tz)
        start_day = local.date() - timedelta(days=1) if local < candidate else local.date()
        index = (start_day - anchor).days
        next_day = start_day + timedelta(days=1)
    else:
        weekday = int(schedule["weekday"])
        delta = (local.weekday() - weekday) % 7
        start_day = local.date() - timedelta(days=delta)
        candidate = datetime.combine(start_day, time(hour, minute), tzinfo=tz)
        if local < candidate:
            start_day -= timedelta(days=7)
        index = (start_day - anchor).days // 7
        next_day = start_day + timedelta(days=7)

    return {
        "shift_index": index,
        "period_start_at": _local_ts(start_day, hour, minute, tz),
        "period_end_at": _local_ts(next_day, hour, minute, tz),
    }


def _public_user(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "timezone": row["timezone"],
        "active": bool(row["active"]),
    }


def _override_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "schedule_id": row["schedule_id"],
        "responder_id": row["responder_id"],
        "start_at": row["start_at"],
        "end_at": row["end_at"],
        "note": row["note"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
    }


def load_schedule(conn: sqlite3.Connection, schedule_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM schedules WHERE id=?", (schedule_id,)).fetchone()
    if not row:
        raise NotFound("schedule_not_found", f"值班表不存在: {schedule_id}")
    participants = [
        _public_user(r)
        for r in conn.execute(
            "SELECT u.* FROM schedule_participants p JOIN users u ON u.id = p.user_id "
            "WHERE p.schedule_id=? ORDER BY p.position",
            (schedule_id,),
        ).fetchall()
    ]
    return {
        "id": row["id"],
        "name": row["name"],
        "timezone": row["timezone"],
        "revision": row["revision"],
        "rotation": {
            "kind": row["rotation_kind"],
            "handoff_hour": row["handoff_hour"],
            "handoff_minute": row["handoff_minute"],
            "weekday": row["weekday"],
            "anchor_date": row["anchor_date"],
        },
        "participants": participants,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _effective(schedule: Any, participants: list[dict[str, Any]], overrides: list[dict[str, Any]], at: float) -> dict[str, Any]:
    window = rotation_window(schedule, at)
    rotation_responder = participants[window["shift_index"] % len(participants)]
    covering = [o for o in overrides if o["start_at"] <= at < o["end_at"]]
    if covering:
        chosen = max(covering, key=lambda o: (o["created_at"], o["id"]))
        return {
            "responder": chosen["responder"],
            "source": "override",
            "override_id": chosen["id"],
            "override": chosen["record"],
            "rotation_responder": rotation_responder,
            "shift_index": window["shift_index"],
            "period_start_at": window["period_start_at"],
            "period_end_at": window["period_end_at"],
        }
    return {
        "responder": rotation_responder,
        "source": "rotation",
        "override_id": None,
        "override": None,
        "rotation_responder": rotation_responder,
        "shift_index": window["shift_index"],
        "period_start_at": window["period_start_at"],
        "period_end_at": window["period_end_at"],
    }


def resolve_oncall(conn: sqlite3.Connection, schedule_id: str, at: float,
                   horizon: float = DEFAULT_HORIZON, max_upcoming: int = 10) -> dict[str, Any]:
    """解析 `at` 时刻的值班人，并给出下一次真正换人的时间与后续变更列表。"""
    row = conn.execute("SELECT * FROM schedules WHERE id=?", (schedule_id,)).fetchone()
    if not row:
        raise NotFound("schedule_not_found", f"值班表不存在: {schedule_id}")
    schedule = load_schedule(conn, schedule_id)
    participants = schedule["participants"]
    if not participants:
        raise Invalid("schedule_empty", "值班表没有参与轮值的人员")

    override_rows = conn.execute(
        "SELECT * FROM schedule_overrides WHERE schedule_id=? ORDER BY start_at ASC", (schedule_id,)
    ).fetchall()
    users = {u["id"]: u for u in participants}
    for r in override_rows:
        if r["responder_id"] not in users:
            urow = conn.execute("SELECT * FROM users WHERE id=?", (r["responder_id"],)).fetchone()
            if urow:
                users[urow["id"]] = _public_user(urow)
    overrides: list[dict[str, Any]] = []
    for r in override_rows:
        rec = _override_dict(r)
        overrides.append({"id": r["id"], "start_at": r["start_at"], "end_at": r["end_at"],
                          "created_at": r["created_at"], "responder": users.get(r["responder_id"]),
                          "record": rec})
    overrides = [o for o in overrides if o["responder"] is not None]

    current = _effective(row, participants, overrides, at)

    boundaries: set[float] = {current["period_end_at"]}
    limit = at + horizon
    for o in overrides:
        for t in (o["start_at"], o["end_at"]):
            if at < t <= limit:
                boundaries.add(t)
    upcoming: list[dict[str, Any]] = []
    prev_id = current["responder"]["id"]
    for t in sorted(boundaries):
        eff = _effective(row, participants, overrides, t)
        if eff["responder"]["id"] != prev_id:
            upcoming.append({
                "at": t,
                "responder": eff["responder"],
                "source": eff["source"],
                "override_id": eff["override_id"],
            })
            prev_id = eff["responder"]["id"]
            if len(upcoming) >= max_upcoming:
                break

    next_change = upcoming[0] if upcoming else None
    return {
        "schedule": schedule,
        "at": float(at),
        "current": {
            "responder": current["responder"],
            "source": current["source"],
            "override_id": current["override_id"],
            "override": current["override"],
            "rotation_responder": current["rotation_responder"],
            "shift_index": current["shift_index"],
        },
        "period": {"start_at": current["period_start_at"], "end_at": current["period_end_at"]},
        "active_override": current["override"],
        "next_change_at": next_change["at"] if next_change else None,
        "next_responder": next_change["responder"] if next_change else None,
        "upcoming": upcoming,
    }
