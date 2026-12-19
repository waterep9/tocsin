"""领域服务：目录（人员/服务/策略/值班表）、告警去重与事件生命周期、升级步进、通知投递编排。

所有改变状态的方法都接受可选 `now`（由可注入时钟提供），并在单个写事务内完成
「状态迁移 + 时间线 + 审计 + 队列/通知」的原子提交。
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import date
from typing import Any

from .audit import append_audit, verify_audit
from .clock import Clock
from .config import Settings
from .db import Database
from .errors import Conflict, Invalid, NotFound
from .ids import dumps, new_id
from .metrics import Metrics, MetricsRenderer
from .notifications import deliver_due, validate_webhook_url
from .schedules import load_schedule, resolve_oncall, validate_timezone
from .security import generate_key, normalize_scopes, verify_principal

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_IDEM_KEY = 128


def _user_out(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "timezone": row["timezone"],
        "webhook_url": row["webhook_url"],
        "active": bool(row["active"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _key_out(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "prefix": row["prefix"],
        "name": row["name"],
        "scopes": json.loads(row["scopes_json"]),
        "user_id": row["user_id"],
        "active": bool(row["active"]),
        "created_at": row["created_at"],
    }


def _policy_out(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "revision": row["revision"],
        "steps": json.loads(row["steps_json"]),
        "rounds": row["rounds"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _service_out(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "policy_id": row["policy_id"],
        "default_severity": row["default_severity"],
        "enabled": bool(row["enabled"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _override_out(row: sqlite3.Row) -> dict[str, Any]:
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


def _incident_out(row: sqlite3.Row, *, with_snapshot: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": row["id"],
        "service_id": row["service_id"],
        "fingerprint": row["fingerprint"],
        "title": row["title"],
        "description": row["description"],
        "severity": row["severity"],
        "status": row["status"],
        "policy_id": row["policy_id"],
        "policy_revision": row["policy_revision"],
        "escalation_epoch": row["escalation_epoch"],
        "escalation_round": row["escalation_round"],
        "escalation_step": row["escalation_step"],
        "escalation_state": row["escalation_state"],
        "next_escalation_at": row["next_escalation_at"],
        "alert_count": row["alert_count"],
        "first_alert_at": row["first_alert_at"],
        "last_alert_at": row["last_alert_at"],
        "acked_at": row["acked_at"],
        "acked_by": row["acked_by"],
        "resolved_at": row["resolved_at"],
        "resolved_by": row["resolved_by"],
        "revision": row["revision"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    keys = row.keys()
    if "service_name" in keys:
        data["service_name"] = row["service_name"]
    if with_snapshot:
        data["policy_snapshot"] = json.loads(row["policy_snapshot_json"])
    return data


class Service:
    def __init__(self, db: Database, clock: Clock | None = None, settings: Settings | None = None,
                 metrics: Metrics | None = None) -> None:
        self.db = db
        self.clock = clock or Clock()
        self.settings = settings or Settings()
        self.metrics = metrics or Metrics()
        # 预注册计数器的零值，保证 /metrics 在首个事件前也有稳定输出
        for result in ("notified", "unresolved", "stale_cancelled"):
            self.metrics.inc("tocsin_escalation_steps_total", {"result": result}, 0.0)
        for result in ("delivered", "retry", "dead", "lost", "recorded"):
            self.metrics.inc("tocsin_notification_delivery_total", {"result": result}, 0.0)
        for worker in ("escalation", "notification"):
            self.metrics.inc("tocsin_worker_ticks_total", {"worker": worker}, 0.0)

    def _now(self, now: float | None) -> float:
        return float(self.clock.now() if now is None else now)

    # ------------------------------------------------------------------ 人员
    def create_user(self, name: str, email: str, timezone: str = "UTC", webhook_url: str = "",
                    actor: str = "system", now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        name = str(name).strip()
        email = str(email).strip().lower()
        if not 1 <= len(name) <= 80:
            raise Invalid("invalid_name", "姓名长度必须在 1..80 之间")
        if not EMAIL_RE.match(email) or len(email) > 160:
            raise Invalid("invalid_email", "邮箱格式不正确")
        validate_timezone(timezone)
        webhook_url = (webhook_url or "").strip()
        if webhook_url:
            webhook_url = validate_webhook_url(webhook_url, self.settings.webhook_allow_hosts)
        uid = new_id("usr")
        with self.db.write() as conn:
            if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                raise Conflict("email_exists", f"邮箱已存在: {email}")
            conn.execute(
                "INSERT INTO users(id, name, email, timezone, webhook_url, active, created_at, updated_at) "
                "VALUES (?,?,?,?,?,1,?,?)",
                (uid, name, email, timezone, webhook_url, now, now),
            )
            append_audit(conn, now, actor, "user.created", uid, {"name": name, "email": email, "timezone": timezone})
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        return _user_out(row)

    def update_user(self, user_id: str, changes: dict[str, Any], actor: str = "system",
                    now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        allowed = {"name", "timezone", "webhook_url", "active"}
        unknown = set(changes) - allowed
        if unknown:
            raise Invalid("invalid_fields", f"不支持修改字段: {', '.join(sorted(unknown))}")
        if not changes:
            raise Invalid("no_changes", "没有需要更新的字段")
        with self.db.write() as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise NotFound("user_not_found", f"值班人不存在: {user_id}")
            sets: list[str] = []
            params: list[Any] = []
            changed: dict[str, Any] = {}
            if "name" in changes:
                if not isinstance(changes["name"], str):
                    raise Invalid("invalid_name", "姓名必须是字符串")
                name = changes["name"].strip()
                if not 1 <= len(name) <= 80:
                    raise Invalid("invalid_name", "姓名长度必须在 1..80 之间")
                sets.append("name=?"); params.append(name); changed["name"] = name
            if "timezone" in changes:
                tz = changes["timezone"]
                validate_timezone(tz)
                sets.append("timezone=?"); params.append(tz); changed["timezone"] = tz
            if "webhook_url" in changes:
                raw_url = changes["webhook_url"]
                if raw_url is not None and not isinstance(raw_url, str):
                    raise Invalid("invalid_webhook_url", "webhook_url 必须是字符串或 null")
                url = (raw_url or "").strip()
                if url:
                    url = validate_webhook_url(url, self.settings.webhook_allow_hosts)
                sets.append("webhook_url=?"); params.append(url); changed["webhook_url_set"] = bool(url)
            if "active" in changes:
                active = changes["active"]
                if not isinstance(active, bool):
                    raise Invalid("invalid_active", "active 必须是布尔值")
                sets.append("active=?"); params.append(1 if active else 0); changed["active"] = active
            sets.append("updated_at=?"); params.append(now)
            params.append(user_id)
            conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE id=?", params)
            append_audit(conn, now, actor, "user.updated", user_id, changed)
            row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return _user_out(row)

    def get_user(self, user_id: str) -> dict[str, Any]:
        row = self.db.conn().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise NotFound("user_not_found", f"值班人不存在: {user_id}")
        return _user_out(row)

    def list_users(self) -> list[dict[str, Any]]:
        rows = self.db.conn().execute("SELECT * FROM users ORDER BY created_at ASC, id ASC").fetchall()
        return [_user_out(r) for r in rows]

    # ------------------------------------------------------------------ 升级策略
    def _validate_steps(self, conn: sqlite3.Connection, steps: Any) -> list[dict[str, Any]]:
        if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
            raise Invalid("invalid_steps", "steps 必须是 1..10 个升级步骤")
        normalized: list[dict[str, Any]] = []
        for idx, raw in enumerate(steps, start=1):
            if not isinstance(raw, dict) or set(raw.keys()) != {"target_type", "target_id", "wait_sec"}:
                raise Invalid("invalid_steps", f"第 {idx} 步必须且只能包含 target_type/target_id/wait_sec")
            target_type = raw["target_type"]
            target_id = raw["target_id"]
            wait_sec = raw["wait_sec"]
            if target_type not in ("schedule", "user"):
                raise Invalid("invalid_steps", f"第 {idx} 步 target_type 必须是 schedule 或 user")
            if not isinstance(target_id, str) or not target_id:
                raise Invalid("invalid_steps", f"第 {idx} 步 target_id 不能为空")
            if isinstance(wait_sec, bool) or not isinstance(wait_sec, int) or not 1 <= wait_sec <= 86400:
                raise Invalid("invalid_steps", f"第 {idx} 步 wait_sec 必须是 1..86400 的整数")
            table = "schedules" if target_type == "schedule" else "users"
            if not conn.execute(f"SELECT 1 FROM {table} WHERE id=?", (target_id,)).fetchone():
                raise Invalid("target_not_found", f"第 {idx} 步目标不存在: {target_type}/{target_id}")
            normalized.append({"target_type": target_type, "target_id": target_id, "wait_sec": wait_sec})
        return normalized

    @staticmethod
    def _validate_rounds(rounds: Any) -> int:
        if isinstance(rounds, bool) or not isinstance(rounds, int) or not 1 <= rounds <= 5:
            raise Invalid("invalid_rounds", "rounds 必须是 1..5 的整数")
        return rounds

    def create_policy(self, name: str, steps: list[dict[str, Any]], rounds: int = 1, actor: str = "system",
                      now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        name = str(name).strip()
        if not 1 <= len(name) <= 80:
            raise Invalid("invalid_name", "策略名称长度必须在 1..80 之间")
        rounds = self._validate_rounds(rounds)
        pid = new_id("pol")
        with self.db.write() as conn:
            if conn.execute("SELECT 1 FROM policies WHERE name=?", (name,)).fetchone():
                raise Conflict("policy_name_exists", f"策略名称已存在: {name}")
            normalized = self._validate_steps(conn, steps)
            conn.execute(
                "INSERT INTO policies(id, name, revision, steps_json, rounds, created_at, updated_at) VALUES (?,?,1,?,?,?,?)",
                (pid, name, dumps(normalized), rounds, now, now),
            )
            append_audit(conn, now, actor, "policy.created", pid, {"name": name, "rounds": rounds, "steps": len(normalized)})
            row = conn.execute("SELECT * FROM policies WHERE id=?", (pid,)).fetchone()
        return _policy_out(row)

    def update_policy(self, policy_id: str, changes: dict[str, Any], actor: str = "system",
                      now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        allowed = {"name", "steps", "rounds"}
        unknown = set(changes) - allowed
        if unknown:
            raise Invalid("invalid_fields", f"不支持修改字段: {', '.join(sorted(unknown))}")
        if not changes:
            raise Invalid("no_changes", "没有需要更新的字段")
        with self.db.write() as conn:
            row = conn.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
            if not row:
                raise NotFound("policy_not_found", f"升级策略不存在: {policy_id}")
            name = row["name"]
            rounds = row["rounds"]
            steps = json.loads(row["steps_json"])
            if "name" in changes:
                name = str(changes["name"]).strip()
                if not 1 <= len(name) <= 80:
                    raise Invalid("invalid_name", "策略名称长度必须在 1..80 之间")
                clash = conn.execute("SELECT 1 FROM policies WHERE name=? AND id<>?", (name, policy_id)).fetchone()
                if clash:
                    raise Conflict("policy_name_exists", f"策略名称已存在: {name}")
            if "rounds" in changes:
                rounds = self._validate_rounds(changes["rounds"])
            if "steps" in changes:
                steps = self._validate_steps(conn, changes["steps"])
            conn.execute(
                "UPDATE policies SET name=?, steps_json=?, rounds=?, revision=revision+1, updated_at=? WHERE id=?",
                (name, dumps(steps), rounds, now, policy_id),
            )
            new_rev = int(row["revision"]) + 1
            append_audit(conn, now, actor, "policy.updated", policy_id,
                         {"name": name, "revision": new_rev, "rounds": rounds, "steps": len(steps)})
            row = conn.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
        return _policy_out(row)

    def get_policy(self, policy_id: str) -> dict[str, Any]:
        row = self.db.conn().execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise NotFound("policy_not_found", f"升级策略不存在: {policy_id}")
        return _policy_out(row)

    def list_policies(self) -> list[dict[str, Any]]:
        rows = self.db.conn().execute("SELECT * FROM policies ORDER BY created_at ASC, id ASC").fetchall()
        return [_policy_out(r) for r in rows]

    # ------------------------------------------------------------------ 值班表
    def _validate_schedule(self, conn: sqlite3.Connection, name: str, timezone: str, rotation_kind: str,
                           handoff_hour: int, handoff_minute: int, weekday: int, anchor_date: str,
                           participants: list[str], exclude_id: str | None = None) -> None:
        if not 1 <= len(name) <= 80:
            raise Invalid("invalid_name", "值班表名称长度必须在 1..80 之间")
        validate_timezone(timezone)
        if rotation_kind not in ("daily", "weekly"):
            raise Invalid("invalid_rotation", "rotation_kind 必须是 daily 或 weekly")
        if isinstance(handoff_hour, bool) or not isinstance(handoff_hour, int) or not 0 <= handoff_hour <= 23:
            raise Invalid("invalid_handoff", "handoff_hour 必须在 0..23 之间")
        if isinstance(handoff_minute, bool) or not isinstance(handoff_minute, int) or not 0 <= handoff_minute <= 59:
            raise Invalid("invalid_handoff", "handoff_minute 必须在 0..59 之间")
        if isinstance(weekday, bool) or not isinstance(weekday, int) or not 0 <= weekday <= 6:
            raise Invalid("invalid_weekday", "weekday 必须在 0..6 之间（0=周一）")
        try:
            anchor = date.fromisoformat(anchor_date)
        except (ValueError, TypeError):
            raise Invalid("invalid_anchor_date", "anchor_date 必须是 YYYY-MM-DD")
        if rotation_kind == "weekly" and anchor.weekday() != weekday:
            raise Invalid("anchor_weekday_mismatch", "weekly 值班表的 anchor_date 必须落在交接 weekday 上")
        if not isinstance(participants, list) or not 1 <= len(participants) <= 50:
            raise Invalid("invalid_participants", "participants 必须是 1..50 个值班人 ID")
        seen: set[str] = set()
        for uid in participants:
            if not isinstance(uid, str) or not uid:
                raise Invalid("invalid_participants", "participants 含非法 ID")
            if uid in seen:
                raise Invalid("invalid_participants", f"participants 含重复人员: {uid}")
            seen.add(uid)
            if not conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
                raise Invalid("participant_not_found", f"值班人不存在: {uid}")
        clash = conn.execute("SELECT id FROM schedules WHERE name=?", (name,)).fetchone()
        if clash and (exclude_id is None or clash["id"] != exclude_id):
            raise Conflict("schedule_name_exists", f"值班表名称已存在: {name}")

    def create_schedule(self, name: str, timezone: str, rotation_kind: str, handoff_hour: int,
                        handoff_minute: int, weekday: int, anchor_date: str, participants: list[str],
                        actor: str = "system", now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        name = str(name).strip()
        sid = new_id("sch")
        with self.db.write() as conn:
            self._validate_schedule(conn, name, timezone, rotation_kind, handoff_hour, handoff_minute,
                                    weekday if rotation_kind == "weekly" else 0, anchor_date, participants)
            conn.execute(
                "INSERT INTO schedules(id, name, timezone, rotation_kind, handoff_hour, handoff_minute, weekday, "
                "anchor_date, revision, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,1,?,?)",
                (sid, name, timezone, rotation_kind, handoff_hour, handoff_minute,
                 weekday if rotation_kind == "weekly" else 0, anchor_date, now, now),
            )
            for pos, uid in enumerate(participants):
                conn.execute("INSERT INTO schedule_participants(schedule_id, position, user_id) VALUES (?,?,?)",
                             (sid, pos, uid))
            append_audit(conn, now, actor, "schedule.created", sid,
                         {"name": name, "timezone": timezone, "rotation_kind": rotation_kind,
                          "participants": len(participants)})
            out = load_schedule(conn, sid)
        out["overrides"] = []
        return out

    def update_schedule(self, schedule_id: str, changes: dict[str, Any], actor: str = "system",
                        now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        allowed = {"name", "timezone", "rotation_kind", "handoff_hour", "handoff_minute", "weekday",
                   "anchor_date", "participants"}
        unknown = set(changes) - allowed
        if unknown:
            raise Invalid("invalid_fields", f"不支持修改字段: {', '.join(sorted(unknown))}")
        if not changes:
            raise Invalid("no_changes", "没有需要更新的字段")
        with self.db.write() as conn:
            row = conn.execute("SELECT * FROM schedules WHERE id=?", (schedule_id,)).fetchone()
            if not row:
                raise NotFound("schedule_not_found", f"值班表不存在: {schedule_id}")
            participants = [
                r["user_id"] for r in conn.execute(
                    "SELECT user_id FROM schedule_participants WHERE schedule_id=? ORDER BY position", (schedule_id,)
                ).fetchall()
            ]
            vals = {
                "name": changes.get("name", row["name"]),
                "timezone": changes.get("timezone", row["timezone"]),
                "rotation_kind": changes.get("rotation_kind", row["rotation_kind"]),
                "handoff_hour": changes.get("handoff_hour", row["handoff_hour"]),
                "handoff_minute": changes.get("handoff_minute", row["handoff_minute"]),
                "weekday": changes.get("weekday", row["weekday"]),
                "anchor_date": changes.get("anchor_date", row["anchor_date"]),
            }
            if "participants" in changes:
                participants = changes["participants"]
            vals["name"] = str(vals["name"]).strip()
            weekday = vals["weekday"] if vals["rotation_kind"] == "weekly" else 0
            self._validate_schedule(conn, vals["name"], vals["timezone"], vals["rotation_kind"], vals["handoff_hour"],
                                    vals["handoff_minute"], weekday, vals["anchor_date"], participants,
                                    exclude_id=schedule_id)
            conn.execute(
                "UPDATE schedules SET name=?, timezone=?, rotation_kind=?, handoff_hour=?, handoff_minute=?, "
                "weekday=?, anchor_date=?, revision=revision+1, updated_at=? WHERE id=?",
                (vals["name"], vals["timezone"], vals["rotation_kind"], vals["handoff_hour"], vals["handoff_minute"],
                 weekday, vals["anchor_date"], now, schedule_id),
            )
            if "participants" in changes:
                conn.execute("DELETE FROM schedule_participants WHERE schedule_id=?", (schedule_id,))
                for pos, uid in enumerate(participants):
                    conn.execute("INSERT INTO schedule_participants(schedule_id, position, user_id) VALUES (?,?,?)",
                                 (schedule_id, pos, uid))
            append_audit(conn, now, actor, "schedule.updated", schedule_id,
                         {"revision": int(row["revision"]) + 1, "fields": sorted(changes.keys())})
            out = load_schedule(conn, schedule_id)
            out["overrides"] = [
                _override_out(r) for r in conn.execute(
                    "SELECT * FROM schedule_overrides WHERE schedule_id=? ORDER BY start_at ASC, id ASC", (schedule_id,)
                ).fetchall()
            ]
        return out

    def get_schedule(self, schedule_id: str) -> dict[str, Any]:
        conn = self.db.conn()
        out = load_schedule(conn, schedule_id)
        out["overrides"] = [
            _override_out(r) for r in conn.execute(
                "SELECT * FROM schedule_overrides WHERE schedule_id=? ORDER BY start_at ASC, id ASC", (schedule_id,)
            ).fetchall()
        ]
        return out

    def list_schedules(self) -> list[dict[str, Any]]:
        conn = self.db.conn()
        rows = conn.execute("SELECT id FROM schedules ORDER BY created_at ASC, id ASC").fetchall()
        return [load_schedule(conn, r["id"]) for r in rows]

    def add_override(self, schedule_id: str, responder_id: str, start_at: float, end_at: float,
                     note: str = "", actor: str = "system", now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        start_at = float(start_at)
        end_at = float(end_at)
        note = (note or "").strip()
        if not (end_at > start_at):
            raise Invalid("invalid_override_window", "顶班结束时间必须晚于开始时间")
        if end_at - start_at > 90 * 86400:
            raise Invalid("invalid_override_window", "单次顶班不能超过 90 天")
        if len(note) > 500:
            raise Invalid("invalid_note", "顶班备注不能超过 500 字")
        oid = new_id("ovr")
        with self.db.write() as conn:
            if not conn.execute("SELECT 1 FROM schedules WHERE id=?", (schedule_id,)).fetchone():
                raise NotFound("schedule_not_found", f"值班表不存在: {schedule_id}")
            responder = conn.execute("SELECT * FROM users WHERE id=?", (responder_id,)).fetchone()
            if not responder:
                raise Invalid("responder_not_found", f"顶班人不存在: {responder_id}")
            if not responder["active"]:
                raise Invalid("responder_inactive", f"顶班人已停用: {responder_id}")
            conn.execute(
                "INSERT INTO schedule_overrides(id, schedule_id, responder_id, start_at, end_at, note, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (oid, schedule_id, responder_id, start_at, end_at, note, actor, now),
            )
            append_audit(conn, now, actor, "override.created", schedule_id,
                         {"override_id": oid, "responder_id": responder_id, "start_at": start_at, "end_at": end_at})
            row = conn.execute("SELECT * FROM schedule_overrides WHERE id=?", (oid,)).fetchone()
        return _override_out(row)

    def delete_override(self, schedule_id: str, override_id: str, actor: str = "system",
                        now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        with self.db.write() as conn:
            row = conn.execute("SELECT * FROM schedule_overrides WHERE id=? AND schedule_id=?",
                               (override_id, schedule_id)).fetchone()
            if not row:
                raise NotFound("override_not_found", f"顶班记录不存在: {override_id}")
            conn.execute("DELETE FROM schedule_overrides WHERE id=?", (override_id,))
            append_audit(conn, now, actor, "override.deleted", schedule_id,
                         {"override_id": override_id, "responder_id": row["responder_id"]})
        return {"deleted": True, "id": override_id}

    def oncall(self, schedule_id: str, at: float | None = None) -> dict[str, Any]:
        return resolve_oncall(self.db.conn(), schedule_id, self._now(at))

    def oncall_all(self, at: float | None = None) -> dict[str, Any]:
        at = self._now(at)
        conn = self.db.conn()
        ids = [r["id"] for r in conn.execute("SELECT id FROM schedules ORDER BY created_at ASC, id ASC").fetchall()]
        return {"at": at, "schedules": [resolve_oncall(conn, sid, at) for sid in ids]}

    # ------------------------------------------------------------------ 服务目录
    def create_service(self, name: str, description: str = "", policy_id: str = "",
                       default_severity: str = "medium", actor: str = "system",
                       now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        name = str(name).strip()
        if not 1 <= len(name) <= 80:
            raise Invalid("invalid_name", "服务名称长度必须在 1..80 之间")
        if len(description or "") > 500:
            raise Invalid("invalid_description", "服务描述不能超过 500 字")
        if default_severity not in SEVERITIES:
            raise Invalid("invalid_severity", f"severity 必须是 {'/'.join(SEVERITIES)}")
        sid = new_id("svc")
        with self.db.write() as conn:
            if conn.execute("SELECT 1 FROM services WHERE name=?", (name,)).fetchone():
                raise Conflict("service_name_exists", f"服务名称已存在: {name}")
            if not conn.execute("SELECT 1 FROM policies WHERE id=?", (policy_id,)).fetchone():
                raise Invalid("policy_not_found", f"升级策略不存在: {policy_id}")
            conn.execute(
                "INSERT INTO services(id, name, description, policy_id, default_severity, enabled, created_at, updated_at) "
                "VALUES (?,?,?,?,?,1,?,?)",
                (sid, name, description or "", policy_id, default_severity, now, now),
            )
            append_audit(conn, now, actor, "service.created", sid,
                         {"name": name, "policy_id": policy_id, "default_severity": default_severity})
            row = conn.execute("SELECT * FROM services WHERE id=?", (sid,)).fetchone()
        return _service_out(row)

    def update_service(self, service_id: str, changes: dict[str, Any], actor: str = "system",
                       now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        allowed = {"name", "description", "policy_id", "default_severity", "enabled"}
        unknown = set(changes) - allowed
        if unknown:
            raise Invalid("invalid_fields", f"不支持修改字段: {', '.join(sorted(unknown))}")
        if not changes:
            raise Invalid("no_changes", "没有需要更新的字段")
        with self.db.write() as conn:
            row = conn.execute("SELECT * FROM services WHERE id=?", (service_id,)).fetchone()
            if not row:
                raise NotFound("service_not_found", f"服务不存在: {service_id}")
            name = row["name"]
            description = row["description"]
            policy_id = row["policy_id"]
            severity = row["default_severity"]
            enabled = row["enabled"]
            if "name" in changes:
                name = str(changes["name"]).strip()
                if not 1 <= len(name) <= 80:
                    raise Invalid("invalid_name", "服务名称长度必须在 1..80 之间")
                clash = conn.execute("SELECT 1 FROM services WHERE name=? AND id<>?", (name, service_id)).fetchone()
                if clash:
                    raise Conflict("service_name_exists", f"服务名称已存在: {name}")
            if "description" in changes:
                description = changes["description"] or ""
                if len(description) > 500:
                    raise Invalid("invalid_description", "服务描述不能超过 500 字")
            if "policy_id" in changes:
                policy_id = changes["policy_id"]
                if not conn.execute("SELECT 1 FROM policies WHERE id=?", (policy_id,)).fetchone():
                    raise Invalid("policy_not_found", f"升级策略不存在: {policy_id}")
            if "default_severity" in changes:
                severity = changes["default_severity"]
                if severity not in SEVERITIES:
                    raise Invalid("invalid_severity", f"severity 必须是 {'/'.join(SEVERITIES)}")
            if "enabled" in changes:
                if not isinstance(changes["enabled"], bool):
                    raise Invalid("invalid_enabled", "enabled 必须是布尔值")
                enabled = 1 if changes["enabled"] else 0
            conn.execute(
                "UPDATE services SET name=?, description=?, policy_id=?, default_severity=?, enabled=?, updated_at=? WHERE id=?",
                (name, description, policy_id, severity, enabled, now, service_id),
            )
            append_audit(conn, now, actor, "service.updated", service_id, {"fields": sorted(changes.keys())})
            row = conn.execute("SELECT * FROM services WHERE id=?", (service_id,)).fetchone()
        return _service_out(row)

    def get_service(self, service_id: str) -> dict[str, Any]:
        row = self.db.conn().execute("SELECT * FROM services WHERE id=?", (service_id,)).fetchone()
        if not row:
            raise NotFound("service_not_found", f"服务不存在: {service_id}")
        return _service_out(row)

    def list_services(self) -> list[dict[str, Any]]:
        rows = self.db.conn().execute("SELECT * FROM services ORDER BY created_at ASC, id ASC").fetchall()
        return [_service_out(r) for r in rows]

    # ------------------------------------------------------------------ API Key
    def create_key(self, name: str, scopes: list[str], user_id: str | None = None, actor: str = "system",
                   now: float | None = None) -> tuple[dict[str, Any], str]:
        now = self._now(now)
        name = str(name).strip()
        if not 1 <= len(name) <= 64:
            raise Invalid("invalid_name", "Key 名称长度必须在 1..64 之间")
        try:
            normalized = normalize_scopes(scopes)
        except ValueError as exc:
            raise Invalid("invalid_scopes", str(exc))
        prefix, _secret, digest, token = generate_key()
        kid = new_id("key")
        with self.db.write() as conn:
            if user_id:
                if not conn.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone():
                    raise Invalid("user_not_found", f"绑定用户不存在: {user_id}")
            conn.execute(
                "INSERT INTO api_keys(id, prefix, name, digest, scopes_json, user_id, active, created_at) VALUES (?,?,?,?,?,?,1,?)",
                (kid, prefix, name, digest, dumps(normalized), user_id, now),
            )
            append_audit(conn, now, actor, "key.created", prefix, {"name": name, "scopes": normalized, "user_id": user_id})
            row = conn.execute("SELECT * FROM api_keys WHERE id=?", (kid,)).fetchone()
        return _key_out(row), token

    def list_keys(self) -> list[dict[str, Any]]:
        rows = self.db.conn().execute("SELECT * FROM api_keys ORDER BY created_at ASC, id ASC").fetchall()
        return [_key_out(r) for r in rows]

    def revoke_key(self, prefix: str, actor: str = "system", now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        with self.db.write() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE prefix=?", (prefix,)).fetchone()
            if not row:
                raise NotFound("key_not_found", f"API Key 不存在: {prefix}")
            if not row["active"]:
                raise Conflict("key_already_revoked", "API Key 已吊销")
            scopes = json.loads(row["scopes_json"])
            if "*" in scopes or "admin" in scopes:
                rows = conn.execute("SELECT scopes_json FROM api_keys WHERE active=1 AND prefix<>?", (prefix,)).fetchall()
                other_admins = [r for r in rows if "*" in json.loads(r["scopes_json"]) or "admin" in json.loads(r["scopes_json"])]
                if not other_admins:
                    raise Conflict("last_admin_key", "不能吊销最后一个管理员 Key")
            conn.execute("UPDATE api_keys SET active=0 WHERE prefix=?", (prefix,))
            append_audit(conn, now, actor, "key.revoked", prefix, {"name": row["name"]})
            row = conn.execute("SELECT * FROM api_keys WHERE prefix=?", (prefix,)).fetchone()
        return _key_out(row)

    def authenticate(self, token: str):
        return verify_principal(self.db.conn(), token)

    # ------------------------------------------------------------------ 告警摄入
    def _policy_snapshot(self, conn: sqlite3.Connection, policy_id: str) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise Conflict("policy_missing", f"服务绑定的升级策略不存在: {policy_id}")
        return {
            "policy_id": row["id"],
            "name": row["name"],
            "revision": row["revision"],
            "rounds": row["rounds"],
            "steps": json.loads(row["steps_json"]),
        }

    @staticmethod
    def _event(conn: sqlite3.Connection, incident_id: str, kind: str, actor: str, data: dict[str, Any],
               now: float) -> int:
        cur = conn.execute(
            "INSERT INTO incident_events(incident_id, kind, actor, data_json, at) VALUES (?,?,?,?,?)",
            (incident_id, kind, actor, dumps(data), now),
        )
        return int(cur.lastrowid)

    def ingest_alert(self, data: dict[str, Any], actor: str = "ingest", now: float | None = None,
                     idempotency_key: str | None = None) -> tuple[int, dict[str, Any], bool]:
        """摄入告警。返回 (HTTP 状态码, 响应体, 是否幂等重放)。"""
        now = self._now(now)
        service_id = str(data.get("service_id") or "").strip()
        fingerprint = str(data.get("fingerprint") or "").strip()
        title = str(data.get("title") or "").strip()
        description = str(data.get("description") or "").strip()
        severity = data.get("severity")
        labels = data.get("labels") or {}
        event_id = (str(data.get("event_id")).strip() if data.get("event_id") is not None else "") or None

        if not service_id:
            raise Invalid("invalid_service", "service_id 不能为空")
        if not 1 <= len(fingerprint) <= 128:
            raise Invalid("invalid_fingerprint", "fingerprint 长度必须在 1..128 之间")
        if not 1 <= len(title) <= 200:
            raise Invalid("invalid_title", "title 长度必须在 1..200 之间")
        if len(description) > 4000:
            raise Invalid("invalid_description", "description 不能超过 4000 字")
        if severity is not None and severity not in SEVERITIES:
            raise Invalid("invalid_severity", f"severity 必须是 {'/'.join(SEVERITIES)}")
        if not isinstance(labels, dict) or len(labels) > 30:
            raise Invalid("invalid_labels", "labels 必须是最多 30 个键值对的字典")
        for key, value in labels.items():
            if not isinstance(key, str) or not isinstance(value, str) or len(key) > 64 or len(value) > 200:
                raise Invalid("invalid_labels", "labels 的键值必须是最长 64/200 的字符串")
        if event_id is not None and len(event_id) > 128:
            raise Invalid("invalid_event_id", "event_id 不能超过 128 字符")
        if idempotency_key is not None and not 1 <= len(idempotency_key) <= MAX_IDEM_KEY:
            raise Invalid("invalid_idempotency_key", "Idempotency-Key 长度必须在 1..128 之间")
        body_sha = hashlib.sha256(dumps(data).encode("utf-8")).hexdigest()
        labels_json = dumps(labels)

        with self.db.write() as conn:
            if idempotency_key:
                prev = conn.execute("SELECT * FROM idempotency WHERE key=?", (idempotency_key,)).fetchone()
                if prev:
                    if prev["body_sha256"] != body_sha:
                        raise Conflict("idempotency_conflict", "Idempotency-Key 已用于不同的请求体")
                    return int(prev["status_code"]), json.loads(prev["response_json"]), True

            def record(status: int, body: dict[str, Any]) -> tuple[int, dict[str, Any], bool]:
                if idempotency_key:
                    conn.execute(
                        "INSERT INTO idempotency(key, method, path, body_sha256, status_code, response_json, created_at) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (idempotency_key, "POST", "/api/alerts", body_sha, status, dumps(body), now),
                    )
                return status, body, False

            if event_id is not None:
                old_alert = conn.execute("SELECT * FROM alerts WHERE event_id=?", (event_id,)).fetchone()
                if old_alert:
                    old_inc = conn.execute("SELECT * FROM incidents WHERE id=?", (old_alert["incident_id"],)).fetchone()
                    body = {
                        "alert_id": old_alert["id"],
                        "incident_id": old_alert["incident_id"],
                        "incident_created": False,
                        "attached": False,
                        "duplicate_event": True,
                        "severity": old_inc["severity"],
                        "status": old_inc["status"],
                        "escalation_state": old_inc["escalation_state"],
                    }
                    return record(200, body)

            svc = conn.execute("SELECT * FROM services WHERE id=?", (service_id,)).fetchone()
            if not svc:
                raise NotFound("service_not_found", f"服务不存在: {service_id}")
            if not svc["enabled"]:
                raise Conflict("service_disabled", f"服务已停用，拒绝摄入告警: {service_id}")
            sev = severity or svc["default_severity"]
            alert_id = new_id("alt")
            open_inc = conn.execute(
                "SELECT * FROM incidents WHERE service_id=? AND fingerprint=? AND status IN ('triggered','acknowledged') "
                "ORDER BY created_at DESC LIMIT 1",
                (service_id, fingerprint),
            ).fetchone()

            if open_inc is None:
                incident_id = new_id("inc")
                snapshot = self._policy_snapshot(conn, svc["policy_id"])
                conn.execute(
                    "INSERT INTO incidents(id, service_id, fingerprint, title, description, severity, status, policy_id, "
                    "policy_revision, policy_snapshot_json, escalation_epoch, escalation_round, escalation_step, escalation_state, "
                    "next_escalation_at, alert_count, first_alert_at, last_alert_at, revision, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,'triggered',?,?,?,1,0,0,'running',?,1,?,?,1,?,?)",
                    (incident_id, service_id, fingerprint, title, description, sev, snapshot["policy_id"],
                     snapshot["revision"], dumps(snapshot), now, now, now, now, now),
                )
                conn.execute(
                    "INSERT INTO alerts(id, event_id, incident_id, service_id, fingerprint, title, description, severity, labels_json, received_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (alert_id, event_id, incident_id, service_id, fingerprint, title, description, sev, labels_json, now),
                )
                conn.execute(
                    "INSERT INTO escalation_jobs(id, incident_id, round, step, incident_epoch, due_at, status, created_at) "
                    "VALUES (?,?,?,?,?,?,'pending',?)",
                    (new_id("job"), incident_id, 0, 0, 1, now, now),
                )
                self._event(conn, incident_id, "incident.triggered", actor, {
                    "alert_id": alert_id, "severity": sev, "fingerprint": fingerprint,
                    "policy": {"id": snapshot["policy_id"], "revision": snapshot["revision"]},
                }, now)
                append_audit(conn, now, actor, "incident.triggered", incident_id, {
                    "service_id": service_id, "fingerprint": fingerprint, "severity": sev, "alert_id": alert_id,
                    "policy_id": snapshot["policy_id"], "policy_revision": snapshot["revision"],
                })
                body = {
                    "alert_id": alert_id, "incident_id": incident_id, "incident_created": True, "attached": False,
                    "duplicate_event": False, "severity": sev, "status": "triggered", "escalation_state": "running",
                }
                return record(201, body)

            incident_id = open_inc["id"]
            conn.execute(
                "INSERT INTO alerts(id, event_id, incident_id, service_id, fingerprint, title, description, severity, labels_json, received_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (alert_id, event_id, incident_id, service_id, fingerprint, title, description, sev, labels_json, now),
            )
            upgraded = SEVERITY_RANK[sev] > SEVERITY_RANK[open_inc["severity"]]
            new_severity = sev if upgraded else open_inc["severity"]
            conn.execute(
                "UPDATE incidents SET alert_count=alert_count+1, last_alert_at=?, severity=?, updated_at=?, revision=revision+1 WHERE id=?",
                (now, new_severity, now, incident_id),
            )
            self._event(conn, incident_id, "alert.attached", actor, {
                "alert_id": alert_id, "severity": sev, "alert_count": int(open_inc["alert_count"]) + 1,
                "severity_upgraded": upgraded, "new_severity": new_severity,
            }, now)
            append_audit(conn, now, actor, "incident.alert_attached", incident_id, {
                "alert_id": alert_id, "severity": sev, "alert_count": int(open_inc["alert_count"]) + 1,
                "severity_upgraded": upgraded, "new_severity": new_severity,
            })
            body = {
                "alert_id": alert_id, "incident_id": incident_id, "incident_created": False, "attached": True,
                "duplicate_event": False, "severity": new_severity, "status": open_inc["status"],
                "escalation_state": open_inc["escalation_state"],
            }
            return record(200, body)

    # ------------------------------------------------------------------ 事件查询与处置
    def list_incidents(self, status: str | None = None, service_id: str | None = None,
                       severity: str | None = None, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        if status is not None and status not in ("triggered", "acknowledged", "resolved"):
            raise Invalid("invalid_status", "status 必须是 triggered/acknowledged/resolved")
        if severity is not None and severity not in SEVERITIES:
            raise Invalid("invalid_severity", "severity 非法")
        if not 1 <= limit <= 200 or offset < 0:
            raise Invalid("invalid_pagination", "limit 必须在 1..200，offset 不能为负")
        sql = ("SELECT i.*, s.name AS service_name FROM incidents i LEFT JOIN services s ON s.id = i.service_id WHERE 1=1")
        params: list[Any] = []
        if status:
            sql += " AND i.status=?"; params.append(status)
        if service_id:
            sql += " AND i.service_id=?"; params.append(service_id)
        if severity:
            sql += " AND i.severity=?"; params.append(severity)
        sql += " ORDER BY i.created_at DESC, i.id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = self.db.conn().execute(sql, params).fetchall()
        return [_incident_out(r) for r in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        conn = self.db.conn()
        row = conn.execute(
            "SELECT i.*, s.name AS service_name FROM incidents i LEFT JOIN services s ON s.id = i.service_id WHERE i.id=?",
            (incident_id,),
        ).fetchone()
        if not row:
            raise NotFound("incident_not_found", f"事件不存在: {incident_id}")
        events = [
            {"id": r["id"], "kind": r["kind"], "actor": r["actor"], "at": r["at"], "data": json.loads(r["data_json"])}
            for r in conn.execute("SELECT * FROM incident_events WHERE incident_id=? ORDER BY id ASC", (incident_id,)).fetchall()
        ]
        notifications = []
        for r in conn.execute(
            "SELECT n.*, u.name AS responder_name FROM notifications n LEFT JOIN users u ON u.id = n.responder_id "
            "WHERE n.incident_id=? ORDER BY n.created_at ASC, n.id ASC",
            (incident_id,),
        ).fetchall():
            notifications.append({
                "id": r["id"], "incident_id": r["incident_id"], "job_id": r["job_id"], "step": r["step"],
                "round": r["round"], "target_type": r["target_type"], "target_id": r["target_id"],
                "responder_id": r["responder_id"], "responder_name": r["responder_name"],
                "payload": json.loads(r["payload_json"]), "status": r["status"], "attempts": r["attempts"],
                "next_attempt_at": r["next_attempt_at"], "last_status_code": r["last_status_code"],
                "last_error": r["last_error"], "created_at": r["created_at"], "updated_at": r["updated_at"],
                "delivered_at": r["delivered_at"],
            })
        jobs = [
            {"id": r["id"], "round": r["round"], "step": r["step"], "incident_epoch": r["incident_epoch"],
             "due_at": r["due_at"], "status": r["status"], "created_at": r["created_at"], "finished_at": r["finished_at"]}
            for r in conn.execute(
                "SELECT * FROM escalation_jobs WHERE incident_id=? ORDER BY created_at ASC, round ASC, step ASC, id ASC",
                (incident_id,),
            ).fetchall()
        ]
        alerts = [
            {"id": r["id"], "event_id": r["event_id"], "title": r["title"], "severity": r["severity"],
             "labels": json.loads(r["labels_json"]), "received_at": r["received_at"]}
            for r in conn.execute("SELECT * FROM alerts WHERE incident_id=? ORDER BY received_at ASC, id ASC LIMIT 100",
                                  (incident_id,)).fetchall()
        ]
        return {"incident": _incident_out(row, with_snapshot=True), "events": events,
                "notifications": notifications, "jobs": jobs, "alerts": alerts}

    def _require_active_user(self, conn: sqlite3.Connection, user_id: str) -> sqlite3.Row:
        if not isinstance(user_id, str) or not user_id:
            raise Invalid("responder_required", "必须指定响应的值班人 responder_id")
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise Invalid("responder_not_found", f"值班人不存在: {user_id}")
        if not row["active"]:
            raise Invalid("responder_inactive", f"值班人已停用: {user_id}")
        return row

    @staticmethod
    def _cancel_after_stop(conn: sqlite3.Connection, incident_id: str, now: float) -> tuple[int, int]:
        cur_jobs = conn.execute(
            "UPDATE escalation_jobs SET status='cancelled', finished_at=? WHERE incident_id=? AND status='pending'",
            (now, incident_id),
        )
        cur_notifs = conn.execute(
            "UPDATE notifications SET status='cancelled', lease_token=NULL, lease_until=NULL, updated_at=? "
            "WHERE incident_id=? AND status IN ('pending','sending')",
            (now, incident_id),
        )
        return int(cur_jobs.rowcount), int(cur_notifs.rowcount)

    def ack_incident(self, incident_id: str, responder_id: str, note: str = "", actor: str | None = None,
                     now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        note = (note or "").strip()
        if len(note) > 2000:
            raise Invalid("invalid_note", "备注不能超过 2000 字")
        actor = actor or responder_id
        with self.db.write() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not inc:
                raise NotFound("incident_not_found", f"事件不存在: {incident_id}")
            self._require_active_user(conn, responder_id)
            if inc["status"] == "acknowledged":
                raise Conflict("already_acknowledged", "事件已被确认，不能重复确认")
            if inc["status"] == "resolved":
                raise Conflict("incident_resolved", "事件已解决，不能确认")
            cancelled_jobs, cancelled_notifs = self._cancel_after_stop(conn, incident_id, now)
            new_state = "cancelled" if inc["escalation_state"] == "running" else inc["escalation_state"]
            cur = conn.execute(
                "UPDATE incidents SET status='acknowledged', acked_at=?, acked_by=?, escalation_epoch=escalation_epoch+1, "
                "escalation_state=?, next_escalation_at=NULL, revision=revision+1, updated_at=? "
                "WHERE id=? AND status='triggered'",
                (now, responder_id, new_state, now, incident_id),
            )
            if cur.rowcount != 1:
                raise Conflict("ack_conflict", "事件状态已变化，请刷新后重试")
            self._event(conn, incident_id, "incident.acknowledged", actor, {
                "by": responder_id, "note": note, "cancelled_jobs": cancelled_jobs,
                "cancelled_notifications": cancelled_notifs,
            }, now)
            append_audit(conn, now, actor, "incident.acknowledged", incident_id, {
                "by": responder_id, "cancelled_jobs": cancelled_jobs, "cancelled_notifications": cancelled_notifs,
            })
            row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return {
            "id": incident_id, "status": row["status"], "acked_at": row["acked_at"], "acked_by": row["acked_by"],
            "escalation_state": row["escalation_state"], "next_escalation_at": row["next_escalation_at"],
            "escalation_epoch": row["escalation_epoch"], "revision": row["revision"],
            "cancelled_jobs": cancelled_jobs, "cancelled_notifications": cancelled_notifs,
        }

    def resolve_incident(self, incident_id: str, responder_id: str, note: str = "", actor: str | None = None,
                         now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        note = (note or "").strip()
        if len(note) > 2000:
            raise Invalid("invalid_note", "备注不能超过 2000 字")
        actor = actor or responder_id
        with self.db.write() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not inc:
                raise NotFound("incident_not_found", f"事件不存在: {incident_id}")
            self._require_active_user(conn, responder_id)
            if inc["status"] == "resolved":
                raise Conflict("already_resolved", "事件已解决，不能重复解决")
            cancelled_jobs, cancelled_notifs = self._cancel_after_stop(conn, incident_id, now)
            new_state = "cancelled" if inc["escalation_state"] == "running" else inc["escalation_state"]
            cur = conn.execute(
                "UPDATE incidents SET status='resolved', resolved_at=?, resolved_by=?, escalation_epoch=escalation_epoch+1, "
                "escalation_state=?, next_escalation_at=NULL, revision=revision+1, updated_at=? "
                "WHERE id=? AND status IN ('triggered','acknowledged')",
                (now, responder_id, new_state, now, incident_id),
            )
            if cur.rowcount != 1:
                raise Conflict("resolve_conflict", "事件状态已变化，请刷新后重试")
            self._event(conn, incident_id, "incident.resolved", actor, {
                "by": responder_id, "note": note, "from_status": inc["status"],
                "cancelled_jobs": cancelled_jobs, "cancelled_notifications": cancelled_notifs,
            }, now)
            append_audit(conn, now, actor, "incident.resolved", incident_id, {
                "by": responder_id, "from_status": inc["status"], "cancelled_jobs": cancelled_jobs,
                "cancelled_notifications": cancelled_notifs,
            })
            row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return {
            "id": incident_id, "status": row["status"], "resolved_at": row["resolved_at"],
            "resolved_by": row["resolved_by"], "escalation_state": row["escalation_state"],
            "next_escalation_at": None, "escalation_epoch": row["escalation_epoch"], "revision": row["revision"],
            "cancelled_jobs": cancelled_jobs, "cancelled_notifications": cancelled_notifs,
        }

    def add_note(self, incident_id: str, actor: str, note: str, now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        note = (note or "").strip()
        if not 1 <= len(note) <= 2000:
            raise Invalid("invalid_note", "备注长度必须在 1..2000 之间")
        with self.db.write() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not inc:
                raise NotFound("incident_not_found", f"事件不存在: {incident_id}")
            event_id = self._event(conn, incident_id, "note.added", actor, {"note": note}, now)
            conn.execute("UPDATE incidents SET revision=revision+1, updated_at=? WHERE id=?", (now, incident_id))
            append_audit(conn, now, actor, "incident.note_added", incident_id, {"note": note})
        return {"id": event_id, "incident_id": incident_id, "kind": "note.added", "actor": actor, "at": now,
                "data": {"note": note}}

    # ------------------------------------------------------------------ 升级步进
    def _escalation_target(self, conn: sqlite3.Connection, target_type: str, target_id: str,
                           now: float) -> tuple[sqlite3.Row | None, str | None]:
        if target_type == "user":
            row = conn.execute("SELECT * FROM users WHERE id=?", (target_id,)).fetchone()
            if not row:
                return None, "target_not_found"
            if not row["active"]:
                return None, "responder_inactive"
            return row, None
        if target_type == "schedule":
            try:
                view = resolve_oncall(conn, target_id, now)
            except NotFound:
                return None, "schedule_not_found"
            except Invalid as exc:
                return None, exc.code
            uid = view["current"]["responder"]["id"]
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                return None, "responder_missing"
            if not row["active"]:
                return None, "responder_inactive"
            return row, None
        return None, "unknown_target_type"

    def advance_escalations(self, now: float | None = None, limit: int = 50) -> dict[str, int]:
        """推进所有到期的升级步骤。每一步都在独立写事务内完成，重复调用安全。"""
        now = self._now(now)
        counts = {"processed": 0, "notified": 0, "unresolved": 0, "scheduled": 0, "exhausted": 0,
                  "cancelled": 0, "skipped": 0}
        job_ids = [
            r["id"] for r in self.db.conn().execute(
                "SELECT id FROM escalation_jobs WHERE status='pending' AND due_at<=? ORDER BY due_at ASC, id ASC LIMIT ?",
                (now, max(1, int(limit))),
            ).fetchall()
        ]
        for job_id in job_ids:
            with self.db.write() as conn:
                job = conn.execute("SELECT * FROM escalation_jobs WHERE id=?", (job_id,)).fetchone()
                if job is None or job["status"] != "pending" or job["due_at"] > now:
                    counts["skipped"] += 1
                    continue
                inc = conn.execute("SELECT * FROM incidents WHERE id=?", (job["incident_id"],)).fetchone()
                current_cursor = (
                    inc is not None
                    and inc["status"] == "triggered"
                    and inc["escalation_state"] == "running"
                    and int(inc["escalation_epoch"]) == int(job["incident_epoch"])
                    and int(inc["escalation_round"]) == int(job["round"])
                    and int(inc["escalation_step"]) == int(job["step"])
                )
                if not current_cursor:
                    conn.execute("UPDATE escalation_jobs SET status='cancelled', finished_at=? WHERE id=?", (now, job_id))
                    counts["cancelled"] += 1
                    self.metrics.inc("tocsin_escalation_steps_total", {"result": "stale_cancelled"})
                    continue

                snapshot = json.loads(inc["policy_snapshot_json"])
                steps = snapshot["steps"]
                rounds = int(snapshot["rounds"])
                if job["step"] >= len(steps):
                    conn.execute("UPDATE escalation_jobs SET status='cancelled', finished_at=? WHERE id=?", (now, job_id))
                    counts["cancelled"] += 1
                    continue
                spec = steps[job["step"]]
                step_no, round_no = int(job["step"]) + 1, int(job["round"]) + 1
                item = {"step": step_no, "round": round_no, "target_type": spec["target_type"], "target_id": spec["target_id"]}
                responder, reason = self._escalation_target(conn, spec["target_type"], spec["target_id"], now)

                if responder is None:
                    self._event(conn, inc["id"], "escalation.unresolved", "system:escalation", {**item, "reason": reason}, now)
                    counts["unresolved"] += 1
                    self.metrics.inc("tocsin_escalation_steps_total", {"result": "unresolved"})
                    audit_detail = {**item, "result": "unresolved", "reason": reason}
                else:
                    nid = new_id("ntf")
                    delivery_status = "pending" if responder["webhook_url"] else "recorded"
                    payload = {
                        "notification_id": nid,
                        "incident_id": inc["id"],
                        "service_id": inc["service_id"],
                        "title": inc["title"],
                        "severity": inc["severity"],
                        "round": round_no,
                        "step": step_no,
                        "target": {"type": spec["target_type"], "id": spec["target_id"]},
                        "responder": {"id": responder["id"], "name": responder["name"], "email": responder["email"]},
                        "message": f"[{inc['severity'].upper()}] {inc['title']}（第 {round_no} 轮 · 第 {step_no} 步）",
                        "enqueued_at": now,
                    }
                    conn.execute(
                        "INSERT INTO notifications(id, incident_id, job_id, step, round, target_type, target_id, responder_id, "
                        "webhook_url, payload_json, status, attempts, next_attempt_at, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)",
                        (nid, inc["id"], job_id, step_no, round_no, spec["target_type"], spec["target_id"],
                         responder["id"], responder["webhook_url"], dumps(payload), delivery_status, now, now, now),
                    )
                    self._event(conn, inc["id"], "escalation.notified", "system:escalation", {
                        **item, "responder": {"id": responder["id"], "name": responder["name"]},
                        "notification_id": nid, "delivery_status": delivery_status,
                    }, now)
                    counts["notified"] += 1
                    self.metrics.inc("tocsin_escalation_steps_total", {"result": "notified"})
                    if delivery_status == "recorded":
                        self.metrics.inc("tocsin_notification_delivery_total", {"result": "recorded"})
                    audit_detail = {**item, "result": "notified", "responder_id": responder["id"],
                                    "delivery_status": delivery_status}

                conn.execute("UPDATE escalation_jobs SET status='done', finished_at=? WHERE id=?", (now, job_id))
                next_step = int(job["step"]) + 1
                next_round = int(job["round"])
                if next_step >= len(steps):
                    next_step = 0
                    next_round += 1
                if next_round < rounds:
                    due = now + int(spec["wait_sec"])
                    conn.execute(
                        "INSERT INTO escalation_jobs(id, incident_id, round, step, incident_epoch, due_at, status, created_at) "
                        "VALUES (?,?,?,?,?,?,'pending',?)",
                        (new_id("job"), inc["id"], next_round, next_step, inc["escalation_epoch"], due, now),
                    )
                    conn.execute(
                        "UPDATE incidents SET escalation_round=?, escalation_step=?, next_escalation_at=?, "
                        "revision=revision+1, updated_at=? WHERE id=?",
                        (next_round, next_step, due, now, inc["id"]),
                    )
                    counts["scheduled"] += 1
                    audit_detail["next_due_at"] = due
                else:
                    conn.execute(
                        "UPDATE incidents SET escalation_state='exhausted', next_escalation_at=NULL, "
                        "revision=revision+1, updated_at=? WHERE id=?",
                        (now, inc["id"]),
                    )
                    self._event(conn, inc["id"], "escalation.exhausted", "system:escalation",
                                {"rounds": rounds, "steps_per_round": len(steps)}, now)
                    audit_detail["exhausted"] = True
                    counts["exhausted"] += 1

                append_audit(conn, now, "system:escalation", "escalation.step", inc["id"], audit_detail)
                counts["processed"] += 1
        return counts

    def deliver_notifications(self, now: float | None = None, sender: Any = None, max_jobs: int = 20) -> dict[str, int]:
        now = self._now(now)
        return deliver_due(
            self.db, now, max_jobs=max_jobs, lease_sec=self.settings.lease_sec,
            max_attempts=self.settings.max_attempts, backoff_base=self.settings.backoff_base,
            secret=self.settings.webhook_secret, sender=sender, metrics=self.metrics,
        )

    # ------------------------------------------------------------------ 总览 / 审计 / 指标
    def overview(self, now: float | None = None) -> dict[str, Any]:
        now = self._now(now)
        conn = self.db.conn()
        status_counts = {"triggered": 0, "acknowledged": 0, "resolved": 0}
        open_by_sev = {s: 0 for s in SEVERITIES}
        for r in conn.execute("SELECT status, severity, COUNT(*) AS c FROM incidents GROUP BY status, severity").fetchall():
            status_counts[r["status"]] = status_counts.get(r["status"], 0) + int(r["c"])
            if r["status"] in ("triggered", "acknowledged"):
                open_by_sev[r["severity"]] = open_by_sev.get(r["severity"], 0) + int(r["c"])
        notif_counts = {s: 0 for s in ("pending", "sending", "delivered", "dead", "cancelled", "recorded")}
        for r in conn.execute("SELECT status, COUNT(*) AS c FROM notifications GROUP BY status").fetchall():
            notif_counts[r["status"]] = int(r["c"])
        jobs_pending = int(conn.execute("SELECT COUNT(*) AS c FROM escalation_jobs WHERE status='pending'").fetchone()["c"])
        active_overrides = int(conn.execute(
            "SELECT COUNT(*) AS c FROM schedule_overrides WHERE start_at<=? AND end_at>?", (now, now)
        ).fetchone()["c"])
        schedule_ids = [r["id"] for r in conn.execute("SELECT id FROM schedules ORDER BY created_at ASC, id ASC").fetchall()]
        oncall = [resolve_oncall(conn, sid, now) for sid in schedule_ids]
        totals = {
            "users": int(conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]),
            "services": int(conn.execute("SELECT COUNT(*) AS c FROM services").fetchone()["c"]),
            "policies": int(conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]),
            "schedules": len(schedule_ids),
        }
        return {
            "generated_at": now,
            "incidents": {
                "total": sum(status_counts.values()),
                "open": status_counts["triggered"] + status_counts["acknowledged"],
                "status": status_counts,
                "open_by_severity": open_by_sev,
            },
            "jobs": {"pending": jobs_pending},
            "notifications": {"total": sum(notif_counts.values()), "status": notif_counts},
            "active_overrides": active_overrides,
            "oncall": oncall,
            "recent_incidents": self.list_incidents(limit=6),
            "catalog": totals,
        }

    def audit_list(self, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        if not 1 <= limit <= 500 or offset < 0:
            raise Invalid("invalid_pagination", "limit 必须在 1..500，offset 不能为负")
        conn = self.db.conn()
        total = int(conn.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"])
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        items = [{
            "id": r["id"], "ts": float(r["ts"]), "actor": r["actor"], "action": r["action"], "target": r["target"],
            "detail": json.loads(r["detail_json"]), "prev_hash": r["prev_hash"], "hash": r["hash"],
        } for r in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def verify_audit(self) -> dict[str, Any]:
        return verify_audit(self.db.conn())

    def metrics_text(self, now: float | None = None) -> str:
        now = self._now(now)
        conn = self.db.conn()
        renderer = MetricsRenderer()

        status_counts = {"triggered": 0, "acknowledged": 0, "resolved": 0}
        open_sev = {s: 0 for s in SEVERITIES}
        for r in conn.execute("SELECT status, severity, COUNT(*) AS c FROM incidents GROUP BY status, severity").fetchall():
            status_counts[r["status"]] = status_counts.get(r["status"], 0) + int(r["c"])
            if r["status"] in ("triggered", "acknowledged"):
                open_sev[r["severity"]] = open_sev.get(r["severity"], 0) + int(r["c"])
        renderer.gauge("tocsin_incidents_open", "Open incidents by severity.",
                       [({"severity": s}, open_sev[s]) for s in SEVERITIES])
        renderer.gauge("tocsin_incidents_status", "Incidents by status.",
                       [({"status": s}, status_counts[s]) for s in ("triggered", "acknowledged", "resolved")])

        jobs_pending = int(conn.execute("SELECT COUNT(*) AS c FROM escalation_jobs WHERE status='pending'").fetchone()["c"])
        renderer.gauge("tocsin_escalation_jobs_pending", "Pending escalation jobs.", [({}, jobs_pending)])

        notif = {s: 0 for s in ("pending", "sending", "delivered", "dead", "cancelled", "recorded")}
        for r in conn.execute("SELECT status, COUNT(*) AS c FROM notifications GROUP BY status").fetchall():
            notif[r["status"]] = int(r["c"])
        renderer.gauge("tocsin_notifications", "Notifications by status.",
                       [({"status": s}, notif[s]) for s in ("pending", "sending", "delivered", "dead", "cancelled", "recorded")])
        active_overrides = int(conn.execute(
            "SELECT COUNT(*) AS c FROM schedule_overrides WHERE start_at<=? AND end_at>?", (now, now)
        ).fetchone()["c"])
        renderer.gauge("tocsin_active_overrides", "Active schedule overrides at scrape time.", [({}, active_overrides)])

        snap = self.metrics.snapshot()
        by_name: dict[str, list[tuple[dict[str, str] | None, float]]] = {}
        for name, labels, value in snap:
            by_name.setdefault(name, []).append((labels or None, value))
        helps = {
            "tocsin_escalation_steps_total": "Escalation steps executed, by result.",
            "tocsin_notification_delivery_total": "Notification delivery outcomes.",
            "tocsin_worker_ticks_total": "Background worker loop ticks.",
        }
        for name in sorted(by_name):
            renderer.counter_family(name, helps.get(name, name), by_name[name])
        return renderer.render()
