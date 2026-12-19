"""演示数据：用与真实运行完全相同的领域方法，按逻辑时间回放近两小时的值班与事故处置。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .errors import Conflict
from .schedules import resolve_oncall
from .service import Service


def _write_secret_file(path: str, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _summary(svc: Service) -> dict[str, Any]:
    conn = svc.db.conn()

    def counts(sql: str) -> dict[str, int]:
        return {r[0]: int(r[1]) for r in conn.execute(sql).fetchall()}

    return {
        "users": int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]),
        "schedules": int(conn.execute("SELECT COUNT(*) FROM schedules").fetchone()[0]),
        "policies": int(conn.execute("SELECT COUNT(*) FROM policies").fetchone()[0]),
        "services": int(conn.execute("SELECT COUNT(*) FROM services").fetchone()[0]),
        "incidents_by_status": counts("SELECT status, COUNT(*) FROM incidents GROUP BY status"),
        "notifications_by_status": counts("SELECT status, COUNT(*) FROM notifications GROUP BY status"),
        "jobs_by_status": counts("SELECT status, COUNT(*) FROM escalation_jobs GROUP BY status"),
        "alerts": int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]),
        "keys": int(conn.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0]),
        "audit_entries": int(conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]),
    }


def seed_demo(svc: Service, now: float, *, token_file: str | None = None,
              tokens_file: str | None = None) -> dict[str, Any]:
    conn = svc.db.conn()
    if int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]) > 0:
        raise Conflict("already_seeded", "数据库已有数据，拒绝重复写入演示数据；请换用新的 --db 路径")

    now = float(now)
    start = now - 7200.0  # 逻辑起点：两小时前
    actor = "seed"

    # ---------------- 人员 ----------------
    people: dict[str, dict[str, Any]] = {}
    for idx, (key, name, email, tz) in enumerate([
        ("linxia", "林夏", "linxia@tocsin.demo", "Asia/Shanghai"),
        ("zhouyuan", "周远", "zhouyuan@tocsin.demo", "Asia/Shanghai"),
        ("suqing", "苏晴", "suqing@tocsin.demo", "Asia/Shanghai"),
        ("chentuo", "陈拓", "chentuo@tocsin.demo", "UTC"),
        ("guyan", "顾言", "guyan@tocsin.demo", "Europe/Berlin"),
        ("shenzhou", "沈舟", "shenzhou@tocsin.demo", "America/Los_Angeles"),
    ]):
        people[key] = svc.create_user(name, email, tz, "", actor=actor, now=start + idx)

    # ---------------- 值班表 ----------------
    sched_platform = svc.create_schedule(
        "平台值班", "Asia/Shanghai", "daily", 9, 0, 0, "2026-12-01",
        [people["linxia"]["id"], people["zhouyuan"]["id"], people["suqing"]["id"]],
        actor=actor, now=start + 10,
    )
    sched_database = svc.create_schedule(
        "数据库值班", "UTC", "weekly", 1, 0, 0, "2026-11-30",
        [people["chentuo"]["id"], people["guyan"]["id"]],
        actor=actor, now=start + 11,
    )
    sched_business = svc.create_schedule(
        "业务线值班", "Asia/Shanghai", "daily", 8, 0, 0, "2026-12-15",
        [people["shenzhou"]["id"], people["suqing"]["id"]],
        actor=actor, now=start + 12,
    )

    # ---------------- 升级策略 ----------------
    policy_core = svc.create_policy(
        "核心服务多轮升级", [
            {"target_type": "schedule", "target_id": sched_platform["id"], "wait_sec": 300},
            {"target_type": "user", "target_id": people["linxia"]["id"], "wait_sec": 600},
            {"target_type": "user", "target_id": people["shenzhou"]["id"], "wait_sec": 900},
        ], rounds=2, actor=actor, now=start + 20,
    )
    policy_db = svc.create_policy(
        "数据库紧急升级", [
            {"target_type": "schedule", "target_id": sched_database["id"], "wait_sec": 600},
            {"target_type": "schedule", "target_id": sched_platform["id"], "wait_sec": 300},
            {"target_type": "user", "target_id": people["linxia"]["id"], "wait_sec": 300},
        ], rounds=1, actor=actor, now=start + 21,
    )
    policy_standard = svc.create_policy(
        "标准值守轮询", [
            {"target_type": "schedule", "target_id": sched_business["id"], "wait_sec": 1800},
        ], rounds=2, actor=actor, now=start + 22,
    )

    # ---------------- 服务目录 ----------------
    svc_checkout = svc.create_service("checkout-api", "订单结算与支付编排 API", policy_core["id"], "critical",
                                      actor=actor, now=start + 30)
    svc_ledger = svc.create_service("ledger-db", "核心账务数据库（主从）", policy_db["id"], "high",
                                    actor=actor, now=start + 31)
    svc_notify = svc.create_service("notify-gateway", "站内信 / 短信 / 推送统一出口", policy_standard["id"], "medium",
                                    actor=actor, now=start + 32)
    svc_search = svc.create_service("search-indexer", "搜索索引构建与增量合并", policy_standard["id"], "medium",
                                    actor=actor, now=start + 33)

    # ---------------- 顶班安排（从 now-5 分钟开始，当前生效）----------------
    svc.add_override(
        sched_platform["id"], people["zhouyuan"]["id"], now - 300.0, now + 3 * 3600.0,
        "午间交接窗口，周远顶班", actor=actor, now=start + 40,
    )

    # ---------------- API Key（逻辑时间早于事故，审计链按时间有序）----------------
    tokens: dict[str, str] = {}
    key_specs = [
        ("admin", "演示管理员", ["*"], None),
        ("ingest", "告警接入", ["ingest"], None),
        ("viewer", "只读大屏", ["read"], None),
        ("responder_linxia", "林夏（值班响应）", ["read", "respond"], people["linxia"]["id"]),
        ("auditor", "审计员", ["audit"], None),
        ("metrics", "Prometheus 抓取", ["metrics"], None),
    ]
    for idx, (label, name, scopes, user_id) in enumerate(key_specs):
        _pub, token = svc.create_key(name, scopes, user_id, actor=actor, now=start + 50 + idx)
        tokens[label] = token
    admin_token = tokens["admin"]

    # ---------------- 事故时间线回放 ----------------
    # 1) 已解决：搜索索引构建卡住（标准策略，首步通知后人工确认并解决）
    t = start + 900
    _s, _b, _ = svc.ingest_alert({
        "event_id": "demo-evt-001", "service_id": svc_search["id"], "fingerprint": "indexer.full_build.stuck",
        "title": "全量索引构建任务卡在 merge 阶段", "description": "merge 阶段持续 22 分钟无进度，构建队列积压 4 个批次",
        "severity": "low", "labels": {"env": "prod", "cluster": "search-01"},
    }, actor="ingest:seed", now=t)
    inc_search = conn.execute("SELECT id FROM incidents WHERE service_id=? ORDER BY created_at DESC LIMIT 1",
                              (svc_search["id"],)).fetchone()["id"]
    svc.advance_escalations(t)
    oncall_biz = resolve_oncall(conn, sched_business["id"], t)["current"]["responder"]
    t_ack = start + 1020
    svc.ack_incident(inc_search, oncall_biz["id"], "已定位为磁盘水位触发限流，正在清理临时段", actor="seed", now=t_ack)
    svc.resolve_incident(inc_search, oncall_biz["id"], "临时段清理完成，merge 已恢复，索引追平", actor="seed", now=start + 2400)
    svc.add_note(inc_search, "seed", "复盘：为 merge 阶段补充磁盘水位告警与自动清理。", now=start + 2500)

    # 2) 已确认：短信通道超时率升高（标准策略，确认后取消下一轮升级）
    t = start + 3600
    svc.ingest_alert({
        "event_id": "demo-evt-002", "service_id": svc_notify["id"], "fingerprint": "notify.sms.provider_timeout",
        "title": "短信通道上游超时率升高", "description": "上游 sms-a 超时率 12%，已自动切换 sms-b 但回执延迟",
        "severity": "medium", "labels": {"env": "prod", "provider": "sms-a"},
    }, actor="ingest:seed", now=t)
    inc_notify = conn.execute("SELECT id FROM incidents WHERE service_id=? ORDER BY created_at DESC LIMIT 1",
                              (svc_notify["id"],)).fetchone()["id"]
    svc.advance_escalations(t)
    resp = resolve_oncall(conn, sched_business["id"], t)["current"]["responder"]
    svc.ack_incident(inc_notify, resp["id"], "已切换备用通道，观察回执", actor="seed", now=start + 3720)

    # 3) 升级中：结算接口 P99 延迟（核心策略，两轮；已走完第 1 轮三步，下一轮 10 分钟后到期）
    t0 = now - 1200.0
    svc.ingest_alert({
        "event_id": "demo-evt-003", "service_id": svc_checkout["id"], "fingerprint": "checkout.p99_latency",
        "title": "结算接口 P99 延迟突破 2s", "description": "过去 5 分钟 P99 2.4s、错误率 1.8%，疑似数据库连接池耗尽",
        "severity": "critical", "labels": {"env": "prod", "region": "shanghai"},
    }, actor="ingest:seed", now=t0)
    inc_checkout = conn.execute("SELECT id FROM incidents WHERE service_id=? ORDER BY created_at DESC LIMIT 1",
                                (svc_checkout["id"],)).fetchone()["id"]
    svc.advance_escalations(t0)             # 第 1 轮 · 第 1 步 → 平台值班表
    svc.advance_escalations(t0 + 300.0)     # 第 1 轮 · 第 2 步 → 林夏
    svc.advance_escalations(t0 + 900.0)     # 第 1 轮 · 第 3 步 → 沈舟；下一轮第 1 步在 t0+1800（now+600）
    svc.ingest_alert({
        "event_id": "demo-evt-003b", "service_id": svc_checkout["id"], "fingerprint": "checkout.p99_latency",
        "title": "结算接口 P99 延迟突破 2s", "description": "重复告警：同一指纹，合并到既有事件",
        "severity": "high", "labels": {"env": "prod", "region": "shanghai"},
    }, actor="ingest:seed", now=now - 30.0)

    # 4) 刚触发：账务库只读副本延迟（数据库策略首步已通知数据库值班，下一轮 8 分钟后到期）
    tl = now - 100.0
    svc.ingest_alert({
        "event_id": "demo-evt-004", "service_id": svc_ledger["id"], "fingerprint": "ledger.replication_lag",
        "title": "账务库只读副本延迟超过 30s", "description": "ledger-03 只读副本回放延迟 34s，写入主库正常",
        "severity": "high", "labels": {"env": "prod", "shard": "ledger-03"},
    }, actor="ingest:seed", now=tl)
    inc_ledger = conn.execute("SELECT id FROM incidents WHERE service_id=? ORDER BY created_at DESC LIMIT 1",
                              (svc_ledger["id"],)).fetchone()["id"]
    svc.advance_escalations(tl)

    if token_file:
        _write_secret_file(token_file, admin_token + "\n")
    if tokens_file:
        payload = {
            "admin": admin_token,
            "tokens": tokens,
            "keys": {k: (v[:11] + "…") for k, v in tokens.items()},
        }
        _write_secret_file(tokens_file, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")

    return {
        "seeded": True,
        "now": now,
        "tokens": tokens,
        "summary": _summary(svc),
        "ids": {
            "schedules": {"platform": sched_platform["id"], "database": sched_database["id"],
                          "business": sched_business["id"]},
            "policies": {"core": policy_core["id"], "database": policy_db["id"], "standard": policy_standard["id"]},
            "services": {"checkout": svc_checkout["id"], "ledger": svc_ledger["id"],
                         "notify": svc_notify["id"], "search": svc_search["id"]},
            "incidents": {"search_resolved": inc_search, "notify_acknowledged": inc_notify,
                          "checkout_triggered": inc_checkout, "ledger_triggered": inc_ledger},
        },
    }
