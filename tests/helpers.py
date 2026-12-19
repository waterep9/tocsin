"""测试辅助：快速搭建目录与常用断言。"""

from __future__ import annotations

import json
import sqlite3
from typing import Any


def make_catalog(svc, now: float, *, wait: int = 300, rounds: int = 2) -> dict[str, Any]:
    """创建 3 位值班人、每日轮值表、一条单步策略与一个服务。"""
    users = []
    for idx, (name, email) in enumerate([("甲", "jia@example.com"), ("乙", "yi@example.com"), ("丙", "bing@example.com")]):
        users.append(svc.create_user(name, email, "Asia/Shanghai", "", actor="test", now=now + idx))
    schedule = svc.create_schedule(
        "主值班", "Asia/Shanghai", "daily", 9, 0, 0, "2026-12-01",
        [users[0]["id"], users[1]["id"]], actor="test", now=now + 10,
    )
    policy = svc.create_policy(
        "默认升级", [{"target_type": "schedule", "target_id": schedule["id"], "wait_sec": wait}],
        rounds=rounds, actor="test", now=now + 11,
    )
    service = svc.create_service("checkout", "结算服务", policy["id"], "medium", actor="test", now=now + 12)
    return {"users": users, "schedule": schedule, "policy": policy, "service": service}


def alert_payload(service_id: str, fingerprint: str = "fp-1", **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "service_id": service_id,
        "fingerprint": fingerprint,
        "title": "接口延迟升高",
        "description": "P99 超过阈值",
        "severity": "high",
        "labels": {"env": "prod"},
    }
    data.update(overrides)
    return data


def fetch(table: str, db_path: str, where: str = "1=1", params: tuple = ()) -> list[dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(f"SELECT * FROM {table} WHERE {where}", params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def exec_sql(db_path: str, sql: str, params: tuple = ()) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def json_col(row: dict[str, Any], column: str) -> Any:
    return json.loads(row[column])
