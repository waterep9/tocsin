"""防篡改审计哈希链。

每行哈希覆盖：prev_hash|ts|actor|action|target|detail_json。`ts` 以固定 6 位小数文本落库，
`detail_json` 以规范化 JSON 文本落库，校验时直接对落库字符串重算，不做浮点/键序重建。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

GENESIS = "0" * 64


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def append_audit(conn: sqlite3.Connection, now: float, actor: str, action: str, target: str,
                 detail: dict[str, Any] | None = None) -> int:
    last = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    ts_text = f"{float(now):.6f}"
    detail_json = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = _sha256(f"{prev}|{ts_text}|{actor}|{action}|{target}|{detail_json}")
    cur = conn.execute(
        "INSERT INTO audit_log(ts, actor, action, target, detail_json, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
        (ts_text, actor, action, target, detail_json, prev, digest),
    )
    return int(cur.lastrowid)


def verify_audit(conn: sqlite3.Connection) -> dict[str, Any]:
    prev = GENESIS
    checked = 0
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    for row in rows:
        checked += 1
        expected = _sha256(f"{prev}|{row['ts']}|{row['actor']}|{row['action']}|{row['target']}|{row['detail_json']}")
        if row["prev_hash"] != prev or row["hash"] != expected:
            return {"ok": False, "checked": checked, "broken_at": row["id"]}
        prev = row["hash"]
    return {"ok": True, "checked": checked, "broken_at": None}
