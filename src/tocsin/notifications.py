"""通知投递：出站白名单、HMAC 签名、租约领取、重试退避与写回围栏。

状态机：
- 值班人的 webhook 为空：升级步进时直接落为 `recorded`（只留通知记录，不外发）；
- webhook 非空：`pending` → `sending`（领取时 attempts+1，签发 lease_token 与 lease_until）
  → `delivered` / `pending`（指数退避后再试）/ `dead`（达到上限）；
- 通知被确认/解决取消后状态变为 `cancelled`；迟到的投递写回在事务内校验
  `status='sending' AND lease_token=?`，不匹配则记为 lost，不会覆盖取消结果；
- 进程崩溃导致租约过期：其它 worker 可重新领取；若尝试次数已耗尽直接判 `dead`。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from typing import Callable
from urllib.parse import urlparse

import httpx

from .db import Database
from .errors import Invalid
from .metrics import Metrics

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
Sender = Callable[[str, bytes, dict[str, str]], "tuple[int | None, str | None]"]


def parse_allow_hosts(raw: str | None) -> frozenset[str]:
    hosts = {h.strip().lower() for h in (raw or "").split(",") if h.strip()}
    return frozenset(hosts)


def validate_webhook_url(url: str, allow_hosts: frozenset[str] = frozenset()) -> str:
    if not isinstance(url, str) or not url.strip():
        raise Invalid("invalid_webhook_url", "webhook_url 不能为空")
    url = url.strip()
    if len(url) > 1000:
        raise Invalid("invalid_webhook_url", "webhook_url 过长")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise Invalid("invalid_webhook_url", "webhook_url 仅支持 http/https")
    if parsed.username is not None or parsed.password is not None:
        raise Invalid("invalid_webhook_url", "webhook_url 不允许内嵌凭据")
    if not parsed.hostname:
        raise Invalid("invalid_webhook_url", "webhook_url 缺少主机名")
    host = parsed.hostname.lower()
    allowed = LOOPBACK_HOSTS | {h.lower() for h in allow_hosts}
    if host not in allowed:
        raise Invalid(
            "webhook_host_not_allowed",
            f"webhook 主机 {host} 不在出站白名单中（默认仅允许回环地址，可用 TOCSIN_WEBHOOK_ALLOW_HOSTS 扩展）",
        )
    return url


def sign_webhook(secret: str, timestamp: float | int, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{int(timestamp)}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return f"t={int(timestamp)},v1={mac}"


def verify_webhook_signature(secret: str, header: str, body: bytes, now: float | None = None,
                             tolerance: float = 300.0) -> bool:
    if not header:
        return False
    parts = dict(item.split("=", 1) for item in header.split(",") if "=" in item)
    try:
        ts = int(parts.get("t", ""))
    except ValueError:
        return False
    if now is not None and abs(float(now) - ts) > tolerance:
        return False
    expected = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))


def default_sender(url: str, body: bytes, headers: dict[str, str]) -> tuple[int | None, str | None]:
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False) as client:
            resp = client.post(url, content=body, headers=headers)
            resp.read()
            return int(resp.status_code), None
    except Exception as exc:  # 网络错误、超时、DNS 失败统一转为可重试失败
        return None, f"{type(exc).__name__}: {exc}"[:300]


def _candidates(conn: sqlite3.Connection, now: float, limit: int) -> list[str]:
    rows = conn.execute(
        "SELECT id FROM notifications "
        "WHERE (status='pending' AND next_attempt_at <= ?) OR (status='sending' AND lease_until IS NOT NULL AND lease_until <= ?) "
        "ORDER BY CASE WHEN status='sending' THEN lease_until ELSE next_attempt_at END ASC, created_at ASC LIMIT ?",
        (now, now, limit),
    ).fetchall()
    return [r["id"] for r in rows]


def deliver_due(db: Database, now: float, *, max_jobs: int = 20, lease_sec: float = 15.0,
                max_attempts: int = 3, backoff_base: float = 1.0, secret: str = "",
                sender: Sender | None = None, metrics: Metrics | None = None) -> dict[str, int]:
    """领取并投递到期通知。`now` 在一次调用内固定，写回时租约判定使用同一时刻。"""
    send = sender or default_sender
    counts = {"claimed": 0, "delivered": 0, "retry": 0, "dead": 0, "lost": 0}

    def bump(result: str) -> None:
        if metrics is not None:
            metrics.inc("tocsin_notification_delivery_total", {"result": result})

    for _ in range(max_jobs):
        cand = _candidates(db.conn(), now, 1)
        if not cand:
            break
        nid = cand[0]
        token: str | None = None
        with db.write() as conn:
            row = conn.execute("SELECT * FROM notifications WHERE id=?", (nid,)).fetchone()
            if row is None:
                continue
            if row["status"] == "pending":
                if row["next_attempt_at"] > now:
                    continue
            elif row["status"] == "sending":
                if row["lease_until"] is None or row["lease_until"] > now:
                    continue
            else:
                continue
            if int(row["attempts"]) >= max_attempts:
                conn.execute(
                    "UPDATE notifications SET status='dead', last_error=COALESCE(last_error, 'delivery lease expired'), "
                    "lease_token=NULL, lease_until=NULL, updated_at=? WHERE id=?",
                    (now, nid),
                )
                counts["dead"] += 1
                bump("dead")
                continue
            token = secrets.token_hex(12)
            attempts = int(row["attempts"]) + 1
            conn.execute(
                "UPDATE notifications SET status='sending', attempts=?, lease_token=?, lease_until=?, updated_at=? WHERE id=?",
                (attempts, token, now + lease_sec, now, nid),
            )
            counts["claimed"] += 1
            url = row["webhook_url"]
            body = row["payload_json"].encode("utf-8")

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "tocsin-notifier/1.0",
            "X-Tocsin-Signature": sign_webhook(secret, int(now), body),
            "X-Tocsin-Notification": nid,
        }
        status_code: int | None
        error: str | None
        try:
            status_code, error = send(url, body, headers)
        except Exception as exc:  # 注入的 sender 抛错也按可重试失败处理
            status_code, error = None, f"{type(exc).__name__}: {exc}"[:300]
        ok = status_code is not None and 200 <= int(status_code) < 300

        with db.write() as conn:
            row = conn.execute("SELECT * FROM notifications WHERE id=?", (nid,)).fetchone()
            if row is None or row["status"] != "sending" or row["lease_token"] != token:
                counts["lost"] += 1
                bump("lost")
                continue
            attempts = int(row["attempts"])
            if ok:
                conn.execute(
                    "UPDATE notifications SET status='delivered', delivered_at=?, last_status_code=?, last_error=NULL, "
                    "lease_token=NULL, lease_until=NULL, updated_at=? WHERE id=?",
                    (now, int(status_code), now, nid),
                )
                counts["delivered"] += 1
                bump("delivered")
            elif attempts >= max_attempts:
                conn.execute(
                    "UPDATE notifications SET status='dead', last_status_code=?, last_error=?, "
                    "lease_token=NULL, lease_until=NULL, updated_at=? WHERE id=?",
                    (status_code, (error or f"HTTP {status_code}")[:500], now, nid),
                )
                counts["dead"] += 1
                bump("dead")
            else:
                next_at = now + backoff_base * (2 ** (attempts - 1))
                conn.execute(
                    "UPDATE notifications SET status='pending', next_attempt_at=?, last_status_code=?, last_error=?, "
                    "lease_token=NULL, lease_until=NULL, updated_at=? WHERE id=?",
                    (next_at, status_code, (error or f"HTTP {status_code}")[:500], now, nid),
                )
                counts["retry"] += 1
                bump("retry")
    return counts
