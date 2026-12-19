"""API Key 与令牌桶限流。

- Key 明文形如 `sk_<8hex>.<secret>`，数据库只存 `sha256(secret)` 与公开前缀；
- 作用域：`* / ingest / read / respond / admin / audit / metrics`；
- Key 可选绑定一个 responder（`user_id`），确认事件时以绑定身份为准；
- 每个 Key 独立令牌桶（容量、每秒补充速率可配）。
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import threading
from dataclasses import dataclass
from typing import Any

SCOPES = ("*", "ingest", "read", "respond", "admin", "audit", "metrics")
MAX_KEY_NAME = 64


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def generate_key() -> tuple[str, str, str, str]:
    """返回 (prefix, secret, digest, token)。"""
    prefix = secrets.token_hex(4)
    secret = secrets.token_urlsafe(24)
    token = f"sk_{prefix}.{secret}"
    return prefix, secret, hash_secret(secret), token


def parse_token(token: str) -> tuple[str, str] | None:
    if not token or not token.startswith("sk_") or "." not in token:
        return None
    body = token[3:]
    prefix, _, secret = body.partition(".")
    if len(prefix) != 8 or not prefix or not secret:
        return None
    try:
        int(prefix, 16)
    except ValueError:
        return None
    return prefix, secret


@dataclass(frozen=True)
class Principal:
    prefix: str
    name: str
    scopes: frozenset[str]
    user_id: str | None

    @property
    def actor(self) -> str:
        return self.user_id or f"key:{self.prefix}"

    def allows(self, required: tuple[str, ...]) -> bool:
        if "*" in self.scopes:
            return True
        return any(scope in self.scopes for scope in required)


class TokenBucket:
    def __init__(self, capacity: float, refill_per_sec: float) -> None:
        self.capacity = float(capacity)
        self.refill = float(refill_per_sec)
        self._tokens = float(capacity)
        self._last: float | None = None
        self._lock = threading.Lock()

    def _refill(self, now: float) -> None:
        if self._last is None:
            self._last = now
            return
        if self.refill > 0 and now > self._last:
            self._tokens = min(self.capacity, self._tokens + (now - self._last) * self.refill)
        self._last = now

    def take(self, now: float) -> tuple[bool, float]:
        """取 1 个令牌；失败时返回建议重试等待秒数。"""
        with self._lock:
            self._refill(now)
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True, 0.0
            if self.refill <= 0:
                return False, 1.0
            return False, math.ceil(((1.0 - self._tokens) / self.refill) * 1000.0) / 1000.0


class RateLimiter:
    def __init__(self, capacity: float, refill_per_sec: float) -> None:
        self.capacity = float(capacity)
        self.refill = float(refill_per_sec)
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def check(self, key: str, now: float) -> tuple[bool, float]:
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = TokenBucket(self.capacity, self.refill)
                self._buckets[key] = bucket
        return bucket.take(now)


def normalize_scopes(scopes: list[str] | tuple[str, ...]) -> list[str]:
    seen: list[str] = []
    for scope in scopes:
        if scope not in SCOPES:
            raise ValueError(f"unknown scope: {scope}")
        if scope not in seen:
            seen.append(scope)
    if not seen:
        raise ValueError("at least one scope is required")
    if "*" in seen:
        return ["*"]
    return sorted(seen)


def verify_principal(conn: Any, token: str) -> Principal | None:
    parsed = parse_token(token)
    if not parsed:
        return None
    prefix, secret = parsed
    row = conn.execute("SELECT * FROM api_keys WHERE prefix=? AND active=1", (prefix,)).fetchone()
    if not row:
        return None
    if not hmac.compare_digest(row["digest"], hash_secret(secret)):
        return None
    import json

    return Principal(prefix=prefix, name=row["name"], scopes=frozenset(json.loads(row["scopes_json"])), user_id=row["user_id"])
