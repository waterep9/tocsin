"""运行配置（全部可用环境变量覆盖）。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .notifications import parse_allow_hosts


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    try:
        return float(raw) if raw is not None else default
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    try:
        return int(raw) if raw is not None else default
    except ValueError:
        return default


@dataclass
class Settings:
    db_path: str = "data/tocsin.db"
    token_file: str = ""
    start_workers: bool = True
    tick_interval: float = 0.1
    notify_interval: float = 0.15
    notify_threads: int = 1
    lease_sec: float = 15.0
    max_attempts: int = 3
    backoff_base: float = 1.0
    webhook_secret: str = "tocsin-dev-webhook-secret"
    webhook_allow_hosts: frozenset[str] = field(default_factory=frozenset)
    rate_capacity: float = 1200.0
    rate_refill: float = 600.0
    max_body_bytes: int = 1024 * 1024
    static_dir: str = field(default_factory=lambda: str(Path(__file__).resolve().parent / "static"))

    @property
    def resolved_token_file(self) -> str:
        if self.token_file:
            return self.token_file
        return str(Path(self.db_path).with_suffix(".token"))

    @classmethod
    def from_env(cls) -> "Settings":
        default_db = os.environ.get("TOCSIN_DB", "data/tocsin.db")
        static = str(Path(__file__).resolve().parent / "static")
        return cls(
            db_path=default_db,
            token_file=os.environ.get("TOCSIN_TOKEN_FILE", ""),
            start_workers=_env_bool("TOCSIN_WORKERS", True),
            tick_interval=_env_float("TOCSIN_TICK_INTERVAL", 0.1),
            notify_interval=_env_float("TOCSIN_NOTIFY_INTERVAL", 0.15),
            notify_threads=max(1, _env_int("TOCSIN_NOTIFY_THREADS", 1)),
            lease_sec=_env_float("TOCSIN_LEASE_SEC", 15.0),
            max_attempts=max(1, _env_int("TOCSIN_MAX_ATTEMPTS", 3)),
            backoff_base=_env_float("TOCSIN_BACKOFF_BASE", 1.0),
            webhook_secret=os.environ.get("TOCSIN_WEBHOOK_SECRET", "tocsin-dev-webhook-secret"),
            webhook_allow_hosts=parse_allow_hosts(os.environ.get("TOCSIN_WEBHOOK_ALLOW_HOSTS", "")),
            rate_capacity=_env_float("TOCSIN_RATE_CAPACITY", 1200.0),
            rate_refill=_env_float("TOCSIN_RATE_REFILL", 600.0),
            max_body_bytes=_env_int("TOCSIN_MAX_BODY_BYTES", 1024 * 1024),
            static_dir=os.environ.get("TOCSIN_STATIC_DIR", static),
        )
