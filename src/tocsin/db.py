"""SQLite 持久层。

约定：
- WAL 是库级设置，只在初始化时设置一次；`synchronous=NORMAL`、`busy_timeout` 是每连接设置。
- 进程级 `RLock` + `BEGIN IMMEDIATE` 把写事务串行化；一次确认、一次升级步进、一次通知写入
  与其对应的状态迁移、时间线、审计全部在同一事务里原子提交。
- `write()` 可嵌套：内层直接加入外层事务，由外层统一提交或回滚。
- 领域逻辑所需时间由调用方显式传入，数据库层不取系统时间。
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  email       TEXT NOT NULL UNIQUE,
  timezone    TEXT NOT NULL DEFAULT 'UTC',
  webhook_url TEXT NOT NULL DEFAULT '',
  active      INTEGER NOT NULL DEFAULT 1,
  created_at  REAL NOT NULL,
  updated_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  revision   INTEGER NOT NULL DEFAULT 1,
  steps_json TEXT NOT NULL,
  rounds     INTEGER NOT NULL DEFAULT 1,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
  id             TEXT PRIMARY KEY,
  name           TEXT NOT NULL UNIQUE,
  timezone       TEXT NOT NULL,
  rotation_kind  TEXT NOT NULL CHECK(rotation_kind IN ('daily', 'weekly')),
  handoff_hour   INTEGER NOT NULL,
  handoff_minute INTEGER NOT NULL,
  weekday        INTEGER NOT NULL DEFAULT 0,
  anchor_date    TEXT NOT NULL,
  revision       INTEGER NOT NULL DEFAULT 1,
  created_at     REAL NOT NULL,
  updated_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS schedule_participants (
  schedule_id TEXT NOT NULL,
  position    INTEGER NOT NULL,
  user_id     TEXT NOT NULL,
  PRIMARY KEY (schedule_id, position),
  UNIQUE (schedule_id, user_id)
);

CREATE TABLE IF NOT EXISTS schedule_overrides (
  id           TEXT PRIMARY KEY,
  schedule_id  TEXT NOT NULL,
  responder_id TEXT NOT NULL,
  start_at     REAL NOT NULL,
  end_at       REAL NOT NULL,
  note         TEXT NOT NULL DEFAULT '',
  created_by   TEXT NOT NULL DEFAULT '',
  created_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_overrides_schedule_time ON schedule_overrides(schedule_id, start_at, end_at);

CREATE TABLE IF NOT EXISTS services (
  id               TEXT PRIMARY KEY,
  name             TEXT NOT NULL UNIQUE,
  description      TEXT NOT NULL DEFAULT '',
  policy_id        TEXT NOT NULL,
  default_severity TEXT NOT NULL DEFAULT 'medium',
  enabled          INTEGER NOT NULL DEFAULT 1,
  created_at       REAL NOT NULL,
  updated_at       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
  id                  TEXT PRIMARY KEY,
  service_id          TEXT NOT NULL,
  fingerprint         TEXT NOT NULL,
  title               TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  severity            TEXT NOT NULL,
  status              TEXT NOT NULL CHECK(status IN ('triggered', 'acknowledged', 'resolved')),
  policy_id           TEXT NOT NULL,
  policy_revision     INTEGER NOT NULL,
  policy_snapshot_json TEXT NOT NULL,
  escalation_epoch    INTEGER NOT NULL DEFAULT 1,
  escalation_round    INTEGER NOT NULL DEFAULT 0,
  escalation_step     INTEGER NOT NULL DEFAULT 0,
  escalation_state    TEXT NOT NULL DEFAULT 'running',
  next_escalation_at  REAL,
  alert_count         INTEGER NOT NULL DEFAULT 1,
  first_alert_at      REAL NOT NULL,
  last_alert_at       REAL NOT NULL,
  acked_at            REAL,
  acked_by            TEXT,
  resolved_at         REAL,
  resolved_by         TEXT,
  revision            INTEGER NOT NULL DEFAULT 1,
  created_at          REAL NOT NULL,
  updated_at          REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_open ON incidents(service_id, fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
  id           TEXT PRIMARY KEY,
  event_id     TEXT UNIQUE,
  incident_id  TEXT NOT NULL,
  service_id   TEXT NOT NULL,
  fingerprint  TEXT NOT NULL,
  title        TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  severity     TEXT NOT NULL,
  labels_json  TEXT NOT NULL DEFAULT '{}',
  received_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id, received_at);

CREATE TABLE IF NOT EXISTS incident_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL,
  kind        TEXT NOT NULL,
  actor       TEXT NOT NULL DEFAULT '',
  data_json   TEXT NOT NULL DEFAULT '{}',
  at          REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_incident ON incident_events(incident_id, id);

CREATE TABLE IF NOT EXISTS escalation_jobs (
  id             TEXT PRIMARY KEY,
  incident_id    TEXT NOT NULL,
  round          INTEGER NOT NULL,
  step           INTEGER NOT NULL,
  incident_epoch INTEGER NOT NULL,
  due_at         REAL NOT NULL,
  status         TEXT NOT NULL DEFAULT 'pending',
  created_at     REAL NOT NULL,
  finished_at    REAL,
  UNIQUE (incident_id, round, step, incident_epoch)
);
CREATE INDEX IF NOT EXISTS idx_jobs_due ON escalation_jobs(status, due_at);

CREATE TABLE IF NOT EXISTS notifications (
  id              TEXT PRIMARY KEY,
  incident_id     TEXT NOT NULL,
  job_id          TEXT NOT NULL,
  step            INTEGER NOT NULL,
  round           INTEGER NOT NULL,
  target_type     TEXT NOT NULL,
  target_id       TEXT NOT NULL,
  responder_id    TEXT NOT NULL,
  webhook_url     TEXT NOT NULL DEFAULT '',
  payload_json    TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'pending',
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at REAL NOT NULL,
  lease_token     TEXT,
  lease_until     REAL,
  last_status_code INTEGER,
  last_error      TEXT,
  created_at      REAL NOT NULL,
  updated_at      REAL NOT NULL,
  delivered_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_notif_incident ON notifications(incident_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notif_due ON notifications(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_notif_lease ON notifications(status, lease_until);

CREATE TABLE IF NOT EXISTS idempotency (
  key           TEXT PRIMARY KEY,
  method        TEXT NOT NULL,
  path          TEXT NOT NULL,
  body_sha256   TEXT NOT NULL,
  status_code   INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id          TEXT PRIMARY KEY,
  prefix      TEXT NOT NULL UNIQUE,
  name        TEXT NOT NULL,
  digest      TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  user_id     TEXT,
  active      INTEGER NOT NULL DEFAULT 1,
  created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._connections: list[sqlite3.Connection] = []
        self._conn_lock = threading.Lock()
        self._closed = False
        self._init_schema()

    def _new_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        with self._conn_lock:
            self._connections.append(conn)
        return conn

    def conn(self) -> sqlite3.Connection:
        if self._closed:
            raise sqlite3.ProgrammingError("database is closed")
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._new_connection()
            self._local.conn = conn
            self._local.depth = 0
        return conn

    def _init_schema(self) -> None:
        conn = self.conn()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        conn = self.conn()
        depth = getattr(self._local, "depth", 0)
        if depth > 0:
            self._local.depth = depth + 1
            try:
                yield conn
            finally:
                self._local.depth = depth
            return
        with self._write_lock:
            self._local.depth = 1
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.rollback()
                raise
            else:
                conn.commit()
            finally:
                self._local.depth = 0

    def close(self) -> None:
        self._closed = True
        with self._conn_lock:
            conns = list(self._connections)
            self._connections.clear()
        for c in conns:
            try:
                c.close()
            except Exception:
                pass
