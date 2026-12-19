"""Tocsin 命令行入口：serve / seed / trigger / oncall / verify。"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__
from .config import Settings
from .db import Database
from .errors import TocsinError
from .seed import seed_demo
from .service import SEVERITIES, Service


def _add_db_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=argparse.SUPPRESS, help="SQLite 数据库路径（也可写在子命令之前）")


def build_parser() -> argparse.ArgumentParser:
    default_db = os.environ.get("TOCSIN_DB", "data/tocsin.db")
    parser = argparse.ArgumentParser(prog="tocsin", description="Tocsin — 值班告警与事件升级平台")
    parser.add_argument("--version", action="version", version=f"tocsin {__version__}")
    parser.add_argument("--db", default=default_db, help="SQLite 数据库路径（默认 data/tocsin.db 或 TOCSIN_DB）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="启动 API、控制台与后台 Worker")
    _add_db_option(p_serve)
    p_serve.add_argument("--host", default=os.environ.get("TOCSIN_HOST", "127.0.0.1"))
    p_serve.add_argument("--port", type=int, default=int(os.environ.get("TOCSIN_PORT", "8080")))
    p_serve.add_argument("--no-workers", action="store_true", help="只启动 HTTP 层，不启动升级/投递后台线程")

    p_seed = sub.add_parser("seed", help="写入演示数据（要求空库）")
    _add_db_option(p_seed)
    p_seed.add_argument("--token-file", default=None, help="管理员令牌输出路径（默认 <db>.token）")
    p_seed.add_argument("--tokens-file", default=None, help="全部演示令牌输出路径（默认与 db 同目录 demo_tokens.json）")

    p_trigger = sub.add_parser("trigger", help="直接向库内服务注入一条告警（不经过 HTTP）")
    _add_db_option(p_trigger)
    p_trigger.add_argument("--service", required=True, help="服务 ID 或名称")
    p_trigger.add_argument("--fingerprint", required=True)
    p_trigger.add_argument("--title", required=True)
    p_trigger.add_argument("--description", default="")
    p_trigger.add_argument("--severity", default=None, choices=list(SEVERITIES))
    p_trigger.add_argument("--event-id", default=None)
    p_trigger.add_argument("--advance", action="store_true", help="注入后立刻推进一次到期升级步骤")

    p_oncall = sub.add_parser("oncall", help="查看当前（或指定时刻）各值班表的值班人")
    _add_db_option(p_oncall)
    p_oncall.add_argument("--at", type=float, default=None, help="Unix 秒时间戳，默认当前时间")

    p_verify = sub.add_parser("verify", help="校验审计哈希链")
    _add_db_option(p_verify)
    return parser


def _settings_for(db_path: str) -> Settings:
    settings = Settings.from_env()
    settings.db_path = db_path
    return settings


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api import create_app

    settings = _settings_for(args.db)
    if args.no_workers:
        settings.start_workers = False
    app = create_app(settings=settings)
    token_file = settings.resolved_token_file
    print(f"Tocsin 服务启动：http://{args.host}:{args.port}")
    print(f"控制台令牌文件：{token_file}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def _cmd_seed(args: argparse.Namespace) -> int:
    settings = _settings_for(args.db)
    db = Database(args.db)
    svc = Service(db, settings=settings)
    token_file = args.token_file or str(Path(args.db).with_suffix(".token"))
    tokens_file = args.tokens_file or str(Path(args.db).with_name("demo_tokens.json"))
    try:
        result = seed_demo(svc, time.time(), token_file=token_file, tokens_file=tokens_file)
    except TocsinError as exc:
        if exc.code == "already_seeded":
            print(exc.message)
            return 0
        print(json.dumps(exc.as_dict(), ensure_ascii=False), file=sys.stderr)
        return 1
    finally:
        db.close()
    s = result["summary"]
    print("演示数据已写入：", args.db)
    print(f"  人员 {s['users']} · 值班表 {s['schedules']} · 策略 {s['policies']} · 服务 {s['services']}")
    print(f"  事件 {s['incidents_by_status']} · 告警 {s['alerts']} · 通知 {s['notifications_by_status']}")
    print(f"  升级任务 {s['jobs_by_status']} · 审计 {s['audit_entries']} 条")
    print(f"管理员令牌文件：{token_file}")
    print(f"全部演示令牌：{tokens_file}")
    print("演示令牌（明文仅本次展示）：")
    for name, token in result["tokens"].items():
        print(f"  {name:18s} {token}")
    return 0


def _cmd_trigger(args: argparse.Namespace) -> int:
    settings = _settings_for(args.db)
    db = Database(args.db)
    svc = Service(db, settings=settings)
    now = time.time()
    try:
        conn = db.conn()
        row = conn.execute("SELECT id FROM services WHERE id=? OR name=?", (args.service, args.service)).fetchone()
        if not row:
            print(f"服务不存在: {args.service}", file=sys.stderr)
            return 1
        status, body, replayed = svc.ingest_alert({
            "event_id": args.event_id, "service_id": row["id"], "fingerprint": args.fingerprint,
            "title": args.title, "description": args.description, "severity": args.severity, "labels": {},
        }, actor="cli", now=now)
        out: dict[str, Any] = {"http_status": status, "response": body, "replayed": replayed}
        if args.advance:
            out["escalation"] = svc.advance_escalations(now)
        print(json.dumps(out, ensure_ascii=False, indent=2))
    except TocsinError as exc:
        print(json.dumps(exc.as_dict(), ensure_ascii=False), file=sys.stderr)
        return 1
    finally:
        db.close()
    return 0


def _cmd_oncall(args: argparse.Namespace) -> int:
    db = Database(args.db)
    svc = Service(db, settings=_settings_for(args.db))
    try:
        data = svc.oncall_all(args.at)
        print(json.dumps(data, ensure_ascii=False, indent=2))
    finally:
        db.close()
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    db = Database(args.db)
    svc = Service(db, settings=_settings_for(args.db))
    try:
        result = svc.verify_audit()
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result["ok"] else 1
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "seed":
        return _cmd_seed(args)
    if args.command == "trigger":
        return _cmd_trigger(args)
    if args.command == "oncall":
        return _cmd_oncall(args)
    if args.command == "verify":
        return _cmd_verify(args)
    parser.error("未知命令")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
