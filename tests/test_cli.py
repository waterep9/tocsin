"""CLI 与演示数据测试：seed 幂等拒绝、trigger 去重、oncall、verify 篡改检测。"""

from __future__ import annotations

import json
import sqlite3
import time

from tocsin.cli import main


def _run_cli(capsys, argv):
    rc = main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_seed_demo_cli_and_repeat_refusal(tmp_path, capsys):
    db_path = tmp_path / "demo.db"
    token_file = tmp_path / "admin.token"
    tokens_file = tmp_path / "demo_tokens.json"
    argv = ["--db", str(db_path), "seed", "--token-file", str(token_file), "--tokens-file", str(tokens_file)]
    rc, out, err = _run_cli(capsys, argv)
    assert rc == 0 and err == ""
    assert "演示数据已写入" in out
    assert "人员 6 · 值班表 3 · 策略 3 · 服务 4" in out

    admin_token = token_file.read_text(encoding="utf-8").strip()
    payload = json.loads(tokens_file.read_text(encoding="utf-8"))
    assert payload["admin"] == admin_token and len(payload["tokens"]) == 6
    assert payload["tokens"]["admin"] == admin_token
    for name in ("ingest", "viewer", "responder_linxia", "auditor", "metrics"):
        assert payload["tokens"][name].startswith("sk_") and payload["tokens"][name] != admin_token

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 6
        assert conn.execute("SELECT COUNT(*) FROM schedules").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM policies").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 4
        assert conn.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0] == 6
        incidents = {r["status"]: r["c"] for r in conn.execute(
            "SELECT status, COUNT(*) AS c FROM incidents GROUP BY status")}
        assert incidents == {"resolved": 1, "acknowledged": 1, "triggered": 2}
        assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 5
        notifications = {r["status"]: r["c"] for r in conn.execute(
            "SELECT status, COUNT(*) AS c FROM notifications GROUP BY status")}
        assert notifications == {"recorded": 6}
        jobs = {r["status"]: r["c"] for r in conn.execute(
            "SELECT status, COUNT(*) AS c FROM escalation_jobs GROUP BY status")}
        assert jobs == {"done": 6, "cancelled": 2, "pending": 2}
        # 演示令牌以明文只在本次输出，数据库只保存摘要
        assert conn.execute("SELECT COUNT(*) FROM api_keys WHERE digest=?", (admin_token,)).fetchone()[0] == 0
        # 演示数据中的合并告警：同一事件两条告警，级别只升不降
        merged = conn.execute(
            "SELECT alert_count, severity FROM incidents WHERE escalation_state='running' AND alert_count=2"
        ).fetchone()
        assert merged is not None and merged["severity"] == "critical"
        # 审计链自洽
        cols = [r["hash"] for r in conn.execute("SELECT hash FROM audit_log ORDER BY id")]
        assert len(cols) >= 35 and len(set(cols)) == len(cols)
    finally:
        conn.close()

    # 已有数据的库拒绝重复 seed（CLI 友好返回 0 并说明）
    rc2, out2, _ = _run_cli(capsys, ["--db", str(db_path), "seed"])
    assert rc2 == 0 and "拒绝重复写入演示数据" in out2


def test_cli_trigger_oncall_and_verify(tmp_path, capsys):
    db_path = tmp_path / "demo.db"
    rc, _out, _err = _run_cli(capsys, ["--db", str(db_path), "seed"])
    assert rc == 0

    rc, out, _ = _run_cli(capsys, [
        "--db", str(db_path), "trigger", "--service", "checkout-api", "--fingerprint", "cli.fp",
        "--title", "CLI 注入告警", "--description", "来自命令行", "--advance",
    ])
    assert rc == 0
    first = json.loads(out)
    assert first["http_status"] == 201 and first["replayed"] is False
    assert first["response"]["incident_created"] is True and first["response"]["severity"] == "critical"
    assert first["escalation"]["processed"] == 1 and first["escalation"]["notified"] == 1
    assert first["escalation"]["scheduled"] == 1
    inc_id = first["response"]["incident_id"]

    rc, out, _ = _run_cli(capsys, [
        "--db", str(db_path), "trigger", "--service", "checkout-api", "--fingerprint", "cli.fp",
        "--title", "重复告警", "--advance",
    ])
    assert rc == 0
    second = json.loads(out)
    assert second["http_status"] == 200 and second["response"]["attached"] is True
    assert second["response"]["incident_id"] == inc_id and second["escalation"]["processed"] == 0

    rc, out, err = _run_cli(capsys, ["--db", str(db_path), "trigger", "--service", "no-such-svc",
                                     "--fingerprint", "x", "--title", "x"])
    assert rc == 1 and out == "" and "服务不存在" in err
    rc, out, err = _run_cli(capsys, ["--db", str(db_path), "trigger", "--service", "checkout-api",
                                     "--fingerprint", "x", "--title", ""])
    assert rc == 1 and out == "" and json.loads(err)["error"] == "invalid_title"

    rc, out, _ = _run_cli(capsys, ["--db", str(db_path), "oncall", "--at", str(time.time())])
    assert rc == 0
    oncall = json.loads(out)
    assert oncall["at"] is not None and len(oncall["schedules"]) == 3
    assert all("current" in s and "next_change_at" in s for s in oncall["schedules"])

    rc, out, _ = _run_cli(capsys, ["--db", str(db_path), "verify"])
    assert rc == 0
    verified = json.loads(out)
    assert verified["ok"] is True and verified["checked"] >= 38 and verified["broken_at"] is None

    # 篡改任意一条审计记录后 verify 必须定位到该行并返回非零退出码
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("UPDATE audit_log SET detail_json='{}' WHERE id=2")
        conn.commit()
    finally:
        conn.close()
    rc, out, _ = _run_cli(capsys, ["--db", str(db_path), "verify"])
    assert rc == 1
    tampered = json.loads(out)
    assert tampered["ok"] is False and tampered["broken_at"] == 2
