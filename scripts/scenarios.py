"""Tocsin 端到端场景演练：真实 HTTP、真实回环 Webhook 接收端与后台围栏逻辑。

运行：`.venv/Scripts/python.exe scripts/scenarios.py`（可选 `--db D:/tmp/foo.db`）。
不依赖外部网络与 Docker；默认在临时目录创建干净数据库，不会污染演示数据。
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from tocsin.api import create_app  # noqa: E402
from tocsin.clock import ManualClock  # noqa: E402
from tocsin.config import Settings  # noqa: E402
from tocsin.notifications import verify_webhook_signature  # noqa: E402

SECRET = "tocsin-scenario-webhook-secret"
BASE = datetime(2026, 12, 2, 10, 0, tzinfo=ZoneInfo("Asia/Shanghai")).timestamp()


class Sink:
    """本地回环 Webhook 接收端：可切换 200/500，记录请求并支持在途回调。"""

    def __init__(self) -> None:
        self.mode = "ok"
        self.calls: list[dict] = []
        self.lock = threading.Lock()
        self.on_request = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - 标准库命名
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                with outer.lock:
                    mode = outer.mode
                    outer.calls.append({
                        "path": self.path,
                        "body": body,
                        "signature": self.headers.get("X-Tocsin-Signature", ""),
                        "notification": self.headers.get("X-Tocsin-Notification", ""),
                        "content_type": self.headers.get("Content-Type", ""),
                    })
                    callback = outer.on_request
                if callback is not None:
                    callback()
                code = 200 if mode == "ok" else 500
                self.send_response(code)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, fmt, *args):  # 静默日志
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/hook"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Tocsin 端到端场景演练")
    parser.add_argument("--db", default=None, help="数据库路径（默认临时目录中的干净库）")
    args = parser.parse_args()

    if args.db:
        db_path = Path(args.db)
        if db_path.exists():
            print(f"数据库已存在，请换一个干净路径: {db_path}", file=sys.stderr)
            return 2
        db_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        workdir = Path(tempfile.mkdtemp(prefix="tocsin-scenarios-"))
        db_path = workdir / "scenarios.db"

    settings = Settings(
        db_path=str(db_path), token_file=str(db_path.with_suffix(".token")),
        start_workers=False, webhook_secret=SECRET, rate_capacity=100000.0, rate_refill=50000.0,
        max_attempts=3, backoff_base=1.0, lease_sec=15.0,
    )
    clock = ManualClock(BASE)
    sink = Sink()
    sink.start()
    app = create_app(settings=settings, clock=clock)
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, cond: bool, detail: str = "") -> bool:
        checks.append((name, bool(cond), detail))
        return bool(cond)

    with TestClient(app) as client:
        svc = app.state.svc
        db_conn = app.state.db
        admin = Path(settings.token_file).read_text(encoding="utf-8").strip()

        def call(method: str, path: str, token: str | None = None, body=None, headers: dict | None = None):
            h = dict(headers or {})
            if token:
                h["Authorization"] = f"Bearer {token}"
            return client.request(method, path, headers=h, json=body)

        def alert_body(service_id: str, fingerprint: str, *, title="延迟升高", severity="high",
                       description="P99 超阈值", event_id=None, labels=None):
            out = {"service_id": service_id, "fingerprint": fingerprint, "title": title,
                   "description": description, "severity": severity, "labels": labels or {"env": "prod"}}
            if event_id is not None:
                out["event_id"] = event_id
            return out

        def q1(sql: str, params: tuple = ()):
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            try:
                return conn.execute(sql, params).fetchone()
            finally:
                conn.close()

        def exec_sql(sql: str, params: tuple = ()) -> None:
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(sql, params)
                conn.commit()
            finally:
                conn.close()

        # ------------------------------------------------------------------
        # 1. 基础端点与鉴权
        # ------------------------------------------------------------------
        check("健康检查 200 且版本一致", call("GET", "/healthz").json().get("version") == "1.0.0")
        root = call("GET", "/")
        check("控制台首页返回 HTML", root.status_code == 200 and "<title>Tocsin" in root.text)
        spec = call("GET", "/openapi.json").json()
        check("OpenAPI 暴露告警/事件/值班表路由",
              {"/api/alerts", "/api/incidents/{incident_id}/ack", "/api/schedules/{schedule_id}/oncall"} <= set(spec["paths"]))
        check("未带令牌访问受保护接口返回 401", call("GET", "/api/overview").status_code == 401)

        keys = {}
        for name, scopes, user_id in (("viewer", ["read"], None), ("ingest", ["ingest"], None),
                                      ("auditor", ["audit"], None), ("metrics", ["metrics"], None)):
            r = call("POST", "/api/keys", admin, {"name": name, "scopes": scopes, "user_id": user_id})
            keys[name] = r.json()["token"]
        check("创建 4 把最小作用域 Key", all(t.startswith("sk_") for t in keys.values()))
        check("只读 Key 不能摄入告警（403 insufficient_scope）",
              call("POST", "/api/alerts", keys["viewer"], alert_body("x", "x")).json().get("error") == "insufficient_scope")
        check("只读 Key 不能读取审计（403）", call("GET", "/api/audit", keys["viewer"]).status_code == 403)
        check("只读 Key 不能读取指标（403）", call("GET", "/metrics", keys["viewer"]).status_code == 403)
        metrics_resp = call("GET", "/metrics", keys["metrics"])
        check("指标 Key 读取 Prometheus 文本",
              metrics_resp.status_code == 200 and metrics_resp.headers["content-type"].startswith("text/plain; version=0.0.4"))
        check("审计 Key 可读空审计链",
              call("GET", "/api/audit", keys["auditor"]).json()["total"] == 5)

        # ------------------------------------------------------------------
        # 2. 人员 / 值班表 / 顶班
        # ------------------------------------------------------------------
        users = {}
        for key, name, email, tz in (("A", "林夏", "linxia@example.com", "Asia/Shanghai"),
                                     ("B", "周远", "zhouyuan@example.com", "UTC"),
                                     ("C", "苏晴", "suqing@example.com", "Europe/Berlin")):
            r = call("POST", "/api/users", admin, {"name": name, "email": email, "timezone": tz})
            users[key] = r.json()["id"]
            check(f"创建值班人 {name}", r.status_code == 201)
        uA, uB, uC = users["A"], users["B"], users["C"]
        dup = call("POST", "/api/users", admin, {"name": "重复", "email": "linxia@example.com"})
        check("重复邮箱返回 409 email_exists", dup.status_code == 409 and dup.json()["error"] == "email_exists")
        bad_wh = call("PATCH", f"/api/users/{uB}", admin, {"webhook_url": "https://hooks.example.com/x"})
        check("非白名单 Webhook 主机被拒绝 422", bad_wh.status_code == 422
              and bad_wh.json()["error"] == "webhook_host_not_allowed")

        sched = call("POST", "/api/schedules", admin, {
            "name": "主值班", "timezone": "Asia/Shanghai", "rotation_kind": "daily",
            "handoff_hour": 9, "handoff_minute": 0, "weekday": 0, "anchor_date": "2026-12-01",
            "participants": [uA, uB],
        })
        sid = sched.json()["id"]
        check("创建每日轮值表（09:00 Asia/Shanghai 交接）", sched.status_code == 201)

        oc_before = call("GET", f"/api/schedules/{sid}/oncall?at={BASE - 3601}", keys["viewer"]).json()
        oc_boundary = call("GET", f"/api/schedules/{sid}/oncall?at={BASE - 3600}", keys["viewer"]).json()
        check("交接前 1 秒仍属上一班（林夏）", oc_before["current"]["responder"]["id"] == uA
              and oc_before["current"]["source"] == "rotation")
        check("09:00 整点交接给下一班（周远）", oc_boundary["current"]["responder"]["id"] == uB
              and oc_boundary["period"]["start_at"] == BASE - 3600)

        weekly_bad = call("POST", "/api/schedules", admin, {
            "name": "错误周锚点", "timezone": "UTC", "rotation_kind": "weekly",
            "handoff_hour": 1, "handoff_minute": 0, "weekday": 0, "anchor_date": "2026-12-02",
            "participants": [uA, uB],
        })
        check("weekly 锚点必须落在指定 weekday（422）", weekly_bad.status_code == 422)

        ovr = call("POST", f"/api/schedules/{sid}/overrides", admin, {
            "responder_id": uC, "start_at": BASE, "end_at": BASE + 3600, "note": "午间顶班",
        })
        check("创建顶班安排 201", ovr.status_code == 201)
        ovr_id = ovr.json()["id"]
        during = call("GET", f"/api/oncall?at={BASE}", keys["viewer"]).json()
        view = next(s for s in during["schedules"] if s["schedule"]["id"] == sid)
        check("顶班优先于轮值（苏晴，source=override）",
              view["current"]["responder"]["id"] == uC and view["current"]["source"] == "override"
              and view["current"]["rotation_responder"]["id"] == uB)
        check("顶班结束后交还给轮值（周远）",
              view["next_change_at"] == BASE + 3600 and view["next_responder"]["id"] == uB
              and view["upcoming"][0]["source"] == "rotation")
        check("删除顶班恢复轮值",
              call("DELETE", f"/api/schedules/{sid}/overrides/{ovr_id}", admin).status_code == 200
              and call("GET", f"/api/schedules/{sid}/oncall?at={BASE}", keys["viewer"]).json()["current"]["responder"]["id"] == uB)

        # ------------------------------------------------------------------
        # 3. 策略 / 服务目录
        # ------------------------------------------------------------------
        p_core = call("POST", "/api/policies", admin, {
            "name": "核心服务多轮升级", "rounds": 2, "steps": [
                {"target_type": "schedule", "target_id": sid, "wait_sec": 60},
                {"target_type": "user", "target_id": uA, "wait_sec": 120},
                {"target_type": "user", "target_id": uB, "wait_sec": 180},
            ],
        })
        p_esc = call("POST", "/api/policies", admin, {
            "name": "值班表两级升级", "rounds": 2, "steps": [
                {"target_type": "schedule", "target_id": sid, "wait_sec": 100},
                {"target_type": "user", "target_id": uC, "wait_sec": 50},
            ],
        })
        p_wh = call("POST", "/api/policies", admin, {
            "name": "Webhook 直达", "rounds": 1, "steps": [
                {"target_type": "user", "target_id": uB, "wait_sec": 10},
            ],
        })
        check("创建三条升级策略", all(r.status_code == 201 for r in (p_core, p_esc, p_wh)))
        bad_policy = call("POST", "/api/policies", admin, {
            "name": "非法步骤", "steps": [{"target_type": "user", "target_id": "usr_x", "wait_sec": 0}],
        })
        check("wait_sec 越界被严格模型拒绝 422", bad_policy.status_code == 422
              and bad_policy.json()["error"] == "validation_error")

        services = {}
        for name, policy, sev in (("checkout-api", p_core.json()["id"], "critical"),
                                  ("esca-svc", p_esc.json()["id"], "medium"),
                                  ("wh-ok", p_wh.json()["id"], "high"),
                                  ("wh-retry", p_wh.json()["id"], "high"),
                                  ("wh-dead", p_wh.json()["id"], "high"),
                                  ("wh-lost", p_wh.json()["id"], "high")):
            r = call("POST", "/api/services", admin, {"name": name, "description": f"{name} 服务",
                                                      "policy_id": policy, "default_severity": sev})
            services[name] = r.json()["id"]
        check("创建 6 个服务", len(set(services.values())) == 6)
        check("重复服务名 409 service_name_exists",
              call("POST", "/api/services", admin, {"name": "checkout-api", "policy_id": p_core.json()["id"]})
              .json().get("error") == "service_name_exists")
        check("引用不存在的策略 422 policy_not_found",
              call("POST", "/api/services", admin, {"name": "坏策略服务", "policy_id": "pol_missing"})
              .json().get("error") == "policy_not_found")

        # ------------------------------------------------------------------
        # 4. 告警幂等 + event_id 去重 + 指纹合并 + 确认/解决围栏
        # ------------------------------------------------------------------
        clock.set(BASE)
        body1 = alert_body(services["checkout-api"], "checkout.p99", event_id="evt-1", severity="critical",
                           title="结算 P99 突破 2s")
        h_idem = {"Idempotency-Key": "sc-idem-1"}
        r1 = call("POST", "/api/alerts", keys["ingest"], body1, h_idem)
        check("首次告警 201 创建事件", r1.status_code == 201 and r1.json()["incident_created"] is True)
        inc1 = r1.json()["incident_id"]
        r1_replay = call("POST", "/api/alerts", keys["ingest"], body1, h_idem)
        check("同 Idempotency-Key 同体重放（Idempotent-Replay 头）",
              r1_replay.status_code == 201 and r1_replay.headers.get("idempotent-replay") == "true"
              and r1_replay.json() == r1.json())
        r1_conflict = call("POST", "/api/alerts", keys["ingest"], dict(body1, title="标题不同"), h_idem)
        check("同 Key 异体 409 idempotency_conflict", r1_conflict.status_code == 409
              and r1_conflict.json()["error"] == "idempotency_conflict")
        r1_dup = call("POST", "/api/alerts", keys["ingest"], body1, {"Idempotency-Key": "sc-idem-other"})
        check("重复 event_id 为事件级幂等（duplicate_event）",
              r1_dup.status_code == 200 and r1_dup.json()["duplicate_event"] is True
              and r1_dup.json()["incident_id"] == inc1)
        r1_merge = call("POST", "/api/alerts", keys["ingest"],
                        alert_body(services["checkout-api"], "checkout.p99", event_id="evt-2", severity="high",
                                   title="重复告警-低级别"))
        check("同指纹合并到未解决事件且级别只升不降",
              r1_merge.status_code == 200 and r1_merge.json()["attached"] is True
              and r1_merge.json()["severity"] == "critical")
        detail1 = call("GET", f"/api/incidents/{inc1}", keys["viewer"]).json()
        check("事件详情：告警 2 条、时间线 2 条、快照钉住 3 步 2 轮",
              len(detail1["alerts"]) == 2 and [e["kind"] for e in detail1["events"]] == ["incident.triggered", "alert.attached"]
              and detail1["incident"]["alert_count"] == 2
              and len(detail1["incident"]["policy_snapshot"]["steps"]) == 3
              and detail1["incident"]["policy_snapshot"]["rounds"] == 2)

        bound = call("POST", "/api/keys", admin, {"name": "林夏响应", "scopes": ["read", "respond"],
                                                  "user_id": uA}).json()["token"]
        unb = call("POST", "/api/keys", admin, {"name": "机动响应", "scopes": ["read", "respond"]}).json()["token"]
        clock.set(BASE + 5)
        mismatch = call("POST", f"/api/incidents/{inc1}/ack", bound, {"responder_id": uC, "note": "冒名"})
        check("绑定 Key 以他人身份确认被拒 403 responder_mismatch",
              mismatch.status_code == 403 and mismatch.json()["error"] == "responder_mismatch")
        ack1 = call("POST", f"/api/incidents/{inc1}/ack", bound, {"note": "已接手"})
        check("绑定 Key 确认成功并取消后续升级任务",
              ack1.status_code == 200 and ack1.json()["status"] == "acknowledged"
              and ack1.json()["acked_by"] == uA and ack1.json()["escalation_state"] == "cancelled"
              and ack1.json()["cancelled_jobs"] == 1 and ack1.json()["escalation_epoch"] == 2)
        clock.set(BASE + 50)
        check("确认后到期步骤不再推进（围栏生效）", svc.advance_escalations(BASE + 50)["processed"] == 0
              and q1("SELECT COUNT(*) AS c FROM notifications WHERE incident_id=?", (inc1,))["c"] == 0)
        check("重复确认 409 already_acknowledged",
              call("POST", f"/api/incidents/{inc1}/ack", unb, {"responder_id": uA}).json().get("error") == "already_acknowledged")
        check("解决时校验 responder 存在",
              call("POST", f"/api/incidents/{inc1}/resolve", unb, {"responder_id": "usr_missing"}).json().get("error") == "responder_not_found")
        res1 = call("POST", f"/api/incidents/{inc1}/resolve", unb, {"responder_id": uC, "note": "已恢复"})
        check("未绑定 Key 指定响应人解决成功", res1.status_code == 200 and res1.json()["status"] == "resolved"
              and res1.json()["resolved_by"] == uC)
        check("重复解决 409 already_resolved",
              call("POST", f"/api/incidents/{inc1}/resolve", unb, {"responder_id": uC}).json().get("error") == "already_resolved")
        check("只读 Key 写备注 403", call("POST", f"/api/incidents/{inc1}/notes", keys["viewer"], {"note": "x"}).status_code == 403)
        note = call("POST", f"/api/incidents/{inc1}/notes", unb, {"note": "复盘：连接池扩容"})
        check("响应 Key 写备注 201", note.status_code == 201 and note.json()["kind"] == "note.added")

        # ------------------------------------------------------------------
        # 5. 多轮升级推进 + 顶班实时解析 + 耗尽 + 陈旧任务围栏
        # ------------------------------------------------------------------
        t_esc = BASE + 1000
        clock.set(t_esc)
        ovr2 = call("POST", f"/api/schedules/{sid}/overrides", admin, {
            "responder_id": uC, "start_at": t_esc, "end_at": t_esc + 5000, "note": "事故期间顶班",
        })
        check("事故期间值班表顶班给苏晴", ovr2.status_code == 201)
        esc_alert = call("POST", "/api/alerts", keys["ingest"],
                         alert_body(services["esca-svc"], "esca.latency", severity="medium", title="升级演练"))
        inc2 = esc_alert.json()["incident_id"]
        adv1 = svc.advance_escalations(t_esc)
        check("第 1 轮第 1 步通知值班表当前顶班人（苏晴）",
              adv1["notified"] == 1 and adv1["scheduled"] == 1
              and q1("SELECT responder_id, target_type, round, step, status FROM notifications WHERE incident_id=?", (inc2,))
              ["responder_id"] == uC)
        check("未到期不推进", svc.advance_escalations(t_esc + 99)["processed"] == 0)
        adv2 = svc.advance_escalations(t_esc + 100)
        adv3 = svc.advance_escalations(t_esc + 150)
        adv4 = svc.advance_escalations(t_esc + 250)
        rows2 = [dict(r) for r in _fetch_all(db_path, "notifications", "incident_id=?", (inc2,))]
        check("两轮四步依次执行并全部记录",
              adv2["notified"] == 1 and adv3["notified"] == 1 and adv4["notified"] == 1
              and [(r["round"], r["step"], r["target_type"]) for r in rows2] == [
                  (1, 1, "schedule"), (1, 2, "user"), (2, 1, "schedule"), (2, 2, "user")]
              and all(r["status"] == "recorded" for r in rows2))
        inc2_row = q1("SELECT * FROM incidents WHERE id=?", (inc2,))
        check("轮次耗尽标记 exhausted 且不再有下次时间",
              adv4["exhausted"] == 1 and inc2_row["escalation_state"] == "exhausted"
              and inc2_row["next_escalation_at"] is None and svc.advance_escalations(t_esc + 9999)["processed"] == 0)
        detail2 = call("GET", f"/api/incidents/{inc2}", keys["viewer"]).json()
        check("时间线以 escalation.exhausted 收尾且告知轮次/步数",
              detail2["events"][-1]["kind"] == "escalation.exhausted"
              and detail2["events"][-1]["data"] == {"rounds": 2, "steps_per_round": 2}
              and all(j["status"] == "done" for j in detail2["jobs"]) and len(detail2["jobs"]) == 4)
        ack2 = call("POST", f"/api/incidents/{inc2}/ack", unb, {"responder_id": uA, "note": "耗尽后接手"})
        check("耗尽后确认保持 escalation_state=exhausted",
              ack2.status_code == 200 and ack2.json()["status"] == "acknowledged"
              and ack2.json()["escalation_state"] == "exhausted")
        exec_sql("INSERT INTO escalation_jobs(id, incident_id, round, step, incident_epoch, due_at, status, created_at) "
                 "VALUES (?,?,?,?,?,?,'pending',?)", ("job_stale01", inc2, 0, 0, 99, t_esc + 300, t_esc + 300))
        stale = svc.advance_escalations(t_esc + 300)
        check("过期 epoch 的陈旧任务被 cancelled 且不产生通知",
              stale["cancelled"] == 1 and stale["notified"] == 0 and stale["processed"] == 0
              and q1("SELECT status FROM escalation_jobs WHERE id='job_stale01'")["status"] == "cancelled"
              and q1("SELECT COUNT(*) AS c FROM notifications WHERE incident_id=?", (inc2,))["c"] == 4)

        # ------------------------------------------------------------------
        # 6. Webhook 投递：真实签名、退避、死信、在途确认 lost 围栏
        # ------------------------------------------------------------------
        set_wh = call("PATCH", f"/api/users/{uB}", admin, {"webhook_url": sink.url})
        check("为周远配置回环 Webhook", set_wh.status_code == 200 and set_wh.json()["webhook_url"] == sink.url)

        def deliver_all(at: float) -> dict:
            return svc.deliver_notifications(at)

        # 6a. 一次送达 + HMAC 签名验证
        sink.mode = "ok"
        sink.calls.clear()
        t_ok = BASE + 3000
        clock.set(t_ok)
        inc_ok = call("POST", "/api/alerts", keys["ingest"],
                      alert_body(services["wh-ok"], "wh.ok", severity="high", title="Webhook 直达")).json()["incident_id"]
        adv = svc.advance_escalations(t_ok)
        notif_ok = q1("SELECT * FROM notifications WHERE incident_id=?", (inc_ok,))
        check("有 Webhook 的值班人生成 pending 通知", adv["notified"] == 1 and notif_ok["status"] == "pending"
              and notif_ok["attempts"] == 0)
        d_ok = deliver_all(t_ok)
        call_ok = sink.calls[0] if sink.calls else {}
        check("投递成功记 delivered 并清理租约",
              d_ok == {"claimed": 1, "delivered": 1, "retry": 0, "dead": 0, "lost": 0}
              and q1("SELECT status, attempts, delivered_at, last_status_code, lease_token FROM notifications WHERE id=?",
                     (notif_ok["id"],))["status"] == "delivered")
        n_ok = q1("SELECT * FROM notifications WHERE id=?", (notif_ok["id"],))
        check("通知状态/尝试次数/状态码/时间戳正确",
              n_ok["attempts"] == 1 and n_ok["delivered_at"] == t_ok and n_ok["last_status_code"] == 200
              and n_ok["lease_token"] is None and n_ok["lease_until"] is None)
        check("真实回环接收端收到 JSON 且 X-Tocsin-Notification 对齐",
              call_ok.get("path") == "/hook" and call_ok.get("content_type") == "application/json"
              and call_ok.get("notification") == notif_ok["id"]
              and json.loads(call_ok.get("body") or b"{}") == json.loads(notif_ok["payload_json"]))
        check("HMAC 签名可用共享密钥与时间戳验证",
              verify_webhook_signature(SECRET, call_ok.get("signature", ""), call_ok.get("body", b""), now=t_ok)
              and not verify_webhook_signature("wrong-secret", call_ok.get("signature", ""), call_ok.get("body", b""), now=t_ok))
        check("重复投递不会重复领取已送达通知", deliver_all(t_ok + 100)["claimed"] == 0 and len(sink.calls) == 1)

        # 6b. 500 退避后恢复送达（1s → 3s 到期）
        sink.mode = "fail"
        sink.calls.clear()
        t_r = BASE + 4000
        clock.set(t_r)
        inc_r = call("POST", "/api/alerts", keys["ingest"],
                     alert_body(services["wh-retry"], "wh.retry", title="Webhook 重试")).json()["incident_id"]
        svc.advance_escalations(t_r)
        d1 = deliver_all(t_r)
        row_r = q1("SELECT * FROM notifications WHERE incident_id=?", (inc_r,))
        check("首次 500 退避 1 秒（next_attempt_at=t+1）",
              d1["retry"] == 1 and row_r["status"] == "pending" and row_r["attempts"] == 1
              and row_r["last_status_code"] == 500 and row_r["last_error"] == "HTTP 500"
              and abs(row_r["next_attempt_at"] - (t_r + 1.0)) < 1e-6)
        check("退避期内不提前重试", deliver_all(t_r + 0.5)["claimed"] == 0)
        d2 = deliver_all(t_r + 1.0)
        row_r = q1("SELECT * FROM notifications WHERE id=?", (row_r["id"],))
        check("第二次失败退避 2 秒（累计 next_attempt_at=t+3）",
              d2["retry"] == 1 and row_r["attempts"] == 2 and abs(row_r["next_attempt_at"] - (t_r + 3.0)) < 1e-6)
        sink.mode = "ok"
        check("第二次退避未到期不发请求", deliver_all(t_r + 2.9)["claimed"] == 0 and len(sink.calls) == 2)
        d3 = deliver_all(t_r + 3.0)
        row_r = q1("SELECT * FROM notifications WHERE id=?", (row_r["id"],))
        check("第三次尝试成功 delivered（attempts=3）",
              d3["delivered"] == 1 and row_r["status"] == "delivered" and row_r["attempts"] == 3
              and row_r["last_status_code"] == 200 and row_r["delivered_at"] == t_r + 3.0 and len(sink.calls) == 3)

        # 6c. 持续失败进入死信
        sink.mode = "fail"
        sink.calls.clear()
        t_d = BASE + 5000
        clock.set(t_d)
        inc_d = call("POST", "/api/alerts", keys["ingest"],
                     alert_body(services["wh-dead"], "wh.dead", title="Webhook 死信")).json()["incident_id"]
        svc.advance_escalations(t_d)
        for at in (t_d, t_d + 1.0, t_d + 3.0):
            deliver_all(at)
        row_d = q1("SELECT * FROM notifications WHERE incident_id=?", (inc_d,))
        check("连续 3 次失败进入 dead 且不再被领取",
              row_d["status"] == "dead" and row_d["attempts"] == 3 and row_d["last_status_code"] == 500
              and len(sink.calls) == 3 and deliver_all(t_d + 100)["claimed"] == 0)

        # 6d. 投递在途时确认事件：通知取消，迟到写回记 lost 且不覆盖状态
        sink.mode = "ok"
        sink.calls.clear()
        t_l = BASE + 6000
        clock.set(t_l)
        inc_l = call("POST", "/api/alerts", keys["ingest"],
                     alert_body(services["wh-lost"], "wh.lost", title="Webhook 在途确认")).json()["incident_id"]
        svc.advance_escalations(t_l)
        in_flight: dict = {}
        lost_uid = call("POST", "/api/users", admin, {"name": "在途确认人", "email": "inflight@example.com"}).json()["id"]

        def ack_in_flight() -> None:
            in_flight["ack"] = svc.ack_incident(inc_l, lost_uid, "投递在途时确认", now=t_l + 0.2)

        sink.on_request = ack_in_flight
        try:
            d_lost = deliver_all(t_l)
        finally:
            sink.on_request = None
        row_l = q1("SELECT * FROM notifications WHERE incident_id=?", (inc_l,))
        inc_l_row = q1("SELECT * FROM incidents WHERE id=?", (inc_l,))
        check("接收端处理期间确认事件成功并取消通知",
              in_flight.get("ack", {}).get("cancelled_notifications") == 1
              and inc_l_row["status"] == "acknowledged" and inc_l_row["escalation_state"] == "exhausted")
        check("迟到写回被围栏记为 lost，不把 cancelled 覆盖成 delivered",
              d_lost["lost"] == 1 and d_lost["delivered"] == 0 and row_l["status"] == "cancelled"
              and row_l["delivered_at"] is None and row_l["attempts"] == 1)

        # ------------------------------------------------------------------
        # 7. 总览 / 指标 / 审计链与篡改检测
        # ------------------------------------------------------------------
        clock.set(BASE + 6500)
        ov = call("GET", "/api/overview", keys["viewer"]).json()
        check("总览聚合事件/通知/任务计数",
              ov["incidents"]["total"] == 6
              and ov["incidents"]["status"] == {"triggered": 3, "acknowledged": 2, "resolved": 1}
              and ov["incidents"]["open"] == 5
              and ov["notifications"]["total"] == 8
              and ov["notifications"]["status"]["recorded"] == 4
              and ov["notifications"]["status"]["delivered"] == 2
              and ov["notifications"]["status"]["dead"] == 1
              and ov["notifications"]["status"]["cancelled"] == 1
              and ov["jobs"]["pending"] == 0 and ov["catalog"] == {"users": 4, "services": 6, "policies": 3, "schedules": 1})
        mtext = call("GET", "/metrics", keys["metrics"]).text
        check("指标包含通知投递结果计数与升级通知计数",
              'tocsin_notification_delivery_total{result="delivered"}' in mtext
              and 'tocsin_notification_delivery_total{result="retry"}' in mtext
              and 'tocsin_notification_delivery_total{result="dead"}' in mtext
              and 'tocsin_notification_delivery_total{result="lost"}' in mtext
              and 'tocsin_escalation_steps_total{result="notified"} 8' in mtext
              and "NaN" not in mtext)
        audit_data = call("GET", "/api/audit?limit=500", keys["auditor"]).json()
        verify = call("GET", "/api/audit/verify", keys["auditor"]).json()
        check("审计链条目充足且整体校验通过",
              audit_data["total"] >= 45 and verify == {"ok": True, "checked": audit_data["total"], "broken_at": None})
        actions = {item["action"] for item in audit_data["items"]}
        check("审计覆盖关键动作",
              {"incident.triggered", "incident.acknowledged", "incident.resolved", "escalation.step",
               "key.created", "override.created", "override.deleted"} <= actions)
        tamper_id = int(q1("SELECT id FROM audit_log ORDER BY id LIMIT 1 OFFSET 3")["id"])
        exec_sql("UPDATE audit_log SET detail_json='{\"tampered\":true}' WHERE id=?", (tamper_id,))
        tampered = call("GET", "/api/audit/verify", keys["auditor"]).json()
        check("篡改任意审计行后定位到 broken_at",
              tampered["ok"] is False and tampered["broken_at"] == tamper_id)

    sink.stop()
    try:
        db_conn.close()
    except Exception:
        pass

    passed = sum(1 for _n, ok, _d in checks if ok)
    for idx, (name, ok, detail) in enumerate(checks, start=1):
        mark = "PASS" if ok else "FAIL"
        suffix = f" ({detail})" if detail and not ok else ""
        print(f"[{mark}] {idx:02d}. {name}{suffix}")
    print(f"\n场景演练结果：{passed}/{len(checks)} 通过 · 数据库: {db_path}")
    return 0 if passed == len(checks) else 1


def _fetch_all(db_path: Path, table: str, where: str = "1=1", params: tuple = ()):
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(f"SELECT * FROM {table} WHERE {where}", params).fetchall()
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
