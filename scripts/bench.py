"""Tocsin HTTP 基准压测：混合读 / 告警摄入 / 确认-解决闭环。

前置：启动服务并确保有目录数据（可用 seed），限流阈值调高，例如：
    TOCSIN_RATE_CAPACITY=1000000 TOCSIN_RATE_REFILL=1000000 \
    TOCSIN_DB=data/bench.db .venv/Scripts/python.exe -m tocsin.cli seed
    TOCSIN_RATE_CAPACITY=1000000 TOCSIN_RATE_REFILL=1000000 \
    TOCSIN_DB=data/bench.db .venv/Scripts/python.exe -m uvicorn tocsin.api:create_app --factory --port 8089
运行：
    .venv/Scripts/python.exe scripts/bench.py --base-url http://127.0.0.1:8089 \
        --token-file data/bench.token --concurrency 1,4,8
"""

from __future__ import annotations

import argparse
import json
import math
import threading
import time
from pathlib import Path
from typing import Callable

import httpx


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    data = sorted(values)
    idx = min(len(data) - 1, max(0, math.ceil(p / 100.0 * len(data)) - 1))
    return data[idx]


def run_load(base_url: str, headers: dict[str, str],
             factory: Callable[[int], Callable[[httpx.Client], tuple[int, int]]],
             concurrency: int, per_thread: int) -> dict:
    """每个线程预建 Client 与请求计划；以 Barrier 对齐后只统计负载窗口。"""
    workers = [factory(tid) for tid in range(concurrency)]
    latencies: list[list[float]] = [[] for _ in range(concurrency)]
    errors: list[int] = [0] * concurrency
    statuses: list[dict[int, int]] = [{} for _ in range(concurrency)]
    starts = [0.0] * concurrency
    ends = [0.0] * concurrency
    barrier = threading.Barrier(concurrency + 1)
    failures: list[str] = []

    def worker(tid: int, fn: Callable[[httpx.Client], tuple[int, int]]) -> None:
        with httpx.Client(base_url=base_url, headers=headers, timeout=15.0, trust_env=False) as client:
            try:
                # 预热连接池与回环 TCP，不计入统计（healthz 无副作用）
                client.get("/healthz")
                barrier.wait()
                starts[tid] = time.perf_counter()
                for _ in range(per_thread):
                    t0 = time.perf_counter()
                    code, _ops = fn(client)
                    latencies[tid].append((time.perf_counter() - t0) * 1000.0)
                    statuses[tid][code] = statuses[tid].get(code, 0) + 1
                    if code >= 500:
                        errors[tid] += 1
                ends[tid] = time.perf_counter()
            except Exception as exc:  # noqa: BLE001 - 压测需要汇报失败原因
                failures.append(f"thread-{tid}: {type(exc).__name__}: {exc}")
                barrier.abort()

    threads = [threading.Thread(target=worker, args=(tid, workers[tid])) for tid in range(concurrency)]
    for t in threads:
        t.start()
    try:
        barrier.wait(timeout=30)
    except threading.BrokenBarrierError:
        pass
    for t in threads:
        t.join(timeout=120)
    flat = [x for row in latencies for x in row]
    total_ops = sum(sum(s.values()) for s in statuses)
    n_err = sum(errors)
    merged: dict[int, int] = {}
    for s in statuses:
        for k, v in s.items():
            merged[k] = merged.get(k, 0) + v
    window = max(ends) - min(starts) if flat and max(ends) > 0 else 0.0
    return {
        "requests": total_ops, "errors": n_err, "seconds": window,
        "rps": total_ops / window if window > 0 else 0.0,
        "p50": pct(flat, 50), "p95": pct(flat, 95), "p99": pct(flat, 99),
        "statuses": merged, "latencies": flat, "failures": failures,
    }


class Context:
    def __init__(self, base_url: str, token: str) -> None:
        self.base = base_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}"}
        self.client = httpx.Client(base_url=self.base, headers=self.headers, timeout=15.0, trust_env=False)
        users = self.client.get("/api/users").json()["items"]
        schedules = self.client.get("/api/schedules").json()["items"]
        services = self.client.get("/api/services").json()["items"]
        incidents = self.client.get("/api/incidents?limit=50").json()["items"]
        assert users and schedules and services, "目录为空：请先 seed 并确保服务已启动"
        self.responder_id = users[0]["id"]
        self.schedule_id = schedules[0]["id"]
        self.service_id = next((s["id"] for s in services if s["name"] == "checkout-api"), services[0]["id"])
        self.incident_ids = [i["id"] for i in incidents] or []
        if not self.incident_ids:
            # 若无事件，创建一条供详情读取使用
            r = self.client.post("/api/alerts", json={
                "service_id": self.service_id, "fingerprint": "bench-detail-seed", "title": "基准详情样本",
                "description": "用于读取详情", "severity": "medium", "labels": {"env": "bench"},
            })
            assert r.status_code in (200, 201), r.text
            self.incident_ids = [r.json()["incident_id"]]
        self.client.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Tocsin HTTP 基准压测")
    parser.add_argument("--base-url", default="http://127.0.0.1:8089")
    parser.add_argument("--token-file", default="data/bench.token")
    parser.add_argument("--concurrency", default="1,4,8")
    parser.add_argument("--read-count", type=int, default=40, help="read 场景每线程迭代数（每迭代 1 次 GET）")
    parser.add_argument("--ingest-count", type=int, default=30, help="ingest 场景每线程迭代数")
    parser.add_argument("--cycle-count", type=int, default=15, help="cycle 场景每线程闭环数（每闭环 3 请求）")
    parser.add_argument("--only", default="read,ingest,cycle")
    parser.add_argument("--json-out", default="", help="可选：把汇总 JSON 写入文件")
    args = parser.parse_args()

    token = Path(args.token_file).read_text(encoding="utf-8").strip()
    ctx = Context(args.base_url, token)
    cc = [int(x) for x in args.concurrency.split(",") if x.strip()]
    only = {x.strip() for x in args.only.split(",") if x.strip()}
    rows: list[dict] = []

    def read_factory(tid: int):
        incidents = ctx.incident_ids
        endpoints = [
            ("GET", "/api/overview", None),
            ("GET", "/api/incidents?limit=20", None),
            ("GET", f"/api/incidents/{incidents[tid % len(incidents)]}", None),
            ("GET", f"/api/schedules/{ctx.schedule_id}/oncall", None),
            ("GET", "/api/oncall", None),
        ]
        state = {"i": tid}

        def fn(client: httpx.Client) -> tuple[int, int]:
            method, path, body = endpoints[state["i"] % len(endpoints)]
            state["i"] += 1
            r = client.request(method, path, json=body)
            return r.status_code, 1

        return fn

    def ingest_factory(tid: int):
        state = {"i": 0}

        def fn(client: httpx.Client) -> tuple[int, int]:
            i = state["i"]
            state["i"] += 1
            r = client.post("/api/alerts", json={
                "service_id": ctx.service_id, "fingerprint": f"bench-{tid}-{time.time_ns()}-{i}",
                "title": "基准压测告警", "description": "scripts/bench.py", "severity": "medium",
                "labels": {"env": "bench"},
            })
            return r.status_code, 1

        return fn

    def cycle_factory(tid: int):
        state = {"i": 0, "incident": None, "phase": 0}
        responder = ctx.responder_id

        def fn(client: httpx.Client) -> tuple[int, int]:
            phase = state["phase"]
            if phase == 0:
                state["i"] += 1
                r = client.post("/api/alerts", json={
                    "service_id": ctx.service_id, "fingerprint": f"bench-cycle-{tid}-{time.time_ns()}-{state['i']}",
                    "title": "基准闭环告警", "description": "alert -> ack -> resolve", "severity": "low",
                    "labels": {"env": "bench"},
                })
                code = r.status_code
                if r.status_code in (200, 201):
                    state["incident"] = r.json()["incident_id"]
                    state["phase"] = 1
                return code, 1
            if phase == 1:
                r = client.post(f"/api/incidents/{state['incident']}/ack",
                                json={"responder_id": responder, "note": "bench ack"})
                code = r.status_code
                if r.status_code == 200:
                    state["phase"] = 2
                return code, 1
            r = client.post(f"/api/incidents/{state['incident']}/resolve",
                            json={"responder_id": responder, "note": "bench resolve"})
            state["incident"] = None
            state["phase"] = 0
            return r.status_code, 3

        return fn

    print(f"Tocsin bench · base={args.base_url} · 并发档={cc}")
    header = f"{'scenario':<10}{'conc':>6}{'requests':>10}{'ok':>8}{'err':>6}{'sec':>9}{'req/s':>10}{'p50ms':>9}{'p95ms':>9}{'p99ms':>9}"
    print(header)
    print("-" * len(header))

    plan = []
    if "read" in only:
        plan.append(("read", read_factory, args.read_count, 1))
    if "ingest" in only:
        plan.append(("ingest", ingest_factory, args.ingest_count, 1))
    if "cycle" in only:
        # 每闭环是 3 个 HTTP 请求；fn 的第三相每次返回 ops=3，需按请求数换算迭代数
        plan.append(("cycle", cycle_factory, args.cycle_count * 3, 1))

    for name, factory, per_thread, _ in plan:
        for c in cc:
            # cycle 的 fn 逐请求调用；per_thread 按请求计：每闭环 3 次调用，共 cycle_count*3 次
            res = run_load(ctx.base, ctx.headers, factory, c, per_thread)
            ok = res["requests"] - sum(v for k, v in res["statuses"].items() if k >= 400)
            row = {
                "scenario": name, "concurrency": c, "requests": res["requests"], "ok": ok,
                "errors": res["errors"], "seconds": round(res["seconds"], 4), "rps": round(res["rps"], 2),
                "p50_ms": round(res["p50"], 2), "p95_ms": round(res["p95"], 2), "p99_ms": round(res["p99"], 2),
                "statuses": res["statuses"], "failures": res["failures"],
            }
            rows.append(row)
            print(f"{name:<10}{c:>6}{res['requests']:>10}{ok:>8}{res['errors']:>6}{res['seconds']:>9.3f}"
                  f"{res['rps']:>10.1f}{res['p50']:>9.2f}{res['p95']:>9.2f}{res['p99']:>9.2f}")
            if res["failures"]:
                for f in res["failures"][:3]:
                    print("  !", f)
            bad = {k: v for k, v in res["statuses"].items() if k >= 400}
            if bad:
                print("  非 2xx 状态分布:", bad)

    ok_all = all(r["errors"] == 0 and not r["failures"] for r in rows)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps({"base_url": args.base_url, "rows": rows}, ensure_ascii=False, indent=2),
                                       encoding="utf-8")
    print(f"\n完成：{len(rows)} 档 · 5xx/异常={'0' if ok_all else '存在'}（非 2xx 业务状态会在上方单独列出）")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
