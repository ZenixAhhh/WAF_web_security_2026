"""Measure loopback /health and correlate app and gateway logs. Never sends corpus traffic."""
import argparse
import hashlib
import json
import os
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from telemetry import db
from telemetry.env_loader import apply_dotenv_defaults


def main():
    apply_dotenv_defaults()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["DetectionOnly", "Enabled"], default="DetectionOnly")
    parser.add_argument("--count", type=int, choices=range(1, 31), default=5)
    parser.add_argument("--gateway-only", action="store_true")
    args = parser.parse_args()
    if db.get_db_config()["host"] not in {"localhost", "127.0.0.1", "::1"}:
        sys.exit("Only local event-db is supported by this check")
    output = ROOT / "runner/results/verification" / str(uuid.uuid4())
    output.mkdir(parents=True, mode=0o700)
    client = requests.Session()
    client.trust_env = False
    ports = {"gateway": int(os.getenv("GATEWAY_PORT", "8080"))}
    if not args.gateway_only:
        ports["direct"] = int(os.getenv("DIRECT_APP_PORT", "8001"))
    rows = []
    for route, port in ports.items():
        for index in range(args.count):
            cid = str(uuid.uuid4())
            row = dict(correlation_id=cid, route=route, port=port, repetition=index+1,
                       started_utc=datetime.now(timezone.utc).isoformat(), ok=False)
            rows.append(row)
            try:
                headers = {"Host": "localhost", "X-Request-ID": cid, "Connection": "close"}
                start = time.perf_counter_ns()
                response = client.get(f"http://127.0.0.1:{port}/health", headers=headers,
                                      timeout=4, allow_redirects=False)
                row["elapsed_ms"] = round((time.perf_counter_ns() - start) / 1e6, 3)
                row["client_status"] = response.status_code
                row["response_id"] = response.headers.get("X-Request-ID")
                row["body"] = response.json()
            except (requests.RequestException, ValueError) as exc:
                row["error"] = type(exc).__name__
    deadline = time.monotonic() + 12
    try:
        conn = db.get_connection()
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                while True:
                    cur.execute("""SELECT a.correlation_id, a.status, a.path, a.method, a.duration_ms,
                                   w.parsed FROM app_access_events a LEFT JOIN waf_audit_events w
                                   USING (correlation_id) WHERE a.correlation_id = ANY(%s)""",
                                ([r["correlation_id"] for r in rows],))
                    by_id = {e["correlation_id"]: e for e in cur.fetchall()}
                    for row in rows:
                        cid = row["correlation_id"]
                        app = dict(by_id.get(cid, {}))
                        audit = app.pop("parsed", None)
                        row.update(app=app, audit=audit)
                        body = row.get("body") or {}
                        row["ok"] = bool(row.get("client_status") == app.get("status") == 200
                            and row.get("response_id") == body.get("correlation_id") == cid
                            and body.get("db") == "CONNECTED" and body.get("status") == "UP"
                            and app.get("method") == "GET" and app.get("path") == "/health"
                            and (audit is None if row["route"] == "direct" else
                                 audit and audit.get("correlation_id") == cid
                                 and audit.get("waf_engine_mode") == args.engine
                                 and audit.get("waf_http_code") == 200 and audit.get("raw_log_ref")
                                 and audit.get("disruptive_action") == "allow"))
                    if all(r["ok"] for r in rows) or time.monotonic() >= deadline:
                        break
                    time.sleep(0.2)
        finally:
            conn.close()
    finally:
        path = output / "health.jsonl"
        with path.open("x") as f:
            for row in rows:
                print(json.dumps(row, sort_keys=True), file=f)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        (output / "SHA256SUMS").write_text(f"{digest}  health.jsonl\n")
        print(path.relative_to(ROOT), digest)
        for route in ports:
            samples = [r["elapsed_ms"] for r in rows if r["ok"] and r["route"] == route]
            print(route, len(samples), "/", args.count, "p50_ms",
                  round(statistics.median(samples), 4) if samples else "N/A")
    if not all(r["ok"] for r in rows):
        sys.exit("Incomplete or inconsistent evidence")


if __name__ == "__main__":
    main()
