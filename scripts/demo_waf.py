#!/usr/bin/env python3
"""Display local HTTP observations and validate each target using its own evidence."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import uuid

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import gateway
from scripts.audit_window import AuditWindow
from scripts.env_loader import apply_dotenv_defaults
from scripts.inputs import load_cases, local_url


def request(session, base, case):
    cid = str(uuid.uuid4())
    headers = {"Host": "localhost", "X-Request-ID": cid, **case["headers"]}
    try:
        response = session.request(case["method"], base + case["endpoint"], headers=headers,
                                   timeout=(1, 5), allow_redirects=False,
                                   data=case["body"] if case["method"] == "POST" else None)
        status, error = response.status_code, None
    except requests.RequestException as exc:
        status, error = None, type(exc).__name__
    return {"id": cid, "case": case, "status": status, "error": error}


def check(row, engine, profile, threshold, audited, direct=False):
    case, status, rec = row["case"], row["status"], row.get("audit")
    if row["error"]:
        return row["error"]
    app_status = case.get("expected_app_status", 200)
    if not audited:
        if (direct or case["label"] == "benign") and status != app_status:
            return f"expected HTTP {app_status}"
        if status >= 500:
            return "server error"
        return None
    if not rec:
        return "missing audit record"
    if rec["waf_engine_mode"] != engine:
        return f"expected {engine}, saw {rec['waf_engine_mode']}"
    if rec["waf_http_code"] != status or rec["method"] != case["method"]:
        return "HTTP/audit mismatch"
    positive = case["label"] == "malicious" or (case["label"] == "edge" and profile == "c0")
    if case["label"] == "malicious":
        family = {"Reflected XSS": 941, "SQL Injection": 942}.get(case.get("family"))
        if family and not any(rule // 1000 == family for rule in rec["matched_rule_ids"]):
            return f"missing {family}xxx evidence"
    block = engine == "Enabled" and positive
    expected_status, expected_action = (403, "block") if block else (app_status, "allow")
    if status != expected_status or rec["disruptive_action"] != expected_action:
        return f"expected {expected_status}/{expected_action}"
    if positive and (not rec["root_rule_id"] or rec["inbound_score"] < threshold):
        return f"no matching rule at threshold {threshold}"
    return None


def batch(cases, base, *, label, engine=None, profile=None, threshold=5, window=None):
    if not cases:
        raise ValueError("No cases selected")
    print(f"\n{label} {base}", flush=True)
    with requests.Session() as session:
        session.trust_env = False
        rows = [request(session, base, case) for case in cases]
    if window is not None:
        records = window.collect({r["id"] for r in rows if r["status"] is not None})
        for row in rows:
            row["audit"] = records.get(row["id"])
    print(f"{'CASE':<18} {'HTTP':<5} {'ENGINE':<14} {'ACTION':<7} {'SCORE':<7} {'RULES':<20} RESULT")
    failures = 0
    for row in rows:
        rec = row.get("audit") or {}
        issue = check(row, engine, profile, threshold, window is not None, label == "DIRECT")
        failures += int(bool(issue))
        rules = ",".join(map(str, rec.get("matched_rule_ids", []))) or "-"
        score = str(rec.get("inbound_score", "-")) + ("~" if rec.get("inbound_source") == "estimate" else "")
        status = row["status"] or "ERR"
        print(f"{row['case']['case_id']:<18} {status:<5} {rec.get('waf_engine_mode','-'):<14} "
              f"{rec.get('disruptive_action','-'):<7} {score:<7} {rules:<20} {issue or 'OK'}")
    print(f"{label}: requests={len(rows)} failures={failures} "
          f"HTTP 200={sum(r['status'] == 200 for r in rows)} HTTP 403={sum(r['status'] == 403 for r in rows)}")
    if window is not None:
        print(f"Audit matches={len(records)}/{len(rows)} threshold={threshold} (~ estimated)")
    return failures


def live_settings():
    mode, profile = gateway.active()
    threshold = int(gateway.compose("exec", "-T", "waf-gateway", "printenv",
                                    "CRS_INBOUND_ANOMALY_THRESHOLD", capture=True))
    return ("Enabled" if mode == "On" else mode), gateway.PROFILES[profile], threshold


def main():
    apply_dotenv_defaults()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["waf", "direct", "compare"], default="waf")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:" + os.getenv("GATEWAY_PORT", "8080"))
    parser.add_argument("--direct-url", default="http://127.0.0.1:" + os.getenv("DIRECT_APP_PORT", "8001"))
    parser.add_argument("--corpus", type=Path, default=ROOT / "corpus" / "smoke_cases.json")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--audit-log", type=Path, help="Live serial JSON file, read from current offset")
    source.add_argument("--docker-audit", action="store_true")
    parser.add_argument("--assert-engine", choices=["DetectionOnly", "Enabled"])
    parser.add_argument("--profile", choices=["c0", "c1"], help="Expected profile for an external audit file")
    args = parser.parse_args()
    audited = args.docker_audit or args.audit_log is not None
    if args.mode == "direct" and (args.assert_engine or audited):
        parser.error("Audit options require --mode waf or compare")
    if args.assert_engine and not audited:
        parser.error("--assert-engine requires --docker-audit or --audit-log")
    if args.profile and not audited:
        parser.error("--profile requires live audit evidence")
    if args.audit_log and not (args.profile and args.assert_engine):
        parser.error("Live file checks require --profile and --assert-engine")
    cases = load_cases(args.corpus)
    direct, waf = local_url(args.direct_url), local_url(args.gateway_url)
    if args.mode == "compare" and direct == waf:
        parser.error("Direct and WAF must use different addresses")
    engine, profile = args.assert_engine, args.profile
    threshold = int(os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"))
    if args.docker_audit:
        live, active_profile, threshold = live_settings()
        if (engine and live != engine) or (profile and profile != active_profile):
            parser.error(f"Gateway is {live}/{active_profile}, requested {engine or '*'}/{profile or '*'}")
        engine, profile = live, active_profile
    if threshold < 1:
        parser.error("Invalid threshold")
    window = AuditWindow(args.audit_log) if audited else None
    failures = 0
    if args.mode in ("direct", "compare"):
        failures += batch(cases, direct, label="DIRECT")
    if args.mode in ("waf", "compare"):
        failures += batch(cases, waf, label="WAF", engine=engine, profile=profile, threshold=threshold, window=window)
    if failures:
        sys.exit(f"[FAIL] {failures} failed request(s)")
    if audited:
        print(f"[OK] Verified {engine}/{profile} against live audit records.")
    else:
        print("[INFO] HTTP observations only. No engine verification.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"[FAIL] {exc}")
