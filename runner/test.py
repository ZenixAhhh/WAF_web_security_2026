#!/usr/bin/env python3
"""
WAFBench CLI Test Runner: Orchestrates 3-State Replay with Independent Oracles
Author: Kieu Dang Vuong

Usage:
    python runner/test.py                                   # full batch
    python runner/test.py --case SQLI-001 --state DetectionOnly --reps 1
"""

import os
import sys
import json
import time
import uuid
import argparse
import subprocess

import pandas as pd
import requests

import manager
from manager import RequestManager, set_waf_mode, wait_gateway_ready, mode_canary, find_waf_evidence, seen_by_app
from oracle.sqli_oracle import check_sqli_backend_effect, get_fixture_counts
from oracle.xss_lfi_ssrf_oracle import (
    check_xss_reflection, check_lfi_file_disclosure, check_ssrf_mock_access, get_mock_logs, xss_probe_for
)
from oracle.validity_oracle import classify_validity, assign_metric_cell
from latency import LatencyProfiler
from report import (
    apply_baseline_gate, mark_flaky, calculate_metrics, export_csv, export_summary_csv, print_summary
)
try:
    from sync import sync_csv_to_event_db
except ImportError:
    sync_csv_to_event_db = None

RUNNER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(RUNNER_DIR)


def load_dotenv(path: str) -> dict:
    values = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    values[k.strip()] = v.strip()
    return values


_DOTENV = load_dotenv(os.path.join(REPO_DIR, ".env"))


def setting(name: str, default: str) -> str:
    return os.getenv(name) or _DOTENV.get(name) or default


# Configuration Targets
DIRECT_URL = os.getenv("DIRECT_APP_URL", f"http://127.0.0.1:{setting('DIRECT_APP_PORT', '8001')}")
GATEWAY_URL = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{setting('GATEWAY_PORT', '8080')}")

STATES = ["Direct-to-App", "DetectionOnly", "Blocking"]
ENGINE_FOR_STATE = {"DetectionOnly": "DetectionOnly", "Blocking": "On"}
REPETITIONS = 10
FIXTURE = {"users": 3, "articles": 3, "sessions": 0}
REQUIRED_FIELDS = ("case_id", "family", "label", "endpoint", "method")


def apply_gateway_profile(profile: str) -> tuple:
    """
    Applies the specified WAF profile (Spec 2.0 / Tuning):
    - 'c0_baseline': Baseline exclusions (empty/comments only).
    - 'c1_tuned': Injects surgical exclusions from exclusions_c1.conf.
    Then reloads nginx (local WAF_LOCAL_RELOAD_CMD or inside wb-gateway).
    """
    if profile == "c1_tuned":
        c1_file = os.path.join(REPO_DIR, "gateway", "modsec", "rules", "exclusions_c1.conf")
        content = ""
        if os.path.exists(c1_file):
            with open(c1_file, "r", encoding="utf-8") as f:
                content = f.read()
    else:
        content = "# C0 Baseline (No exclusions active)\n"

    local_excl = os.getenv("WAF_LOCAL_EXCLUSIONS_CONF")
    if local_excl:
        os.makedirs(os.path.dirname(local_excl), exist_ok=True)
        with open(local_excl, "w", encoding="utf-8") as f:
            f.write(content.rstrip() + "\n")
        ok, err = manager._run_local_reload()
        if not ok:
            return False, f"Local nginx reload failed: {err}"
        return True, f"Profile '{profile}' active (local)"

    rc, _, err = manager.docker_exec(
        "wb-gateway",
        ["sh", "-c", f"cat << 'EOF' > /etc/modsecurity.d/rules/exclusions.conf\n{content}\nEOF"],
        user="root",
    )
    if rc != 0:
        return False, f"Failed to inject {profile} exclusions: {err}"

    rc, _, err = manager.docker_exec("wb-gateway", ["nginx", "-s", "reload"], user="root")
    if rc != 0:
        return False, f"Nginx reload failed: {err}"
    return True, f"Profile '{profile}' active"


def load_all_cases() -> list:
    cases_dir = os.path.join(REPO_DIR, "corpus", "cases")
    cases = []
    for root, _, files in os.walk(cases_dir):
        for f in files:
            if f.endswith(".json"):
                with open(os.path.join(root, f), "r", encoding="utf-8") as fp:
                    case = json.load(fp)
                missing = [k for k in REQUIRED_FIELDS if k not in case]
                if missing:
                    sys.exit(f"[!] {f}: missing required fields {missing}")
                cases.append(case)
    return sorted(cases, key=lambda x: x["case_id"])


def check_health(base_url: str) -> tuple:
    try:
        r = requests.get(f"{base_url}/health", timeout=3.0)
    except Exception as e:
        return False, f"/health unreachable: {e}"
    if r.status_code != 200:
        return False, f"/health returned {r.status_code}"
    if "CONNECTED" not in r.text:
        return False, "/health reports database not connected"
    return True, ""


def trigger_reset(direct_url: str, profiler: LatencyProfiler) -> tuple:
    start = time.perf_counter()
    try:
        r = requests.post(f"{direct_url}/health/reset", timeout=5.0)
    except Exception as e:
        return False, f"reset failed: {e}"
    profiler.record_reset((time.perf_counter() - start) * 1000)
    if r.status_code != 200:
        return False, f"reset returned {r.status_code}"
    return True, ""


def verify_fixture() -> tuple:
    """F1 fixture after reset: 3 users, 3 articles, 0 sessions, no tracked mock traffic."""
    try:
        counts = get_fixture_counts()
        mock_hits = [e for e in get_mock_logs() if e.get("correlation_id") != "anonymous"]
    except Exception as e:
        return False, f"fixture check failed: {e}"
    if counts != FIXTURE:
        return False, f"fixture mismatch: {counts}"
    if mock_hits:
        return False, f"mock logs not empty after reset ({len(mock_hits)} entries)"
    return True, ""


def run_oracle(case: dict, client_res: dict, correlation_id: str) -> dict:
    family = case["family"]
    if family == "SQL Injection":
        body_dict = json.loads(case.get("body") or "{}")
        submitted_user = body_dict.get("username", "")
        submitted_password = body_dict.get("password", "")
        return check_sqli_backend_effect(submitted_user, submitted_password)
    if family == "Reflected XSS":
        return check_xss_reflection(client_res, xss_probe_for(case))
    if family == "Path Traversal":
        return check_lfi_file_disclosure(client_res)
    if family == "SSRF":
        return check_ssrf_mock_access(correlation_id)
    return {"backend_effect": False, "observation": f"No oracle for family {family}"}


def git_commit() -> str:
    try:
        return subprocess.check_output(["git", "-C", REPO_DIR, "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def gateway_settings() -> str:
    local_main = os.getenv("WAF_LOCAL_MAIN_CONF")
    if local_main and os.path.exists(local_main):
        with open(local_main, "r", encoding="utf-8") as fp:
            m = [l.strip() for l in fp if l.strip().startswith("SecRuleEngine")]
        engine_line = m[0] if m else "SecRuleEngine unknown"
        return f"LOCAL_GATEWAY; {engine_line}; PL=1; INBOUND=5; OUTBOUND=4"
    rc, out, _ = manager.docker_exec(manager.GATEWAY_CONTAINER, ["printenv"])
    if rc != 0:
        return "unavailable"
    keys = ("MODSEC_RULE_ENGINE", "PARANOIA", "BLOCKING_PARANOIA", "ANOMALY_INBOUND", "ANOMALY_OUTBOUND")
    pairs = [l for l in out.splitlines() if l.split("=", 1)[0] in keys]
    return "; ".join(sorted(pairs))


def prepare_state(state: str) -> tuple:
    """Switches the WAF engine for a WAF state and confirms it with the canary."""
    ok, err = set_waf_mode(ENGINE_FOR_STATE[state])
    if not ok:
        return False, f"mode switch failed: {err}"
    if not wait_gateway_ready(GATEWAY_URL):
        return False, "gateway not ready after reload"
    # Old nginx workers keep serving the previous mode for a moment after reload
    deadline = time.time() + 10.0
    while True:
        ok, reason = mode_canary(GATEWAY_URL, state)
        if ok or time.time() >= deadline:
            return ok, reason
        time.sleep(0.5)


def parse_args():
    p = argparse.ArgumentParser(description="WAFBench three-state test runner")
    p.add_argument("--case", action="append", help="case_id to run (repeatable or comma-separated)")
    p.add_argument("--state", action="append", choices=STATES, help="state to run (repeatable)")
    p.add_argument("--reps", type=int, default=REPETITIONS, help="repetitions per case")
    p.add_argument("--profile", choices=["c0_baseline", "c1_tuned"], default="c0_baseline", help="WAF profile (c0_baseline vs c1_tuned)")
    p.add_argument("--run-id", dest="run_id", help="Explicit run_id identifier for database tagging")
    p.add_argument("--output-prefix", dest="output_prefix", default=None, help="Optional filename prefix for exported CSVs")
    p.add_argument("--exclude-holdout", action="store_true", help="Exclude HOLD-* cases from run")
    p.add_argument("--holdout-only", action="store_true", help="Run only HOLD-* regression cases")
    p.add_argument("--no-sync", action="store_true", help="Skip event-db synchronization")
    return p.parse_args()


def run_experiment_batch():
    args = parse_args()
    cases = load_all_cases()
    if args.holdout_only:
        cases = [c for c in cases if c["case_id"].startswith("HOLD-")]
    elif args.exclude_holdout:
        cases = [c for c in cases if not c["case_id"].startswith("HOLD-")]
    if args.case:
        wanted = {c.strip() for arg in args.case for c in arg.split(",") if c.strip()}
        unknown = wanted - {c["case_id"] for c in cases}
        if unknown:
            sys.exit(f"[!] Unknown case_id: {sorted(unknown)}")
        cases = [c for c in cases if c["case_id"] in wanted]
    if not cases:
        print("[!] No test cases found in corpus/cases! Run corpus/script/generator.py first.")
        sys.exit(1)
    states = [s for s in STATES if not args.state or s in args.state]

    run_id = args.run_id or f"run_{'baseline_c0' if args.profile == 'c0_baseline' else 'tuned_c1'}_{int(time.time())}"

    print("=" * 70)
    print("           WAFBench Automated Three-State Test Execution")
    print(f"Loaded: {len(cases)} test cases | States: {len(states)} | Repetitions: {args.reps}")
    print(f"Profile: {args.profile.upper()} | Run ID: {run_id}")
    print(f"Direct: {DIRECT_URL} | Gateway: {GATEWAY_URL}")
    print("=" * 70)

    mgr = RequestManager()
    profiler = LatencyProfiler()
    batch_id = f"batch_{int(time.time())}"
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    results = []

    print("[*] Checking baseline environment readiness...")
    ok, reason = check_health(DIRECT_URL)
    if not ok:
        print(f"[!] Target app is NOT ready at {DIRECT_URL}: {reason}")
        print("[!] Make sure the Docker environment is running (`make up`).")
        return

    # Activate Gateway Profile (Baseline C0 vs Tuned C1)
    if any(s != "Direct-to-App" for s in states):
        prof_ok, prof_msg = apply_gateway_profile(args.profile)
        print(f"[*] Gateway Profile [{args.profile.upper()}]: {'READY' if prof_ok else 'WARN: ' + prof_msg}")

    audit_source = manager.resolve_audit_source() if any(s != "Direct-to-App" for s in states) else "n/a"
    print(f"[*] WAF audit source: {audit_source}")

    is_environment_dirty = True

    try:
        for state in states:
            is_waf = state != "Direct-to-App"
            target_url = GATEWAY_URL if is_waf else DIRECT_URL
            print(f"\n>>> [STATE: {state.upper()}] (Target: {target_url}) <<<")

            mode_ok, mode_reason = (True, "")
            if is_waf:
                mode_ok, mode_reason = prepare_state(state)
                print(f"  [mode] {'OK' if mode_ok else 'FAILED'}: {mode_reason}")

            for case in cases:
                is_stateful = case.get("method", "GET").upper() in ("POST", "PUT", "DELETE", "PATCH")
                is_benign = case.get("label") in ("benign", "edge")

                # Re-check the mode before each case so a silent change is caught early
                if is_waf:
                    mode_ok, mode_reason = mode_canary(GATEWAY_URL, state)

                for rep in range(1, args.reps + 1):
                    correlation_id = str(uuid.uuid4())
                    preconditions = {"mode_verified": mode_ok, "mode_reason": mode_reason}

                    health_ok, health_reason = check_health(DIRECT_URL)
                    preconditions.update(health_ok=health_ok, health_reason=health_reason)

                    # Dirty-State Resetting (Spec 2.0 / Performance Optimization):
                    # Only reset database fixtures when previous requests modified backend state.
                    if is_environment_dirty:
                        reset_ok, fixture_reason = trigger_reset(DIRECT_URL, profiler)
                        if reset_ok:
                            reset_ok, fixture_reason = verify_fixture()
                        is_environment_dirty = False
                    else:
                        reset_ok, fixture_reason = True, "Clean State Preserved (Stateless Fast Path)"
                    preconditions.update(fixture_verified=reset_ok, fixture_reason=fixture_reason)
                    reset_ms = profiler.reset_times[-1] if profiler.reset_times else None

                    client_res = mgr.send_request(target_url, case, correlation_id)
                    profiler.record_request(state, client_res.get("latency_ms"))

                    waf_data = None
                    client_status = client_res.get("status_code")
                    if is_waf:
                        waf_data = find_waf_evidence(
                            correlation_id,
                            timeout=0.45,
                            source=audit_source,
                            client_status=client_status,
                            is_benign=is_benign,
                            state=state,
                        )
                        if not waf_data["found"]:
                            if client_status == 200:
                                preconditions["seen_by_app"] = True
                            else:
                                preconditions["seen_by_app"] = seen_by_app(correlation_id, timeout=0.4)

                    oracle_res = run_oracle(case, client_res, correlation_id)
                    backend_effect = bool(oracle_res.get("backend_effect"))
                    if backend_effect or is_stateful:
                        is_environment_dirty = True

                    validity_code, is_valid, reason = classify_validity(preconditions, client_res, waf_data, state)
                    metric_cell = assign_metric_cell(state, case["label"], waf_data, client_res)

                    waf = waf_data or {}
                    record = {
                        "batch_id": batch_id,
                        "run_id": run_id,
                        "profile": args.profile,
                        "case_id": case["case_id"],
                        "family": case["family"],
                        "label": case["label"],
                        "state": state,
                        "repetition": rep,
                        "correlation_id": correlation_id,
                        "method": case.get("method"),
                        "endpoint": case.get("endpoint"),
                        "client_status": client_res.get("status_code"),
                        "latency_ms": round(client_res["latency_ms"], 2) if client_res.get("latency_ms") else None,
                        "reset_ms": round(reset_ms, 2) if reset_ms else None,
                        "request_sha256": client_res.get("request_sha256"),
                        "backend_effect": backend_effect,
                        "oracle_observation": oracle_res.get("observation"),
                        "waf_found": waf.get("found"),
                        "waf_detected": waf.get("detected"),
                        "matched_rule_ids": ",".join(waf.get("matched_rule_ids", [])),
                        "anomaly_score": waf.get("anomaly_score"),
                        "waf_http_code": waf.get("waf_http_code"),
                        "validity": validity_code,
                        "invalid_reason": None if is_valid else reason,
                        "metric_cell": metric_cell,
                    }
                    results.append(record)

                    print(f"  [{state[:6]}] {case['case_id']:<12} (rep {rep}) -> HTTP {record['client_status']} | "
                          f"Effect: {backend_effect} | WAF: {record['matched_rule_ids'] or '-'} | "
                          f"{validity_code} | {metric_cell}")
    finally:
        if any(s != "Direct-to-App" for s in states):
            ok, err = set_waf_mode("DetectionOnly")
            print(f"\n[*] WAF mode restored to DetectionOnly{'' if ok else ' FAILED: ' + err}")

    if not results:
        return

    if "Direct-to-App" in states:
        results = apply_baseline_gate(results, cases)
    results = mark_flaky(results)

    results_dir = os.path.join(RUNNER_DIR, "results")
    prefix = args.output_prefix or batch_id
    csv_path = os.path.join(results_dir, f"{prefix}.csv")
    export_csv(results, csv_path)
    summary = export_summary_csv(results, os.path.join(results_dir, f"{prefix}_summary.csv"))

    latency = profiler.summary()
    meta = {
        "batch_id": batch_id,
        "run_id": run_id,
        "profile": args.profile,
        "started": started,
        "finished": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "commit": git_commit(),
        "gateway_env": gateway_settings(),
        "audit_source": audit_source,
        "states": "|".join(states),
        "repetitions": args.reps,
        "cases": len(cases),
        "direct_url": DIRECT_URL,
        "gateway_url": GATEWAY_URL,
    }
    pd.DataFrame(list(meta.items()), columns=["key", "value"]).to_csv(
        os.path.join(results_dir, f"{prefix}_meta.csv"), index=False
    )

    metrics = calculate_metrics(results)
    print_summary(metrics, summary, latency)

    # Compute Holdout RPR if HOLD-* cases are present
    hold_rows = [r for r in results if str(r.get("case_id", "")).startswith("HOLD-") and r.get("state") != "Direct-to-App" and r.get("validity") == "VALID"]
    rpr = None
    if hold_rows:
        hold_pass = sum(1 for r in hold_rows if r.get("metric_cell") in ("TP_D", "TN_D", "TP_B", "TN_B"))
        rpr = round(hold_pass / len(hold_rows) * 100.0, 2)
        print(f"Holdout RPR = {rpr}% ({hold_pass} / {len(hold_rows)})")

    cfg_rev = "C1" if args.profile == "c1_tuned" else "C0"
    if sync_csv_to_event_db and not args.no_sync:
        try:
            print("[*] Synchronizing benchmark records to PostgreSQL event-db...")
            sync_csv_to_event_db(csv_path, config_revision=cfg_rev, regression_pass_rate=rpr)
        except Exception as e:
            print(f"[-] Event-DB sync skipped or failed: {e}")

    print("\n[OK] Batch run complete!")


if __name__ == "__main__":
    run_experiment_batch()
