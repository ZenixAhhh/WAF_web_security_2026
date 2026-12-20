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
from oracle.validity_oracle import classify_validity
from oracle.base import get_oracle_adapter
from targets.schema import load_target_profile
from telemetry.correlation import correlate_event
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
REPETITIONS = 3
FIXTURE = {"users": 3, "articles": 3, "sessions": 0}
REQUIRED_FIELDS = ("case_id", "family", "label", "endpoint", "method")


def apply_gateway_profile(profile: str, backend_host: str = None, backend_port: int = None) -> tuple:
    """
    Applies the specified WAF profile declaratively via container environment
    recreation or local Nginx configuration.
    """
    return manager.configure_gateway(profile=profile, backend_host=backend_host, backend_port=backend_port)


def load_all_cases(cases_dir: str = None) -> list:
    cases_dir = cases_dir or os.path.join(REPO_DIR, "corpus", "cases")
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
    try:
        ready = r.json().get("db") == "CONNECTED"
    except (AttributeError, ValueError):
        ready = False
    if not ready:
        return False, "/health reports database not connected"
    return True, ""


def trigger_reset(direct_url: str, profiler: LatencyProfiler) -> tuple:
    start = time.perf_counter()
    try:
        r = requests.post(f"{direct_url}/health/reset", headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())}, timeout=5.0, allow_redirects=False)
    except Exception as e:
        return False, f"reset failed: {e}"
    duration_ms = (time.perf_counter() - start) * 1000
    profiler.record_reset(duration_ms)
    if r.status_code != 200:
        return False, f"reset returned {r.status_code}"
    try:
        if r.json().get("success") is not True:
            return False, "Reset was not acknowledged"
    except (ValueError, AttributeError):
        return False, "Malformed fixture acknowledgement"
    if duration_ms > profiler.reset_limit_ms:
        return False, f"reset exceeded {profiler.reset_limit_ms}ms gate ({duration_ms:.1f}ms)"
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
    return {"backend_effect": None, "observation": f"No oracle for family {family}"}


def git_commit() -> str:
    try:
        return subprocess.check_output(["git", "-C", REPO_DIR, "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def gateway_settings() -> str:
    local_main = os.getenv("WAF_LOCAL_MAIN_CONF")
    if local_main and os.path.exists(local_main):
        with open(local_main, "r", encoding="utf-8") as fp:
            m = [line.strip() for line in fp if line.strip().startswith("SecRuleEngine")]
        engine_line = m[0] if m else "SecRuleEngine unknown"
        return f"LOCAL_GATEWAY; {engine_line}; PL=1; INBOUND=5; OUTBOUND=4"
    rc, out, _ = manager.docker_exec(manager.GATEWAY_CONTAINER, ["printenv"])
    if rc != 0:
        return "unavailable"
    keys = ("WAF_RULE_ENGINE", "WAF_PROFILE", "CRS_PARANOIA_LEVEL", "CRS_INBOUND_ANOMALY_THRESHOLD", "CRS_OUTBOUND_ANOMALY_THRESHOLD")
    pairs = [line for line in out.splitlines() if line.split("=", 1)[0] in keys]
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
    p.add_argument("--target", default="lab_express", help="Target profile ID (lab_express, juiceshop, wordpress) or local JSON profile path")
    p.add_argument("--case", action="append", help="case_id to run (repeatable or comma-separated)")
    p.add_argument("--state", action="append", choices=STATES, help="state to run (repeatable)")
    p.add_argument("--reps", type=int, default=REPETITIONS, help="repetitions per case")
    p.add_argument("--profile", choices=["c0_baseline", "c1_tuned", "juiceshop_c1", "wordpress_c1"], default="c0_baseline", help="WAF profile")
    p.add_argument("--run-id", dest="run_id", help="Explicit run_id identifier for database tagging")
    p.add_argument("--output-prefix", dest="output_prefix", default=None, help="Optional filename prefix for exported CSVs")
    p.add_argument("--exclude-holdout", action="store_true", help="Exclude HOLD-* cases from run")
    p.add_argument("--holdout-only", action="store_true", help="Run only HOLD-* regression cases")
    p.add_argument("--no-sync", action="store_true", help="Skip event-db synchronization")
    return p.parse_args()


def run_experiment_batch():
    args = parse_args()
    if args.reps < 1:
        sys.exit("At least one repetition is required")
    if args.output_prefix:
        prefix = args.output_prefix
        if prefix != os.path.basename(prefix) or prefix in (".", ".."):
            sys.exit("Invalid output prefix")
        if any(os.path.exists(os.path.join(RUNNER_DIR, "results", prefix + ext))
               for ext in (".csv", "_meta.csv", "_summary.csv")):
            sys.exit("Refusing to overwrite an existing run")
    target_profile = load_target_profile(args.target)
    use_legacy_express = target_profile.target_id == "lab_express"
    adapter = get_oracle_adapter(target_profile)
    active_direct_url = DIRECT_URL if use_legacy_express else (target_profile.direct_url or DIRECT_URL)
    active_gateway_url = GATEWAY_URL if use_legacy_express else target_profile.gateway_url
    active_profile = (
        target_profile.c1_profile
        if args.profile == "c1_tuned" and not use_legacy_express
        else args.profile
    )

    cases = load_all_cases(str(target_profile.resolved_corpus_path()))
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

    run_id = args.run_id or f"run_{target_profile.target_id}_{'baseline_c0' if active_profile == 'c0_baseline' else 'tuned_c1'}_{int(time.time())}"

    print("=" * 70)
    print("           WAFBench Automated Three-State Test Execution")
    print(f"Target: {target_profile.display_name} [{target_profile.evidence_mode}]")
    print(f"Loaded: {len(cases)} test cases | States: {len(states)} | Repetitions: {args.reps}")
    print(f"Profile: {active_profile.upper()} | Run ID: {run_id}")
    print(f"Direct: {active_direct_url} | Gateway: {active_gateway_url}")
    print("=" * 70)

    mgr = RequestManager()
    profiler = LatencyProfiler()
    batch_id = f"batch_{uuid.uuid4().hex}"
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    results = []

    print("[*] Checking baseline environment readiness...")
    ok, reason = check_health(active_direct_url) if use_legacy_express else adapter.check_health(active_direct_url)
    if not ok:
        print(f"[!] Target app is NOT ready at {active_direct_url}: {reason}")
        print("[!] Make sure the Docker environment is running (`make up`).")
        sys.exit(1)

    # Activate Gateway Profile (Baseline C0 vs Tuned C1)
    if any(s != "Direct-to-App" for s in states):
        prof_ok, prof_msg = (
            apply_gateway_profile(active_profile)
            if use_legacy_express
            else apply_gateway_profile(active_profile, target_profile.backend_host, target_profile.backend_port)
        )
        print(f"[*] Gateway Profile [{active_profile.upper()}]: {'READY' if prof_ok else 'WARN: ' + prof_msg}")

        if not prof_ok:
            sys.exit("Profile not verified")

    audit_source = manager.resolve_audit_source() if any(s != "Direct-to-App" for s in states) else "n/a"
    print(f"[*] WAF audit source: {audit_source}")


    try:
        for state in states:
            is_waf = state != "Direct-to-App"
            target_url = active_gateway_url if is_waf else active_direct_url
            print(f"\n>>> [STATE: {state.upper()}] (Target: {target_url}) <<<")

            mode_ok, mode_reason = (True, "")
            if is_waf:
                mode_ok, mode_reason = prepare_state(state)
                print(f"  [mode] {'OK' if mode_ok else 'FAILED'}: {mode_reason}")

            if not mode_ok:
                sys.exit("WAF mode not verified")
            for case in cases:
                is_benign = case.get("label") in ("benign", "edge")

                # Re-check the mode before each case so a silent change is caught early
                if is_waf:
                    mode_ok, mode_reason = mode_canary(active_gateway_url, state)
                    if not mode_ok:
                        sys.exit("WAF mode changed or could not be verified")

                for rep in range(1, args.reps + 1):
                    correlation_id = str(uuid.uuid4())
                    preconditions = {"mode_verified": mode_ok, "mode_reason": mode_reason}

                    health_ok, health_reason = (
                        check_health(active_direct_url)
                        if use_legacy_express
                        else adapter.check_health(active_direct_url)
                    )
                    preconditions.update(health_ok=health_ok, health_reason=health_reason)

                    if not health_ok:
                        sys.exit(f"Health check failed: {health_reason}")
                    if use_legacy_express:
                        reset_ok, fixture_reason = trigger_reset(active_direct_url, profiler)
                        if reset_ok:
                            reset_ok, fixture_reason = verify_fixture()
                    else:
                        reset_ok, fixture_reason = adapter.reset_and_verify(active_direct_url, profiler)
                    if not reset_ok:
                        sys.exit(f"Fixture verification failed: {fixture_reason}")
                    preconditions.update(fixture_verified=True)
                    reset_ms = profiler.reset_times[-1]

                    client_res = (
                        mgr.send_request(target_url, case, correlation_id)
                        if use_legacy_express
                        else mgr.send_request(target_url, case, correlation_id, host_header=target_profile.host_header)
                    )
                    profiler.record_request(state, client_res.get("latency_ms"))

                    waf_data = None
                    client_status = client_res.get("status_code")
                    if is_waf:
                        inbound_thresh = int(setting("CRS_INBOUND_ANOMALY_THRESHOLD", "5"))
                        outbound_thresh = int(setting("CRS_OUTBOUND_ANOMALY_THRESHOLD", "4"))
                        waf_data = find_waf_evidence(
                            correlation_id,
                            timeout=float(setting("CORRELATION_TIMEOUT_S", "5")),
                            source=audit_source,
                            client_status=client_status,
                            is_benign=is_benign,
                            state=state,
                            inbound_threshold=inbound_thresh,
                            outbound_threshold=outbound_thresh,
                        )
                    try:
                        oracle_res = (
                            run_oracle(case, client_res, correlation_id)
                            if use_legacy_express
                            else adapter.evaluate(case, client_res, correlation_id)
                        )
                    except Exception as exc:
                        oracle_res = {"backend_effect": None, "error": str(exc), "observation": "Oracle failed"}
                    app_seen = seen_by_app(correlation_id, timeout=0.4, client_res=client_res)
                    preconditions["seen_by_app"] = app_seen
                    validity, _, reason = classify_validity(preconditions, client_res, waf_data, state)
                    decision = correlate_event(
                        {"correlation_id": correlation_id, "label": case["label"], "validity": validity,
                         "invalid_reason": reason, "client_status": client_status, "app_received": app_seen},
                        waf_data, oracle_res, state)
                    validity_code, metric_cell = decision["validity"], decision["metric_cell"]
                    backend_effect = decision["backend_effect"]
                    waf = waf_data or {}
                    record = {
                        "batch_id": batch_id,
                        "run_id": run_id,
                        "target_id": target_profile.target_id,
                        "evidence_mode": target_profile.evidence_mode,
                        "profile": active_profile,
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
                        "reset_gate_exceeded": bool(reset_ms and reset_ms > profiler.reset_limit_ms),
                        "request_sha256": client_res.get("request_sha256"),
                        "backend_effect": backend_effect,
                        "oracle_observation": oracle_res.get("observation"),
                        "waf_found": waf.get("found"),
                        "waf_detected": waf.get("detected"),
                        "matched_rule_ids": ",".join(waf.get("matched_rule_ids", [])),
                        "anomaly_score": waf.get("anomaly_score"),
                        "waf_http_code": waf.get("waf_http_code"),
                        "validity": validity_code,
                        "invalid_reason": decision["invalid_reason"],
                        "app_received": True if app_seen else None,
                        "disruptive_action": waf.get("disruptive_action"),
                        "raw_log_ref": waf.get("raw_log_ref"),
                        "waf_engine_mode": waf.get("waf_engine_mode"),
                        "waf_txn_id": waf.get("waf_txn_id"),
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
        "target_id": target_profile.target_id,
        "evidence_mode": target_profile.evidence_mode,
        "profile": active_profile,
        "started": started,
        "finished": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "commit": git_commit(),
        "gateway_env_after_restore": gateway_settings(),
        "audit_source": audit_source,
        "states": "|".join(states),
        "repetitions": args.reps,
        "cases": len(cases),
        "direct_url": active_direct_url,
        "gateway_url": active_gateway_url,
        "reset_violations": latency.get("reset_violations", 0),
        "reset_gate_passed": latency.get("reset_gate_passed", True),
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

    cfg_rev = "C0" if active_profile == "c0_baseline" else "C1"
    if not args.no_sync and not sync_csv_to_event_db:
        sys.exit("Database sync unavailable. CSV retained.")
    if sync_csv_to_event_db and not args.no_sync:
        try:
            print("[*] Synchronizing benchmark records to PostgreSQL event-db...")
            if not sync_csv_to_event_db(csv_path, config_revision=cfg_rev, regression_pass_rate=rpr):
                sys.exit("Synchronization failed, CSV retained")
        except Exception as e:
            sys.exit(f"Synchronization failed: {e}")

    if metrics.get("invalid") or metrics.get("inconclusive"):
        sys.exit("Batch has excluded rows. Review CSV before reporting.")
    print("\n[OK] Batch run complete!")


if __name__ == "__main__":
    run_experiment_batch()
