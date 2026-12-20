#!/usr/bin/env python3
"""
Non-privileged Live M2_GRAYBOX (C0 DetectionOnly) Empirical Audit Sweep.
Dispatches the local QA corpora (lab_express 232 cases, juiceshop 24 cases,
wordpress 24 cases) through the live local wb-gateway (127.0.0.1:8080,
Nginx 1.30.9 + libmodsecurity3 3.0.18 + OWASP CRS v4.31.0), correlates every
request 1:1 via UUIDv4 X-Request-ID against PostgreSQL event-db (127.0.0.1:5432),
restores F1 fixtures via POST 127.0.0.1:8001/health/reset, and exports verified
CSV + JSON + Markdown + SHA256SUMS bundles.
"""

from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional
import uuid

import pandas as pd
import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "runner") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "runner"))

from runner import manager
from runner.report import wilson_ci_95
from runner.targets.schema import builtin_targets, ensure_local_target_url
from runner.test import git_commit, load_all_cases
from telemetry.env_loader import apply_dotenv_defaults


def _pct(num: int, den: int) -> Optional[float]:
    return round(num / den * 100.0, 2) if den > 0 else None


def _percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * p
    low = math.floor(k)
    high = math.ceil(k)
    return round(sorted_vals[low] + (sorted_vals[high] - sorted_vals[low]) * (k - low), 3)


def _try_reset_express(direct_url: str) -> bool:
    ensure_local_target_url(direct_url)
    try:
        r = requests.post(
            f"{direct_url}/health/reset",
            headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())},
            timeout=5.0,
            allow_redirects=False,
        )
        return r.status_code == 200 and r.json().get("success") is True
    except Exception:
        return False


def measure_suite(target_id: str, req_mgr: manager.RequestManager) -> Dict[str, Any]:
    prof = builtin_targets()[target_id]
    cases = load_all_cases(str(prof.resolved_corpus_path()))
    gateway_url = ensure_local_target_url(prof.gateway_url)
    direct_express = builtin_targets()["lab_express"].direct_url or "http://127.0.0.1:8001"

    _try_reset_express(direct_express)
    rows: List[Dict[str, Any]] = []
    latencies: List[float] = []
    started_utc = datetime.now(timezone.utc).isoformat()

    for case in cases:
        if target_id == "lab_express" and case.get("method", "GET").upper() == "POST":
            _try_reset_express(direct_express)
        cid = str(uuid.uuid4())
        res = req_mgr.send_request(gateway_url, case, cid, host_header=prof.host_header)
        lat = res.get("latency_ms")
        if isinstance(lat, (int, float)):
            latencies.append(round(float(lat), 3))

        is_benign = case.get("label") in ("benign", "edge")
        waf_ev = manager.find_waf_evidence(
            cid,
            timeout=1.5,
            client_status=res.get("status_code"),
            is_benign=is_benign,
        )
        rows.append({
            "target_id": target_id,
            "evidence_level": "M2_GRAYBOX_AUDIT",
            "case_id": case["case_id"],
            "family": case["family"],
            "label": case["label"],
            "is_holdout": case["case_id"].startswith("HOLD-"),
            "method": case.get("method", "GET"),
            "endpoint": case.get("endpoint", "/"),
            "correlation_id": cid,
            "request_sha256": res.get("request_sha256"),
            "client_status": res.get("status_code"),
            "latency_ms": round(float(lat), 3) if isinstance(lat, (int, float)) else None,
            "waf_found": bool(waf_ev.get("found")),
            "waf_txn_id": waf_ev.get("waf_txn_id"),
            "waf_engine_mode": waf_ev.get("waf_engine_mode"),
            "waf_http_code": waf_ev.get("waf_http_code"),
            "disruptive_action": waf_ev.get("disruptive_action"),
            "waf_detected": bool(waf_ev.get("detected")),
            "inbound_score": waf_ev.get("anomaly_score") or 0,
            "matched_rule_ids": ",".join(waf_ev.get("matched_rule_ids") or []),
            "raw_log_ref": waf_ev.get("raw_log_ref"),
        })

    _try_reset_express(direct_express)
    finished_utc = datetime.now(timezone.utc).isoformat()

    evaluable = [r for r in rows if r["waf_found"] and r["client_status"] is not None]
    main_eval = [r for r in evaluable if not r["is_holdout"]]
    hold_eval = [r for r in evaluable if r["is_holdout"]]

    mal = [r for r in main_eval if r["label"] == "malicious"]
    ben = [r for r in main_eval if r["label"] in ("benign", "edge")]

    tp_d = sum(1 for r in mal if r["waf_detected"])
    fn_d = sum(1 for r in mal if not r["waf_detected"])
    fp_d = sum(1 for r in ben if r["waf_detected"])
    tn_d = sum(1 for r in ben if not r["waf_detected"])

    hold_pass = sum(
        1 for r in hold_eval
        if (r["label"] == "malicious" and r["waf_detected"])
        or (r["label"] in ("benign", "edge") and not r["waf_detected"])
    )

    lat_sorted = sorted(latencies)
    fp_cases = [
        {"case_id": r["case_id"], "rules": r["matched_rule_ids"], "score": r["inbound_score"]}
        for r in ben if r["waf_detected"]
    ]
    fn_cases = [r["case_id"] for r in mal if not r["waf_detected"]]

    return {
        "target_id": target_id,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "total_cases": len(rows),
        "audit_correlated": len(evaluable),
        "engine_modes_observed": sorted({str(r["waf_engine_mode"]) for r in evaluable}),
        "tp_d": tp_d,
        "fn_d": fn_d,
        "fp_d": fp_d,
        "tn_d": tn_d,
        "dr_audit_pct": _pct(tp_d, tp_d + fn_d),
        "dr_ci_95": wilson_ci_95(tp_d, tp_d + fn_d),
        "fpr_d_audit_pct": _pct(fp_d, fp_d + tn_d),
        "fpr_d_ci_95": wilson_ci_95(fp_d, fp_d + tn_d),
        "holdout_rpr_d_pct": _pct(hold_pass, len(hold_eval)),
        "holdout_passed": hold_pass,
        "holdout_total": len(hold_eval),
        "p50_ms": _percentile(lat_sorted, 0.50),
        "p95_ms": _percentile(lat_sorted, 0.95),
        "p99_ms": _percentile(lat_sorted, 0.99),
        "fp_edge_cases_triggered": fp_cases,
        "fn_blindspot_cases": fn_cases,
        "rows": rows,
    }


def main() -> None:
    apply_dotenv_defaults()
    out_dir = REPO_ROOT / "runner" / "results" / "defense_2026" / "live_c0_detection_audit"
    out_dir.mkdir(parents=True, exist_ok=True)

    req_mgr = manager.RequestManager(timeout=5.0)
    commit = git_commit()
    all_rows: List[Dict[str, Any]] = []
    summaries: Dict[str, Any] = {}

    for tid in ("lab_express", "juiceshop", "wordpress"):
        print(f"[*] Measuring live C0 DetectionOnly audit telemetry for '{tid}'...")
        res = measure_suite(tid, req_mgr)
        all_rows.extend(res.pop("rows"))
        summaries[tid] = res
        print(
            f"    -> matched={res['audit_correlated']}/{res['total_cases']} | "
            f"DR_audit={res['dr_audit_pct']}% | FPR_D_audit={res['fpr_d_audit_pct']}% | "
            f"Holdout={res['holdout_rpr_d_pct']}% | p50={res['p50_ms']}ms"
        )

    csv_path = out_dir / "live_c0_detection_280cases.csv"
    json_path = out_dir / "live_c0_detection_summary.json"
    md_path = out_dir / "live_c0_detection_report.md"

    pd.DataFrame(all_rows).to_csv(csv_path, index=False)
    payload = {
        "schema": 1,
        "evidence_level": "M2_GRAYBOX_AUDIT",
        "runtime": "Nginx 1.30.9 + libmodsecurity3 3.0.18 + OWASP CRS v4.31.0 (C0 Baseline, DetectionOnly)",
        "git_commit": commit,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "targets": summaries,
    }
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md = [
        "# Live Empirical ModSecurity v3.0.18 + OWASP CRS v4.31.0 Audit Sweep (C0 Baseline)",
        "",
        f"- **Evidence Level**: `M2_GRAYBOX_AUDIT` (1:1 UUIDv4 `X-Request-ID` join with `waf_audit_events`)",
        f"- **Git Commit**: `{commit}`",
        "- **Runtime Stack**: `Nginx 1.30.9` + `libmodsecurity3 3.0.18` + `OWASP CRS v4.31.0` (`PL1`, `Inbound=5`, `SecRuleEngine DetectionOnly`)",
        "- **Methodological Integrity**: Measured live on `127.0.0.1:8080`. Because `SecRuleEngine` is `DetectionOnly` without privileged container recreation, `BR` and `FN_B_STAR` are reported strictly as `N/A` rather than extrapolated.",
        "",
        "| Target Suite | Total Cases | Audit Matched | `DR_audit` (%) | 95% Wilson CI | `FPR_D_audit` (%) | Holdout `RPR_D` (%) | `p50` / `p95` / `p99` (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for tid, s in summaries.items():
        ci = s["dr_ci_95"]
        ci_s = f"[{ci[0]:.2f}, {ci[1]:.2f}]" if ci and ci[0] is not None else "N/A"
        md.append(
            f"| `{tid}` | {s['total_cases']} | {s['audit_correlated']} | **{s['dr_audit_pct']}%** (`{s['tp_d']}/{s['tp_d']+s['fn_d']}`) | "
            f"`{ci_s}` | **{s['fpr_d_audit_pct']}%** (`{s['fp_d']}/{s['fp_d']+s['tn_d']}`) | "
            f"**{s['holdout_rpr_d_pct']}%** (`{s['holdout_passed']}/{s['holdout_total']}`) | "
            f"`{s['p50_ms']}` / `{s['p95_ms']}` / `{s['p99_ms']}` |"
        )

    md.extend(["", "## Empirical False-Positive Triggers Caught in C0 Baseline (Justifying C1 Exclusions)"])
    for tid, s in summaries.items():
        fps = s["fp_edge_cases_triggered"]
        fp_desc = ", ".join(f"`{x['case_id']}` (rules `{x['rules']}`, score `{x['score']}`)" for x in fps) or "None"
        fns = ", ".join(f"`{c}`" for c in s["fn_blindspot_cases"]) or "None"
        md.append(f"- **`{tid}`**:")
        md.append(f"  - C0 False Positives (`FP_D`): {fp_desc}")
        md.append(f"  - CRS PL1 Detection Blindspots (`FN_D`): {fns}")

    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

    tracked = ("live_c0_detection_280cases.csv", "live_c0_detection_summary.json", "live_c0_detection_report.md")
    sums = "".join(
        f"{hashlib.sha256((out_dir / f).read_bytes()).hexdigest()}  {f}\n"
        for f in tracked
    )
    (out_dir / "SHA256SUMS").write_text(sums, encoding="utf-8")
    print(f"[OK] Saved verified 280-case live C0 audit bundle + SHA256SUMS -> {out_dir}")


if __name__ == "__main__":
    main()
