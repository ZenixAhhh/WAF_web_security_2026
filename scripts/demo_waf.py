#!/usr/bin/env python3
"""Lightweight smoke-corpus runner with ModSecurity JSON audit correlation."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional
import uuid

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_parser import parse_audit_lines
from scripts.env_loader import apply_dotenv_defaults


def _try_reset_fixture(direct_url: str, session: requests.Session) -> bool:
    token = os.environ.get("RESET_AUTH_TOKEN", "").strip()
    if not token:
        return False
    try:
        resp = session.post(
            f"{direct_url.rstrip('/')}/health/reset",
            headers={"X-Reset-Token": token, "X-Request-ID": str(uuid.uuid4())},
            timeout=5.0,
            allow_redirects=False,
        )
        return resp.status_code == 200 and resp.json().get("success") is True
    except (requests.RequestException, ValueError):
        return False


def _send_case(
    session: requests.Session,
    base_url: str,
    case: Dict[str, Any],
    correlation_id: str,
    timeout: float = 5.0,
) -> Optional[int]:
    url = f"{base_url.rstrip('/')}{case['endpoint']}"
    headers = {"Host": "localhost", "X-Request-ID": correlation_id, **(case.get("headers") or {})}
    method = case["method"].upper()
    body = case.get("body", "")
    try:
        resp = session.request(
            method=method,
            url=url,
            headers=headers,
            data=body if method == "POST" and body else None,
            timeout=timeout,
            allow_redirects=False,
        )
        return resp.status_code
    except requests.RequestException:
        return None


def _load_audit_map(audit_log: Optional[Path], docker_audit: bool) -> Dict[str, Dict[str, Any]]:
    if audit_log is not None:
        if not audit_log.exists():
            return {}
        return parse_audit_lines(audit_log.read_text(encoding="utf-8", errors="replace").splitlines())
    if docker_audit:
        try:
            proc = subprocess.run(
                ["docker", "compose", "exec", "-T", "waf-gateway", "cat", "/var/log/modsec/audit.log"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                return parse_audit_lines(proc.stdout.splitlines())
        except (OSError, subprocess.SubprocessError):
            return {}
    return {}


def _print_table(rows: List[Dict[str, Any]]) -> None:
    header = (
        f"{'CASE ID':<16} {'FAMILY':<15} {'LABEL':<10} {'STATUS':<7} "
        f"{'ENGINE':<14} {'ACTION':<7} {'SCORE':<6} {'RULES'}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        rules = ",".join(str(x) for x in r["rules"]) if r["rules"] else "-"
        status = str(r["status"]) if r["status"] is not None else "ERR"
        print(
            f"{r['case_id']:<16} {r['family']:<15} {r['label']:<10} {status:<7} "
            f"{r['engine']:<14} {r['action']:<7} {r['score']:<6} {rules}"
        )


def _evaluate_assertions(rows: List[Dict[str, Any]], expected_engine: str) -> List[str]:
    failures: List[str] = []
    for r in rows:
        if r["label"] == "benign":
            if r["status"] != 200:
                failures.append(f"{r['case_id']}: expected HTTP 200 for benign case, got {r['status']}")
        elif r["label"] == "malicious":
            if not r["waf_found"]:
                failures.append(f"{r['case_id']}: missing ModSecurity audit record")
                continue
            if r["engine"] != expected_engine:
                failures.append(f"{r['case_id']}: expected engine {expected_engine}, got {r['engine']}")
            if expected_engine == "DetectionOnly":
                if r["score"] < 5:
                    failures.append(f"{r['case_id']}: expected inbound_score >= 5 in DetectionOnly, got {r['score']}")
            elif expected_engine == "Enabled":
                if r["status"] != 403 or r["action"] != "block":
                    failures.append(
                        f"{r['case_id']}: expected HTTP 403 + block in Enabled mode, got {r['status']}/{r['action']}"
                    )
    return failures


def main() -> None:
    apply_dotenv_defaults()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["waf", "direct", "compare"], default="waf")
    parser.add_argument("--gateway-url", default=f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
    parser.add_argument("--direct-url", default=f"http://127.0.0.1:{os.getenv('DIRECT_APP_PORT', '8001')}")
    parser.add_argument("--corpus", type=Path, default=REPO_ROOT / "corpus" / "smoke_cases.json")
    parser.add_argument("--audit-log", type=Path, help="Path to local ModSecurity serial JSON audit.log")
    parser.add_argument("--docker-audit", action="store_true", help="Read audit.log from waf-gateway container")
    parser.add_argument("--assert-engine", choices=["DetectionOnly", "Enabled"], help="Enforce strict CI assertions")
    args = parser.parse_args()

    cases: List[Dict[str, Any]] = json.loads(args.corpus.read_text(encoding="utf-8"))
    session = requests.Session()
    session.trust_env = False

    reset_ok = _try_reset_fixture(args.direct_url, session)
    if not reset_ok and not os.environ.get("RESET_AUTH_TOKEN"):
        print("[!] RESET_AUTH_TOKEN not set; skipping automatic fixture reset.")

    targets = []
    if args.mode in ("direct", "compare"):
        targets.append(("direct", args.direct_url))
    if args.mode in ("waf", "compare"):
        targets.append(("waf", args.gateway_url))

    waf_rows: List[Dict[str, Any]] = []
    for label, target_url in targets:
        pending: List[Dict[str, Any]] = []
        for case in cases:
            cid = str(uuid.uuid4())
            status = _send_case(session, target_url, case, cid)
            pending.append({
                "case_id": case["case_id"],
                "family": case["family"],
                "label": case["label"],
                "correlation_id": cid,
                "status": status,
                "waf_found": False,
                "engine": "-",
                "action": "-",
                "score": 0,
                "rules": [],
            })

        if label == "waf" and (args.audit_log or args.docker_audit):
            time.sleep(0.5)
            audit_map = _load_audit_map(args.audit_log, args.docker_audit)
            for row in pending:
                rec = audit_map.get(row["correlation_id"])
                if rec:
                    row["waf_found"] = True
                    row["engine"] = rec.get("waf_engine_mode") or "-"
                    row["action"] = rec.get("disruptive_action") or "-"
                    row["score"] = int(rec.get("inbound_score") or 0)
                    row["rules"] = rec.get("matched_rule_ids") or []
            waf_rows = pending

        print(f"\n=== Target: {label.upper()} ({target_url}) ===")
        _print_table(pending)

        mal = [r for r in pending if r["label"] == "malicious"]
        ben = [r for r in pending if r["label"] == "benign"]
        ben_ok = sum(1 for r in ben if r["status"] == 200)
        if label == "waf":
            det_ok = sum(1 for r in mal if r["score"] >= 5)
            blk_ok = sum(1 for r in mal if r["status"] == 403 and r["action"] == "block")
            print(
                f"\nSummary (WAF): malicious detected={det_ok}/{len(mal)}, "
                f"blocked(403)={blk_ok}/{len(mal)}, benign 200={ben_ok}/{len(ben)}"
            )
        else:
            print(f"\nSummary (DIRECT): benign 200={ben_ok}/{len(ben)}, total={len(pending)}")

    if reset_ok:
        _try_reset_fixture(args.direct_url, session)

    if args.assert_engine:
        if args.mode == "direct":
            sys.exit("--assert-engine requires --mode waf or compare")
        failures = _evaluate_assertions(waf_rows, args.assert_engine)
        if failures:
            print("\n[FAIL] Assertion errors:")
            for msg in failures:
                print(f"  - {msg}")
            sys.exit(1)
        print(f"\n[OK] All assertions passed for engine={args.assert_engine}.")


if __name__ == "__main__":
    main()
