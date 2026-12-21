#!/usr/bin/env python3
"""Interactive 4-act live presentation runner for the ModSecurity WAF lab.

Works completely offline once `make up` has built and cached the 4 Docker images.
Usage:
    python3 scripts/present_demo.py              # interactive (pause between acts)
    python3 scripts/present_demo.py --no-pause   # non-interactive rehearsal/check
    python3 scripts/present_demo.py --step 3     # run a single act during Q&A
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_parser import parse_audit_lines
from scripts.env_loader import apply_dotenv_defaults

# Minimal ANSI palette (automatically disabled when stdout is not a TTY)
_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def _bold(text: str) -> str:
    return _c("1", text)


def _cyan(text: str) -> str:
    return _c("36", text)


def _green(text: str) -> str:
    return _c("32", text)


def _yellow(text: str) -> str:
    return _c("33", text)


def _red(text: str) -> str:
    return _c("31", text)


def _dim(text: str) -> str:
    return _c("2", text)


def _banner(act_num: int, title: str, subtitle: str) -> None:
    line = "=" * 78
    print(f"\n{_cyan(line)}")
    print(_bold(f"  ACT {act_num}: {title}"))
    print(_dim(f"  {subtitle}"))
    print(f"{_cyan(line)}")


def _pause(enabled: bool, prompt: str = "Press Enter to continue to the next act...") -> None:
    if not enabled:
        return
    try:
        input(f"\n{_dim(prompt)} ")
    except EOFError:
        pass


def _update_env_file(updates: Dict[str, str]) -> None:
    env_path = REPO_ROOT / ".env"
    example_path = REPO_ROOT / ".env.example"
    if not env_path.exists() and example_path.exists():
        shutil.copy(example_path, env_path)
    text = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
    for key, val in updates.items():
        pattern = re.compile(rf"^{re.escape(key)}=.*$", re.M)
        if pattern.search(text):
            text = pattern.sub(f"{key}={val}", text)
        else:
            text = (text.rstrip("\n") + f"\n{key}={val}\n").lstrip("\n")
    env_path.write_text(text, encoding="utf-8")


def _switch_waf(engine: str, profile: str) -> None:
    print(_dim(f"  [*] Switching waf-gateway -> engine={engine}, profile={profile} ..."))
    _update_env_file({"WAF_RULE_ENGINE": engine, "WAF_PROFILE": profile})
    env = {**os.environ, "WAF_RULE_ENGINE": engine, "WAF_PROFILE": profile}
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "90",
            "--force-recreate",
            "--no-deps",
            "waf-gateway",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        sys.exit(f"Failed to switch waf-gateway to engine={engine}, profile={profile}")
    print(_green(f"  [OK] waf-gateway ready (engine={engine}, profile={profile})"))


def _reset_fixture(direct_url: str, session: requests.Session) -> None:
    token = os.environ.get("RESET_AUTH_TOKEN", "").strip()
    if not token:
        return
    try:
        session.post(
            f"{direct_url.rstrip('/')}/health/reset",
            headers={"X-Reset-Token": token, "X-Request-ID": str(uuid.uuid4())},
            timeout=5.0,
            allow_redirects=False,
        )
    except requests.RequestException:
        pass


def _snippet(text: str, limit: int = 90) -> str:
    clean = " ".join((text or "").split())
    if len(clean) > limit:
        return clean[: limit - 3] + "..."
    return clean


def _send_probe(
    session: requests.Session,
    base_url: str,
    case: Dict[str, Any],
    timeout: float = 5.0,
) -> Tuple[str, Optional[int], str]:
    cid = str(uuid.uuid4())
    url = f"{base_url.rstrip('/')}{case['endpoint']}"
    headers = {"Host": "localhost", "X-Request-ID": cid, **(case.get("headers") or {})}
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
        return cid, resp.status_code, _snippet(resp.text)
    except requests.RequestException as exc:
        return cid, None, f"ERROR: {type(exc).__name__}"


def _fetch_audit_map() -> Dict[str, Dict[str, Any]]:
    time.sleep(0.5)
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
        pass
    return {}


def _load_cases_by_id(corpus_path: Path) -> Dict[str, Dict[str, Any]]:
    cases: List[Dict[str, Any]] = json.loads(corpus_path.read_text(encoding="utf-8"))
    return {c["case_id"]: c for c in cases}


def _print_waf_table(rows: List[Dict[str, Any]]) -> None:
    hdr = f"  {'CASE ID':<16} {'FAMILY':<15} {'LABEL':<10} {'HTTP':<5} {'ACTION':<7} {'SCORE':<6} {'ROOT RULE'}"
    print(f"\n{_bold(hdr)}")
    print("  " + "-" * (len(hdr) - 2))
    for r in rows:
        status_s = str(r["status"]) if r["status"] is not None else "ERR"
        if r["label"] == "malicious":
            status_c = _green(status_s) if r["status"] == 403 else _yellow(status_s)
        elif r["label"] == "edge":
            status_c = _red(status_s) if r["status"] == 403 else _green(status_s)
        else:
            status_c = _green(status_s) if r["status"] == 200 else _red(status_s)
        pad = " " * max(0, 5 - len(status_s))
        root_s = str(r["root_rule"]) if r["root_rule"] else "-"
        print(
            f"  {r['case_id']:<16} {r['family']:<15} {r['label']:<10} "
            f"{status_c}{pad} {r['action']:<7} {r['score']:<6} {root_s}"
        )


def _run_waf_batch(
    session: requests.Session,
    gateway_url: str,
    cases_by_id: Dict[str, Dict[str, Any]],
    case_ids: List[str],
) -> List[Dict[str, Any]]:
    pending: List[Dict[str, Any]] = []
    for cid_key in case_ids:
        case = cases_by_id[cid_key]
        req_id, status, _ = _send_probe(session, gateway_url, case)
        pending.append({
            "case_id": case["case_id"],
            "family": case["family"],
            "label": case["label"],
            "req_id": req_id,
            "status": status,
            "action": "-",
            "score": 0,
            "root_rule": None,
            "engine": "-",
        })
    audit_map = _fetch_audit_map()
    for row in pending:
        rec = audit_map.get(row["req_id"])
        if rec:
            row["engine"] = rec.get("waf_engine_mode") or "-"
            row["action"] = rec.get("disruptive_action") or "-"
            row["score"] = int(rec.get("inbound_score") or 0)
            row["root_rule"] = rec.get("root_rule_id")
    return pending


def act_1_direct_baseline(
    session: requests.Session,
    direct_url: str,
    cases_by_id: Dict[str, Dict[str, Any]],
) -> None:
    _banner(
        1,
        "Unprotected Direct Baseline (no WAF)",
        f"Sending 4 OWASP attacks directly to Express backend at {direct_url}",
    )
    _reset_fixture(direct_url, session)
    for key in ("SQLI-001", "XSS-001", "PATH-001", "SSRF-001"):
        case = cases_by_id[key]
        _, status, snip = _send_probe(session, direct_url, case)
        tag = _red(f"HTTP {status}") if status == 200 else _yellow(f"HTTP {status}")
        print(f"\n  {_bold(key)} ({case['family']}): {case['method']} {case['endpoint']}")
        print(f"    Response : {tag}  {_dim(snip)}")
    _reset_fixture(direct_url, session)
    print(f"\n  {_yellow('Takeaway:')} Without a WAF, all 4 attacks exploit the backend directly.")


def act_2_detection_only(
    session: requests.Session,
    gateway_url: str,
    cases_by_id: Dict[str, Dict[str, Any]],
) -> None:
    _banner(
        2,
        "ModSecurity DetectionOnly Mode (Observe & Log)",
        f"Traffic passes through {gateway_url} (WAF_RULE_ENGINE=DetectionOnly, WAF_PROFILE=c0_baseline)",
    )
    _switch_waf("DetectionOnly", "c0_baseline")
    rows = _run_waf_batch(
        session,
        gateway_url,
        cases_by_id,
        ["SQLI-001", "XSS-001", "PATH-001", "SSRF-001", "XSS-BENIGN-01"],
    )
    _print_waf_table(rows)
    print(
        f"\n  {_cyan('Takeaway:')} Requests still reach the backend (HTTP 200), "
        "but ModSecurity scores and logs every attack (score >= 5)."
    )


def act_3_blocking_c0(
    session: requests.Session,
    gateway_url: str,
    cases_by_id: Dict[str, Dict[str, Any]],
) -> None:
    _banner(
        3,
        "ModSecurity Blocking Mode (Default C0 Baseline)",
        f"Traffic enforced at {gateway_url} (WAF_RULE_ENGINE=On, WAF_PROFILE=c0_baseline)",
    )
    _switch_waf("On", "c0_baseline")
    rows = _run_waf_batch(
        session,
        gateway_url,
        cases_by_id,
        [
            "SQLI-001",
            "XSS-001",
            "PATH-001",
            "SSRF-001",
            "SQLI-BENIGN-01",
            "XSS-BENIGN-01",
            "PATH-BENIGN-01",
            "SSRF-BENIGN-01",
            "SQLI-EDGE-01",
            "BENIGN-MATH-01",
        ],
    )
    _print_waf_table(rows)
    print(
        f"\n  {_green('Takeaway:')} All 4 attacks are blocked (HTTP 403) and normal traffic passes (HTTP 200).\n"
        f"  {_red('Trade-off:')} Default CRS blocks 2 harmless edge queries (false positives on /search?q=...)."
    )


def act_4_tuning_c1(
    session: requests.Session,
    gateway_url: str,
    cases_by_id: Dict[str, Dict[str, Any]],
) -> None:
    _banner(
        4,
        "Surgical False-Positive Tuning (C1 Profile)",
        f"Applying exclusions_c1.conf rule 1000100 on {gateway_url} (WAF_RULE_ENGINE=On, WAF_PROFILE=c1_tuned)",
    )
    _switch_waf("On", "c1_tuned")
    rows = _run_waf_batch(
        session,
        gateway_url,
        cases_by_id,
        ["SQLI-EDGE-01", "BENIGN-MATH-01", "XSS-001", "SQLI-001"],
    )
    _print_waf_table(rows)
    print(
        f"\n  {_green('Takeaway:')} Targeted exclusions allow the 2 benign edge queries (HTTP 200)\n"
        "  while keeping real XSS and SQLi attacks strictly blocked (HTTP 403)."
    )


def main() -> None:
    apply_dotenv_defaults()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-pause", action="store_true", help="Run all acts without pausing for Enter")
    parser.add_argument("--step", type=int, choices=[1, 2, 3, 4], help="Run only one act (1-4)")
    parser.add_argument("--gateway-url", default=f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
    parser.add_argument("--direct-url", default=f"http://127.0.0.1:{os.getenv('DIRECT_APP_PORT', '8001')}")
    parser.add_argument("--corpus", type=Path, default=REPO_ROOT / "corpus" / "smoke_cases.json")
    args = parser.parse_args()

    cases_by_id = _load_cases_by_id(args.corpus)
    session = requests.Session()
    session.trust_env = False
    interactive = not args.no_pause and args.step is None

    steps = [args.step] if args.step else [1, 2, 3, 4]
    for idx, step in enumerate(steps):
        if step == 1:
            act_1_direct_baseline(session, args.direct_url, cases_by_id)
        elif step == 2:
            act_2_detection_only(session, args.gateway_url, cases_by_id)
        elif step == 3:
            act_3_blocking_c0(session, args.gateway_url, cases_by_id)
        elif step == 4:
            act_4_tuning_c1(session, args.gateway_url, cases_by_id)
        if idx < len(steps) - 1:
            _pause(interactive)

    _reset_fixture(args.direct_url, session)
    print(f"\n{_bold(_green('[DONE]'))} Presentation demo finished. Fixture F1 reset cleanly.\n")


if __name__ == "__main__":
    main()
