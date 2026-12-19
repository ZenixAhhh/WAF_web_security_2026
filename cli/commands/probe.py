"""Single-probe walkthrough and corpus contrast validator commands."""

import json
import uuid
from typing import Any, Dict, Optional

from rich.panel import Panel
from rich.table import Table

import manager
from cli.commands.system import prepare_state, trigger_reset
from cli.config import DIRECT_URL, GATEWAY_URL, load_cases
from cli.formatters import console
from oracle.sqli_oracle import check_sqli_backend_effect
from oracle.xss_lfi_ssrf_oracle import (
    check_lfi_file_disclosure,
    check_ssrf_mock_access,
    check_xss_reflection,
    xss_probe_for,
)
from tui.renderables import build_three_tier_inspector
from tui.sanitizers import format_rule_list, safe_str
from tui.theme import BADGE_FAIL, BADGE_OK, DEFAULT_BOX


def run_oracle_for_case(case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
    """Dispatches ground truth evaluation to family-specific oracle."""
    family = case.get("family", "")
    if family == "SQL Injection":
        try:
            body_dict = json.loads(case.get("body") or "{}")
            submitted_user = body_dict.get("username", "")
            submitted_password = body_dict.get("password", "")
        except Exception:
            submitted_user = ""
            submitted_password = ""
        return check_sqli_backend_effect(submitted_user, submitted_password)
    if family == "Reflected XSS":
        return check_xss_reflection(client_res, xss_probe_for(case))
    if family == "Path Traversal":
        return check_lfi_file_disclosure(client_res)
    if family == "SSRF":
        return check_ssrf_mock_access(correlation_id)
    return {"backend_effect": None, "observation": f"No oracle implemented for {family}"}


def run_corpus_explorer_and_validator(filter_family: Optional[str] = None) -> None:
    """[2] Corpus Explorer & Paired Contrast Validator (UC-02)."""
    cases = load_cases(category=filter_family)
    console.print()
    console.print(f"[bold]UC-02: Test Corpus Explorer & Paired Contrast Validator[/bold] ({len(cases)} cases)")

    table = Table(box=DEFAULT_BOX, expand=True)
    table.add_column("Case ID", style="bold white", no_wrap=True)
    table.add_column("Family / Class", style="yellow")
    table.add_column("Label", no_wrap=True)
    table.add_column("Method", no_wrap=True)
    table.add_column("Endpoint", style="white")
    table.add_column("Paired Contrast Case", style="cyan")
    table.add_column("Syntax & Contract Check", no_wrap=True)

    case_ids = {c.get("case_id") for c in cases}
    validation_errors = 0

    for c in cases:
        cid = c.get("case_id", "UNKNOWN")
        label = c.get("label", "malicious")
        family = c.get("family", "Unknown")
        method = c.get("method", "GET")
        endpoint = c.get("endpoint", "/")

        paired_expected = f"{cid}-B1" if label == "malicious" else "Baseline Contrast"
        paired_ok = paired_expected in case_ids if label == "malicious" else True

        headers = c.get("headers", {})
        h_ok = headers.get("X-Request-ID") == "{correlation_id}" and headers.get("Host") == "{host}"

        is_valid = paired_ok and h_ok
        if not is_valid:
            validation_errors += 1

        label_badge = "[bold red]MALICIOUS[/bold red]" if label == "malicious" else "[bold green]BENIGN[/bold green]"
        status_token = BADGE_OK if is_valid else BADGE_FAIL

        table.add_row(
            safe_str(cid),
            safe_str(family),
            label_badge,
            safe_str(method),
            safe_str(endpoint),
            safe_str(paired_expected if label == "malicious" else "N/A (Contrast Baseline)"),
            status_token,
        )

    console.print(table)
    console.print()
    if validation_errors == 0:
        console.print(f"[bold green][OK][/bold green] All {len(cases)} test cases passed paired contrast and schema validation checks.")
    else:
        console.print(f"[bold red][FAIL][/bold red] Detected {validation_errors} test cases with contrast pairing or schema anomalies.")


def execute_probe_walkthrough(case: Dict[str, Any], state: str) -> None:
    """[4] Live Single-Probe 3-Tier Walkthrough (UC-04 / UC-05)."""
    case_id = case.get("case_id", "UNKNOWN")
    family = case.get("family", "Unknown")
    label = case.get("label", "malicious")
    is_mal = label == "malicious"

    console.print()
    console.print(Panel(
        f"[bold white]LIVE SINGLE-PROBE 3-TIER WALKTHROUGH[/bold white]\n"
        f"Case ID: [bold cyan]{case_id}[/bold cyan] ({family}) | "
        f"Label: [{'red' if is_mal else 'green'}]{label.upper()}[/] | "
        f"State: [yellow]{state}[/yellow]",
        box=DEFAULT_BOX,
        border_style="cyan",
    ))

    is_waf = state != "Direct-to-App"
    target_url = GATEWAY_URL if is_waf else DIRECT_URL

    if is_waf:
        with console.status(f"[bold cyan]Switching WAF mode to {state}..."):
            ok, reason = prepare_state(state)
            if not ok:
                console.print(f"[bold red][FAIL][/bold red] Failed to prepare state {state}: {reason}")
                return
            console.print(f"  [bold green][OK][/bold green] WAF mode verified: [bold yellow]{state}[/bold yellow] ({reason})")
    else:
        console.print("  [bold green][OK][/bold green] Target: [bold yellow]Direct-to-App (:8001)[/bold yellow] (WAF Bypassed)")

    with console.status("[bold cyan]Resetting database fixture to F1 baseline..."):
        reset_ok, reset_duration, reset_err = trigger_reset(DIRECT_URL)
        if not reset_ok:
            console.print(f"Reset failed: {reset_err}")
            return
        else:
            console.print(f"  [bold green][OK][/bold green] Database reset completed in {reset_duration:.2f}s")

    correlation_id = str(uuid.uuid4())
    req_mgr = manager.RequestManager()

    with console.status("[bold cyan]Dispatching HTTP request..."):
        client_res = req_mgr.send_request(target_url, case, correlation_id)

    status_code = client_res.get("status_code")
    latency_ms = round(client_res.get("latency_ms", 0.0) or 0.0, 2)
    req_sha = client_res.get("request_sha256", "N/A")

    waf_data = {"found": False, "detected": False, "matched_rule_ids": [], "anomaly_score": None, "waf_http_code": None}
    if is_waf:
        with console.status("[bold cyan]Querying ModSecurity audit telemetry by X-Request-ID..."):
            waf_data = manager.find_waf_evidence(correlation_id, timeout=1.5, client_status=status_code, state=state)

    with console.status("[bold cyan]Executing independent Backend Oracle evaluation..."):
        oracle_res = run_oracle_for_case(case, client_res, correlation_id)

    backend_effect = oracle_res.get("backend_effect")
    effect_label = "Unknown" if backend_effect is None else ("Effect observed" if backend_effect else "No observed effect")
    validity_code = "I_UNPAIRED" if client_res.get("success") else "E_HEALTH"
    seen = manager.seen_by_app(correlation_id, timeout=0.4, client_res=client_res)

    evidence = {
        "case_id": case_id,
        "run_id": f"RUN-{correlation_id[:8]}",
        "correlation_id": correlation_id,
        "state": state,
        "method": case.get("method", "GET"),
        "endpoint": case.get("endpoint", "/"),
        "request_sha256": req_sha,
        "client_status": f"{status_code} ({latency_ms} ms)",
        "raw_payload": case.get("body") or case.get("endpoint", ""),
        "waf_txn_id": waf_data.get("waf_txn_id"),
        "config_revision": "Unverified",
        "matched_rule_ids": format_rule_list(waf_data.get("matched_rule_ids")),
        "inbound_score": waf_data.get("anomaly_score") or 0,
        "inbound_threshold": 5,
        "disruptive_action": waf_data.get("disruptive_action") or ("N/A (Direct Route)" if not is_waf else "allow"),
        "interrupt_phase": waf_data.get("interrupt_phase"),
        "audit_ref": waf_data.get("source") or "Absent",
        "app_received": "Observed" if seen else "Unknown",
        "oracle_target": family,
        "oracle_observation": oracle_res.get("observation", ""),
        "backend_effect": f"{backend_effect} ({effect_label})",
        "reset_latency_s": f"{reset_duration:.2f}",
        "validity": validity_code,
        "verdict": "INCONCLUSIVE" if validity_code == "I_UNPAIRED" else "INVALID",
        "metric_cell": None,
    }

    console.print(build_three_tier_inspector(evidence))
    console.print()
