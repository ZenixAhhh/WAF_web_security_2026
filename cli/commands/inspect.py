"""Forensic evidence inspection commands keyed by X-Request-ID."""

from rich.prompt import Prompt

import manager
from cli.formatters import console
from tui.db_client import fetch_event_by_correlation_id
from tui.renderables import build_three_tier_inspector
from tui.sanitizers import format_rule_list


def _build_evidence_from_sources(cid: str) -> dict:
    waf = manager.find_waf_evidence(cid, timeout=1.5)
    seen = manager.seen_by_app(cid, timeout=0.5)
    db_row = fetch_event_by_correlation_id(cid)
    if db_row:
        return {
            "case_id": db_row.get("case_id") or "QUERY-FORENSIC",
            "run_id": db_row.get("run_id") or f"ID-{cid[:8]}",
            "correlation_id": cid,
            "state": db_row.get("state") or "Unknown",
            "method": db_row.get("method") or "Captured",
            "endpoint": db_row.get("endpoint") or "/inspected",
            "request_sha256": db_row.get("request_sha256") or "N/A",
            "client_status": str(db_row.get("client_status") or "Unknown"),
            "raw_payload": db_row.get("waf_payload_snippet") or "Retrieved from PostgreSQL",
            "waf_txn_id": db_row.get("waf_txn_id") or "N/A",
            "config_revision": "Unverified",
            "matched_rule_ids": db_row.get("matched_rule_ids") or [],
            "root_rule_id": db_row.get("root_rule_id"),
            "root_rule_name": db_row.get("root_rule_name"),
            "waf_matched_variable": db_row.get("waf_matched_variable"),
            "waf_payload_snippet": db_row.get("waf_payload_snippet"),
            "inbound_score": db_row.get("inbound_score") or 0,
            "inbound_threshold": 5,
            "disruptive_action": db_row.get("disruptive_action") or "none",
            "interrupt_phase": f"Phase {db_row.get('interrupt_phase')}" if db_row.get("interrupt_phase") else "None",
            "audit_ref": db_row.get("raw_log_ref") or waf.get("source") or "Absent",
            "app_received": f"{db_row.get('app_received')} (DB Verified)",
            "oracle_target": db_row.get("family_id") or "PostgreSQL normalized_events",
            "oracle_observation": db_row.get("oracle_observation") or "None",
            "backend_effect": str(db_row.get("backend_effect")),
            "reset_latency_s": "Unknown",
            "validity": db_row.get("validity") or "Unknown",
            "verdict": db_row.get("verdict") or "N/A",
            "metric_cell": db_row.get("metric_cell") or "N/A",
        }

    waf_code = waf.get("waf_http_code")
    return {
        "case_id": "DIRECT-INSPECT",
        "run_id": f"ID-{cid[:8]}",
        "correlation_id": cid,
        "state": "Unknown",
        "method": "Captured",
        "endpoint": "/inspected",
        "request_sha256": "Correlated from Audit Record",
        "client_status": str(waf_code) if waf_code is not None else ("Found in WAF" if waf.get("found") else "Unknown"),
        "raw_payload": waf.get("waf_payload_snippet") or "Retrieved from Audit Log",
        "waf_txn_id": waf.get("waf_txn_id"),
        "config_revision": "Unverified",
        "matched_rule_ids": format_rule_list(waf.get("matched_rule_ids")),
        "inbound_score": waf.get("anomaly_score") or 0,
        "inbound_threshold": 5,
        "disruptive_action": waf.get("disruptive_action") or "none",
        "interrupt_phase": waf.get("interrupt_phase"),
        "audit_ref": waf.get("source") or "Absent",
        "app_received": "Observed" if seen else "Unknown",
        "oracle_target": "PostgreSQL normalized_events",
        "oracle_observation": "No normalized_events row found for this correlation_id",
        "backend_effect": "Unknown",
        "reset_latency_s": "Unknown",
        "validity": "I_UNPAIRED",
        "verdict": "N/A",
        "metric_cell": "N/A",
    }


def inspect_correlated_evidence_and_export() -> None:
    """[6] Inspect Correlated Evidence & Export CSV Report (UC-06)."""
    console.print()
    console.print("[bold]UC-06: Correlated Evidence Forensic Inspector & Export[/bold]")
    cid = Prompt.ask("Enter X-Request-ID (UUIDv4)").strip()
    if not cid:
        console.print("[dim]No UUID provided. Returning to menu.[/dim]")
        return

    evidence = _build_evidence_from_sources(cid)
    console.print()
    console.print(build_three_tier_inspector(evidence))
    console.print()


def inspect_forensic_evidence_direct(correlation_id: str) -> None:
    """Direct CLI handler for 'inspect <UUID>' subcommand."""
    evidence = _build_evidence_from_sources(correlation_id)
    console.print()
    console.print(build_three_tier_inspector(evidence))
    console.print()
