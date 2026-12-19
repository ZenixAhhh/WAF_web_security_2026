"""Rich terminal formatters and workflow diagrams for WAFBench CLI."""

from typing import Any, Dict, List

import pandas as pd
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from tui.theme import DEFAULT_BOX, WAFBENCH_THEME

console = Console(theme=WAFBENCH_THEME)


def format_metrics_for_panel(metrics: Dict[str, Any]) -> Dict[str, Any]:
    """Converts report.calculate_metrics output into the schema required by build_metrics_summary_panel."""
    attempted = metrics.get("attempted", 0)
    evaluable = metrics.get("valid", 0)
    invalid = metrics.get("invalid", 0)
    inconcl = metrics.get("inconclusive", 0)

    rows = [
        {
            "name": "Detection Rate (DR)",
            "formula": "TP_D / (TP_D + FN_D)",
            "rate_str": f"{metrics.get('detection_rate', 0.0):.2f}%" if metrics.get("detection_rate") is not None else "N/A",
            "num": metrics.get("tp_d", 0),
            "den": (metrics.get("tp_d", 0) + metrics.get("fn_d", 0)),
            "attempted": attempted,
            "evaluable": evaluable,
            "invalid": invalid,
            "inconclusive": inconcl,
        },
        {
            "name": "Blocking Rate (BR)",
            "formula": "TP_B / (TP_B + FN_B)",
            "rate_str": f"{metrics.get('blocking_rate', 0.0):.2f}%" if metrics.get("blocking_rate") is not None else "N/A",
            "num": metrics.get("tp_b", 0),
            "den": (metrics.get("tp_b", 0) + metrics.get("fn_b", 0)),
            "attempted": attempted,
            "evaluable": evaluable,
            "invalid": invalid,
            "inconclusive": inconcl,
        },
        {
            "name": "Detection False Positive Rate (FPR_D)",
            "formula": "FP_D / (FP_D + TN_D)",
            "rate_str": f"{metrics.get('detection_fpr', 0.0):.2f}%" if metrics.get("detection_fpr") is not None else "N/A",
            "num": metrics.get("fp_d", 0),
            "den": (metrics.get("fp_d", 0) + metrics.get("tn_d", 0)),
            "attempted": attempted,
            "evaluable": evaluable,
            "invalid": invalid,
            "inconclusive": inconcl,
        },
        {
            "name": "Blocking False Positive Rate (FPR_B)",
            "formula": "FP_B / (FP_B + TN_B)",
            "rate_str": f"{metrics.get('blocking_fpr', 0.0):.2f}%" if metrics.get("blocking_fpr") is not None else "N/A",
            "num": metrics.get("fp_b", 0),
            "den": (metrics.get("fp_b", 0) + metrics.get("tn_b", 0)),
            "attempted": attempted,
            "evaluable": evaluable,
            "invalid": invalid,
            "inconclusive": inconcl,
        },
    ]
    return {"rows": rows}


def summarize_batch_for_matrix(results: List[Dict[str, Any]], cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Generates 3-state comparative records for Table 5.3 display."""
    df = pd.DataFrame(results)
    records = []
    for c in cases:
        cid = c["case_id"]
        c_runs = df[df["case_id"] == cid] if not df.empty else pd.DataFrame()

        d_runs = c_runs[c_runs["state"] == "Direct-to-App"] if not c_runs.empty else pd.DataFrame()
        d_sum = "Not Executed"
        if not d_runs.empty:
            last = d_runs.iloc[-1]
            d_sum = f"HTTP {last['client_status']} (Effect={last['backend_effect']})"

        det_runs = c_runs[c_runs["state"] == "DetectionOnly"] if not c_runs.empty else pd.DataFrame()
        det_sum = "Not Executed"
        if not det_runs.empty:
            last = det_runs.iloc[-1]
            det_sum = f"HTTP {last['client_status']} (Score={last['anomaly_score'] or 0})"

        blk_runs = c_runs[c_runs["state"] == "Blocking"] if not c_runs.empty else pd.DataFrame()
        blk_sum = "Not Executed"
        v_code = "VALID"
        m_cell = "N/A"
        if not blk_runs.empty:
            last = blk_runs.iloc[-1]
            blk_sum = f"HTTP {last['client_status']} (Score={last['anomaly_score'] or 0})"
            v_code = str(last.get("validity", "VALID"))
            m_cell = str(last.get("metric_cell", "N/A"))

        records.append({
            "case_id": cid,
            "attack_class": c.get("family", "Unknown"),
            "label": c.get("label", "malicious"),
            "direct_summary": d_sum,
            "detection_summary": det_sum,
            "blocking_summary": blk_sum,
            "validity": v_code,
            "verdict": m_cell,
        })
    return records


def show_workflow_diagram() -> None:
    """Prints the comprehensive ASCII & Rich architecture and data workflow diagram."""
    console.print()
    console.print(Panel(
        Text("WAFBENCH END-TO-END DATA WORKFLOW & 3-TIER EVIDENCE ARCHITECTURE", style="bold cyan", justify="center"),
        subtitle="ModSecurity v3 + OWASP CRS v4.0.0 Evaluation Pipeline",
        border_style="cyan",
        box=DEFAULT_BOX,
    ))

    tree = Tree("[bold white]WAFBench 5-Stage Evaluation Lifecycle[/bold white]")

    c_node = tree.add("[bold yellow]Stage 1: Traffic & Attack Dispatch (runner / cli)[/bold yellow]")
    c_node.add("- Ingestion of test case payload from [cyan]corpus/cases/[/cyan]")
    c_node.add("- Generates unique [bold green]X-Request-ID[/bold green] (UUIDv4) for end-to-end tracing")
    c_node.add("- Computes canonical [magenta]SHA-256 request fingerprint[/magenta]")
    c_node.add("- Dispatches HTTP request: [green]:8001 (Direct Baseline)[/green] or [blue]:8080 (WAF Gateway)[/blue]")

    t1_node = tree.add("[bold cyan]Stage 2: Evidence Collection (Client + WAF + Oracle)[/bold cyan]")
    t1_node.add("- Tier 1 (Client HTTP): Records status ([green]200[/green] vs [red]403[/red]), latency ([cyan]ms[/cyan]), response snippet")
    t1_node.add("- Tier 2 (WAF Gateway :8080): Nginx + ModSecurity v3 + OWASP CRS v4.0.0")
    t1_node.add("    * [cyan]Direct-to-App (:8001)[/cyan] | [yellow]DetectionOnly (:8080)[/yellow] | [magenta]Blocking (:8080)[/magenta]")
    t1_node.add("- Tier 3 (Backend Oracle): Queries [green]wb-app-db[/green] sessions, DOM reflection, LFI tokens, [green]wb-mock[/green] /logs")

    t2_node = tree.add("[bold yellow]Stage 3: Correlation Engine (telemetry/worker.py & correlation.py)[/bold yellow]")
    t2_node.add("- Tails ModSecurity serial JSON audit log ([cyan]/var/log/modsec/audit.log[/cyan])")
    t2_node.add("- Joins Client + WAF + Backend Oracle events by [bold green]X-Request-ID[/bold green] (correlation_id)")
    t2_node.add("- Extracts ECS-lite fields, handles timeouts, and flags missing telemetry traces")

    t3_node = tree.add("[bold green]Stage 4: Classification Function (validity_oracle & metric_cell)[/bold green]")
    t3_node.add("- Evaluates Validity Decision Tree ([green]VALID[/green], [yellow]I_UNATTRIBUTED[/yellow], [red]E_CORRELATION[/red], etc.)")
    t3_node.add("- Assigns confusion matrix cell ([cyan]TP_D, FN_D, TP_B, FN_B, FP_D, TN_D, FP_B, TN_B[/cyan])")
    t3_node.add("- Persists normalized records into PostgreSQL [cyan]wb-event-db[/cyan]")

    cor_node = tree.add("[bold magenta]Stage 5: Metrics Computation & Visualization (tui/ & dashboard/)[/bold magenta]")
    cor_node.add("- Queries [green]VALID[/green] records (metric_cell != PENDING_TELEMETRY) from [cyan]normalized_events[/cyan]")
    cor_node.add("- Computes formal KPIs: DR, BR, FPR_D, FPR_B, RPR across 4 OWASP vulnerability classes")
    cor_node.add("- Renders 3-Tier Evidence Inspector and SOC FP/FN Triage in Terminal TUI & Web Dashboard")

    console.print(tree)
    console.print()

    table = Table(title="Table 4.1 - Evidence-First 3-Tier Multi-Source Correlation Architecture", box=DEFAULT_BOX, expand=True)
    table.add_column("Tier", style="bold cyan", no_wrap=True)
    table.add_column("Component", style="yellow", no_wrap=True)
    table.add_column("Observation Point", style="white")
    table.add_column("Why HTTP 403 Alone is Insufficient", style="red")

    table.add_row(
        "Tier 1",
        "Client Response",
        "Status code (200 / 403 / 500), Latency ms",
        "A 403 can be thrown by reverse proxy timeouts, auth errors, or invalid routes without WAF involvement.",
    )
    table.add_row(
        "Tier 2",
        "WAF Audit Log",
        "Rule IDs (942100, 949110), Anomaly Score, Action",
        "Proves ModSecurity actively analyzed the request and issued a disruptive action for that exact X-Request-ID.",
    )
    table.add_row(
        "Tier 3",
        "Backend Oracle",
        "Database sessions table, unescaped reflection, mock logs",
        "Proves whether the payload actually compromised the application state or was neutralized.",
    )
    console.print(table)
    console.print()
