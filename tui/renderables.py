"""
Shared Rich Components for WAFBench TUI.

Provides reusable presentation components conforming to academic publishing
standards: zero emojis, explicit formulas, deterministic ANSI styles, and
strict anti-slop escaping.
Adheres strictly to document/wafbench_agent_tui_guide.md (Section 3.3).
"""

import os
import sys
import math

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from typing import Any, Dict, List, Tuple
from rich.align import Align
from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from tui.sanitizers import format_rule_list, safe_str
from tui.theme import BADGE_FAIL, BADGE_OK, DEFAULT_BOX

__all__ = [
    "build_lab_header",
    "build_three_state_table",
    "build_three_tier_inspector",
    "build_metrics_summary_panel",
    "render_ascii_donut_chart",
    "render_metric_gauge",
    "render_connected_ascii_chart",
    "render_family_bars",
    "build_run_history_panel",
    "build_family_breakdown_table",
]


def build_lab_header(
    stack_status: Dict[str, Any] | None = None,
    policy_meta: Dict[str, Any] | None = None,
) -> Panel:
    """
    Component 1: Laboratory Readiness & Topology Header (UC-01, UC-03).
    Displays the 7 microservices, active ModSecurity mode (DetectionOnly vs Blocking),
    CRS baseline revision (C0 / C1), Paranoia Level, Inbound Threshold, and transport state.

    Args:
        stack_status: Dict mapping service names (wb- prefix or short name) to booleans/status strings.
        policy_meta: Dict containing mode, revision, paranoia_level, inbound_threshold, and transport.

    Returns:
        rich.panel.Panel: Styled header panel enclosing the readiness and topology metadata.
    """
    if stack_status is None:
        stack_status = {}
    if policy_meta is None:
        policy_meta = {}

    services = [
        "wb-gateway",
        "wb-app",
        "wb-app-db",
        "wb-mock",
        "wb-telemetry",
        "wb-event-db",
        "wb-dashboard",
    ]
    svc_tokens = []
    for svc in services:
        val = stack_status.get(svc)
        if val is None:
            val = stack_status.get(svc.replace("wb-", ""))

        if isinstance(val, bool):
            is_up = val
        elif isinstance(val, str):
            is_up = val.strip().lower() in ("true", "running", "healthy", "up", "online", "ok", "1")
        elif isinstance(val, dict):
            status_str = str(val.get("status", "")).strip().lower()
            is_up = val.get("healthy") is True or status_str in ("running", "healthy", "up", "online", "ok")
        else:
            is_up = bool(val)

        badge = BADGE_OK if is_up else BADGE_FAIL
        svc_tokens.append(f"{badge} {svc}")

    row1_left = " ".join(svc_tokens[:4])
    row1_right = " ".join(svc_tokens[4:])

    mode_raw = safe_str(
        policy_meta.get("mode") or policy_meta.get("waf_mode"),
        "UNKNOWN",
    )
    cleaned_mode = mode_raw
    if cleaned_mode.startswith(r"\["):
        cleaned_mode = cleaned_mode[2:]
    elif cleaned_mode.startswith("["):
        cleaned_mode = cleaned_mode[1:]
    if cleaned_mode.endswith(r"\]"):
        cleaned_mode = cleaned_mode[:-2]
    elif cleaned_mode.endswith("]"):
        cleaned_mode = cleaned_mode[:-1]

    if "detection" in cleaned_mode.lower():
        mode_styled = f"[state.detection]{cleaned_mode}[/state.detection]"
    elif "block" in cleaned_mode.lower():
        mode_styled = f"[state.blocking]{cleaned_mode}[/state.blocking]"
    elif "direct" in cleaned_mode.lower():
        mode_styled = f"[state.direct]{cleaned_mode}[/state.direct]"
    else:
        mode_styled = cleaned_mode

    revision = safe_str(policy_meta.get("revision") or policy_meta.get("crs_revision"), "C0")
    pl = safe_str(policy_meta.get("paranoia_level") or policy_meta.get("pl"), "1")
    thresh = safe_str(policy_meta.get("inbound_threshold") or policy_meta.get("threshold"), "5")
    transport = safe_str(policy_meta.get("transport"), "Local Docker")

    meta_table = Table(box=None, show_header=False, expand=True, padding=(0, 1))
    meta_table.add_row(
        f"[bold]Containers (1-4):[/bold] {row1_left}",
        f"[bold]Revision:[/bold] {revision} (PL{pl} | InThresh={thresh})",
    )
    meta_table.add_row(
        f"[bold]Containers (5-7):[/bold] {row1_right}",
        f"[bold]Active Mode:[/bold] [{mode_styled}] | [bold]Transport:[/bold] {transport}",
    )

    w1 = "╻ ╻ ┏━┓ ┏━╸ ┏┓  ┏━╸ ┏┓╻ ┏━╸ ╻ ╻"
    w2 = "┃╻┃ ┣━┫ ┣╸  ┣┻┓ ┣╸  ┃┗┫ ┃   ┣━┫"
    w3 = "┗┻┛ ╹ ╹ ╹   ┗━┛ ┗━╸ ╹ ╹ ┗━╸ ╹ ╹"
    c1 = "┏━╸ ┏━┓ ┏┓╻ ┏━┓ ┏━┓ ╻   ┏━╸"
    c2 = "┃   ┃ ┃ ┃┗┫ ┗━┓ ┃ ┃ ┃   ┣╸ "
    c3 = "┗━╸ ┗━┛ ╹ ╹ ╺━┛ ┗━┛ ┗━╸ ┗━╸"
    art = (
        f"[bold bright_cyan]{w1}[/]   [bold bright_yellow]{c1}[/]\n"
        f"[bold bright_cyan]{w2}[/]   [bold bright_yellow]{c2}[/]\n"
        f"[bold bright_cyan]{w3}[/]   [bold bright_yellow]{c3}[/]"
    )

    content = Group(
        Align.center(art),
        meta_table,
    )

    return Panel(
        content,
        box=DEFAULT_BOX,
        border_style="header.border",
    )


def build_three_state_table(case_records: List[Dict[str, Any]] | None = None) -> Table:
    """
    Component 2: Three-State Comparative Matrix (UC-04, Table 5.3).
    Displays each test case across Direct-to-App (:8001), DetectionOnly (:8080),
    and Blocking (:8080) with explicit oracle observations and validity/verdict codes.
    """
    table = Table(
        title="Three-State Execution Matrix",
        title_justify="left",
        box=DEFAULT_BOX,
        expand=True,
        show_lines=False,
    )
    table.add_column("Case ID", style="bold white", no_wrap=True)
    table.add_column("Class / Label", no_wrap=True)
    table.add_column("1. Direct Baseline (:8001)", style="state.direct")
    table.add_column("2. DetectionOnly (:8080)", style="state.detection")
    table.add_column("3. Blocking (:8080)", style="state.blocking")
    table.add_column("Validity / Verdict", no_wrap=True)

    for row in (case_records or []):
        table.add_row(
            safe_str(row.get("case_id")),
            f"{safe_str(row.get('attack_class'))} / {safe_str(row.get('label'))}",
            safe_str(row.get("direct_summary"), "Not Executed"),
            safe_str(row.get("detection_summary"), "Not Executed"),
            safe_str(row.get("blocking_summary"), "Not Executed"),
            f"[{safe_str(row.get('validity'), 'N/A')} | {safe_str(row.get('verdict'), 'N/A')}]",
        )
    return table


def build_three_tier_inspector(evidence: Dict[str, Any] | None = None) -> Panel:
    """
    Component 3: Three-Tier Raw Evidence Inspector (UC-06, Table 4.3 & 4.6).

    Displays the correlated evidence for a single X-Request-ID across Client HTTP
    Capture, WAF Audit Telemetry, and Backend Application Oracle side-by-side.

    Args:
        evidence: Dictionary containing correlated three-tier telemetry fields.
                  Tier 1: case_id, run_id, correlation_id, state, method,
                          endpoint, request_sha256, client_status, raw_payload.
                  Tier 2: waf_txn_id, config_revision, matched_rule_ids,
                          inbound_score, inbound_threshold, disruptive_action,
                          interrupt_phase, audit_ref.
                  Tier 3: app_received, oracle_target, oracle_observation,
                          backend_effect, reset_latency_s, validity, verdict,
                          metric_cell.

    Returns:
        Panel: A master Rich Panel containing 3 side-by-side equal Columns.
    """
    if evidence is None:
        evidence = {}

    def _kv_table(pairs: List[tuple[str, str]]) -> Table:
        t = Table(box=None, show_header=False, padding=(0, 1), expand=True)
        t.add_column("Field", style="bold white", no_wrap=True, width=16)
        t.add_column("Value", overflow="fold")
        for k, v in pairs:
            t.add_row(k, v)
        return t

    raw_sha = evidence.get("request_sha256")
    sha_val = f"{safe_str(raw_sha)[:16]}..." if raw_sha else safe_str(None, "N/A")

    tier1 = Panel(
        _kv_table([
            ("Case / Run ID", f"{safe_str(evidence.get('case_id'))} / {safe_str(evidence.get('run_id'))}"),
            ("X-Request-ID", safe_str(evidence.get("correlation_id"))),
            ("State", safe_str(evidence.get("state"))),
            ("Endpoint", f"{safe_str(evidence.get('method'))} {safe_str(evidence.get('endpoint'))}"),
            ("Request SHA256", sha_val),
            ("Client Status", safe_str(evidence.get("client_status"))),
            ("Raw Payload", safe_str(evidence.get("raw_payload"))),
        ]),
        title="[bold]TIER 1: CLIENT HTTP CAPTURE[/bold]",
        box=DEFAULT_BOX,
    )

    matched_rules = evidence.get("matched_rule_ids")
    if isinstance(matched_rules, list):
        matched_rules_str = format_rule_list(matched_rules) if matched_rules else "[]"
    else:
        matched_rules_str = safe_str(matched_rules, "[]")

    tier2_rows = [
        ("WAF Txn ID", safe_str(evidence.get("waf_txn_id"), "None (Uninspected / RelevantOnly)")),
        ("Config Rev", safe_str(evidence.get("config_revision"), "C0")),
        ("Matched Rules", matched_rules_str),
        (
            "Inbound Score",
            f"{safe_str(evidence.get('inbound_score'), '0')} (Threshold: {safe_str(evidence.get('inbound_threshold'), '5')})",
        ),
        ("Disruptive Act", safe_str(evidence.get("disruptive_action"), "None")),
        ("Interrupt Phase", safe_str(evidence.get("interrupt_phase"), "None")),
        ("Audit Ref", safe_str(evidence.get("audit_ref"), "Absent")),
    ]
    if evidence.get("root_rule_id"):
        r_name = safe_str(evidence.get("root_rule_name"), "")
        tier2_rows.append(("Root Rule", f"{safe_str(evidence.get('root_rule_id'))} {r_name}".strip()))
    if evidence.get("waf_matched_variable"):
        tier2_rows.append(("Matched Var", safe_str(evidence.get("waf_matched_variable"))))
    if evidence.get("waf_payload_snippet"):
        tier2_rows.append(("WAF Snippet", safe_str(evidence.get("waf_payload_snippet"))))

    tier2 = Panel(
        _kv_table(tier2_rows),
        title="[bold]TIER 2: WAF AUDIT TELEMETRY[/bold]",
        box=DEFAULT_BOX,
    )

    tier3 = Panel(
        _kv_table([
            ("App Received", safe_str(evidence.get("app_received"))),
            ("Oracle Target", safe_str(evidence.get("oracle_target"))),
            ("Oracle Obs", safe_str(evidence.get("oracle_observation"))),
            ("Backend Effect", safe_str(evidence.get("backend_effect"))),
            ("Reset Gate", f"{safe_str(evidence.get('reset_latency_s'), '0.00')}s (Limit <= 5.0s)"),
            ("Validity Code", safe_str(evidence.get("validity"), "VALID")),
            ("Final Verdict", f"{safe_str(evidence.get('verdict'))} ({safe_str(evidence.get('metric_cell'))})"),
        ]),
        title="[bold]TIER 3: APPLICATION & MOCK ORACLE[/bold]",
        box=DEFAULT_BOX,
    )

    return Panel(
        Columns([tier1, tier2, tier3], expand=True, equal=True),
        title="[bold]THREE-TIER CORRELATED EVIDENCE INSPECTOR[/bold]",
        box=DEFAULT_BOX,
    )


METRIC_FORMULA_MAP: Dict[str, str] = {
    "DR": "TP_D / (TP_D + FN_D)",
    "DETECTION RATE": "TP_D / (TP_D + FN_D)",
    "DETECTION RATE (DR)": "TP_D / (TP_D + FN_D)",
    "BR": "TP_B / (TP_B + FN_B)",
    "BLOCKING RATE": "TP_B / (TP_B + FN_B)",
    "BLOCKING RATE (BR)": "TP_B / (TP_B + FN_B)",
    "FPR_D": "FP_D / (FP_D + TN_D)",
    "DETECTION FPR": "FP_D / (FP_D + TN_D)",
    "DETECTION FPR (FPR_D)": "FP_D / (FP_D + TN_D)",
    "FALSE POSITIVE RATE (DETECTION)": "FP_D / (FP_D + TN_D)",
    "FPR_B": "FP_B / (FP_B + TN_B)",
    "BLOCKING FPR": "FP_B / (FP_B + TN_B)",
    "BLOCKING FPR (FPR_B)": "FP_B / (FP_B + TN_B)",
    "FALSE POSITIVE RATE (BLOCKING)": "FP_B / (FP_B + TN_B)",
    "RPR": "Passed / Evaluable Units",
    "REGRESSION PASS RATE": "Passed / Evaluable Units",
    "REGRESSION PASS RATE (RPR)": "Passed / Evaluable Units",
}


def _canonical_metric_name(name: Any) -> str:
    """Extract canonical metric code (DR, BR, FPR_D, FPR_B, RPR) from given name."""
    raw = str(name).strip().upper() if name else ""
    if "RPR" in raw or "REGRESSION" in raw:
        return "RPR"
    if "FPR_D" in raw or ("FPR" in raw and "DETECTION" in raw):
        return "FPR_D"
    if "FPR_B" in raw or ("FPR" in raw and "BLOCK" in raw):
        return "FPR_B"
    if "FPR" in raw:
        return "FPR_D"
    if "DR" in raw or "DETECTION" in raw:
        return "DR"
    if "BR" in raw or "BLOCK" in raw:
        return "BR"
    return raw


def _resolve_metric_row(
    item: Dict[str, Any],
    metrics: Dict[str, Any],
) -> tuple[str, str, str, Any, Any, Any, Any, Any, Any]:
    """
    Resolves formula, tallies, and rates for a single metric summary row.
    Maps canonical names (DR, BR, FPR_D, FPR_B, RPR) to mathematical formulas and tallies.
    """
    raw_name = item.get("name")
    canonical = _canonical_metric_name(raw_name)

    # 1. Formula mapping
    explicit_formula = item.get("formula")
    if explicit_formula:
        formula = str(explicit_formula)
    else:
        formula = METRIC_FORMULA_MAP.get(canonical, "N/A")

    # 2. Numerator and Denominator mapping
    num = item.get("num")
    den = item.get("den")
    rate_val = item.get("rate")

    if canonical == "DR":
        if num is None:
            num = metrics.get("tp_d", 0)
        if den is None:
            den = metrics.get("tp_d", 0) + metrics.get("fn_d", 0)
        if rate_val is None:
            rate_val = metrics.get("detection_rate")
    elif canonical == "BR":
        if num is None:
            num = metrics.get("tp_b", 0)
        if den is None:
            den = metrics.get("tp_b", 0) + metrics.get("fn_b", 0)
        if rate_val is None:
            rate_val = metrics.get("blocking_rate")
    elif canonical == "FPR_D":
        if num is None:
            num = metrics.get("fp_d", 0)
        if den is None:
            den = metrics.get("fp_d", 0) + metrics.get("tn_d", 0)
        if rate_val is None:
            rate_val = metrics.get("detection_fpr")
    elif canonical == "FPR_B":
        if num is None:
            num = metrics.get("fp_b", 0)
        if den is None:
            den = metrics.get("fp_b", 0) + metrics.get("tn_b", 0)
        if rate_val is None:
            rate_val = metrics.get("blocking_fpr")
    elif canonical == "RPR":
        if num is None:
            num = metrics.get("rpr_passed", metrics.get("pass_c1", metrics.get("rpr_num", 0)))
        if den is None:
            den = metrics.get("rpr_total", metrics.get("total_c0", metrics.get("rpr_den", 0)))
        if rate_val is None:
            rate_val = metrics.get("regression_pass_rate", metrics.get("rpr"))
    else:
        if num is None:
            num = 0
        if den is None:
            den = 0

    # 3. Execution tallies
    attempted = item.get("attempted")
    if attempted is None:
        if canonical == "RPR" and metrics.get("regression_pass_rate") is None and "rpr_attempted" not in metrics:
            attempted = 0
        else:
            attempted = metrics.get("attempted", 0)

    evaluable = item.get("evaluable")
    if evaluable is None:
        evaluable = item.get("valid")
    if evaluable is None:
        if canonical == "RPR" and metrics.get("regression_pass_rate") is None and "rpr_evaluable" not in metrics:
            evaluable = 0
        else:
            evaluable = metrics.get("valid", metrics.get("evaluable", 0))

    invalid = item.get("invalid")
    if invalid is None:
        if canonical == "RPR" and metrics.get("regression_pass_rate") is None and "rpr_invalid" not in metrics:
            invalid = 0
        else:
            invalid = metrics.get("invalid", 0)

    inconclusive = item.get("inconclusive")
    if inconclusive is None:
        if canonical == "RPR" and metrics.get("regression_pass_rate") is None and "rpr_inconclusive" not in metrics:
            inconclusive = 0
        else:
            inconclusive = metrics.get("inconclusive", 0)

    # 4. Rate string formatting
    rate_str = item.get("rate_str")
    if not rate_str:
        if rate_val is not None:
            if isinstance(rate_val, (int, float)):
                rate_str = f"{float(rate_val):.2f}%"
            else:
                rate_str = str(rate_val)
        elif den is not None and int(den) > 0 and num is not None:
            rate_str = f"{(float(num) / float(den)) * 100:.2f}%"
        else:
            rate_str = "Not Evaluated"

    display_name = raw_name if raw_name is not None else canonical

    return (
        display_name,
        formula,
        rate_str,
        num,
        den,
        attempted,
        evaluable,
        invalid,
        inconclusive,
    )


def build_metrics_summary_panel(metrics: Dict[str, Any]) -> Panel:
    """
    Component 4: Quantitative Metrics Footer (Table 5.1 & 5.2).
    Displays the exact empirical formulas with explicit numerators, denominators,
    attempted/evaluable counts, and Invalid / Inconclusive tallies.

    Reads from metrics.get("rows", []), mapping names (DR, BR, FPR_D, FPR_B, RPR)
    to their exact mathematical formula and tallies.
    """
    t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
    t.add_column("Metric", style="bold white")
    t.add_column("Formula")
    t.add_column("Rate (%)", justify="right")
    t.add_column("Numerator / Denominator", justify="right")
    t.add_column("Attempted / Evaluable / Invalid / Inconcl", justify="right")

    raw_rows = metrics.get("rows")
    if raw_rows is None:
        raw_rows = [
            {"name": "DR"},
            {"name": "BR"},
            {"name": "FPR_D"},
            {"name": "FPR_B"},
            {"name": "RPR"},
        ]

    for item in raw_rows:
        (
            name,
            formula,
            rate_str,
            num,
            den,
            attempted,
            evaluable,
            invalid,
            inconclusive,
        ) = _resolve_metric_row(item, metrics)

        t.add_row(
            safe_str(name),
            safe_str(formula),
            safe_str(rate_str, "Not Evaluated"),
            f"{safe_str(num, '0')} / {safe_str(den, '0')}",
            f"{safe_str(attempted, '0')} / {safe_str(evaluable, '0')} / {safe_str(invalid, '0')} / {safe_str(inconclusive, '0')}",
        )
    return Panel(
        t,
        title="[bold]TABLE 5.2 — QUANTITATIVE EMPIRICAL METRICS SUMMARY[/bold]",
        title_align="left",
        box=DEFAULT_BOX,
    )


def render_ascii_donut_chart(
    slices: List[Tuple[str, int, str, str]],
    radius: float = 12.0,
    r_inner: float = 6.8,
    aspect_factor: float = 1.042,
    include_callouts: bool = True,
) -> Text:
    """
    Renders an ultra-smooth, mathematically circular 2D Donut Chart (Pie Chart with hollow core)
    with sector callout pointer lines, identical to high-end web analytics dashboards.
    Uses sub-pixel Unicode Braille dot rasterization (2x4 dots per character cell) with
    empirically calibrated terminal font aspect-ratio correction (aspect_factor=1.042),
    producing a perfectly isotropic 1:1 circular donut ring (tròn xoe) with solid colored sectors,
    rounded inner/outer perimeters, and directional pointer lines annotating each metric slice.
    slices: [(name, count, color, char), ...]
    """
    DOT_MAP = [
        [0x01, 0x08],
        [0x02, 0x10],
        [0x04, 0x20],
        [0x40, 0x80],
    ]
    w_chars = int(math.ceil(2 * (radius + 1.0) / 2))
    h_chars = int(math.ceil(2 * (radius / aspect_factor + 1.0) / 4))

    total_dots_x = w_chars * 2
    total_dots_y = h_chars * 4

    cx = (total_dots_x - 1) / 2.0
    cy = (total_dots_y - 1) / 2.0

    total = sum(s[1] for s in slices)

    tp = sum(s[1] for s in slices if "TP" in s[0] or "Blocked" in s[0])
    tn = sum(s[1] for s in slices if "TN" in s[0] or "Clean" in s[0])
    fp = sum(s[1] for s in slices if "FP" in s[0] or "False" in s[0])
    fn = sum(s[1] for s in slices if "FN" in s[0] or "Missed" in s[0])

    # Clockwise sectors starting from 12 o'clock matching reference dashboard layout:
    # 1. TP (Blue/Cyan): Right sector (12 to ~4 o'clock)
    # 2. FN (Magenta/Purple): Bottom sector (~4 to ~6 o'clock)
    # 3. TN (Teal/Green): Left sector (~6 to ~10 o'clock)
    # 4. FP (Gold/Yellow): Top-Left sector (~10 to 12 o'clock)
    donut_slices = [
        ("TP", tp, "bright_cyan"),
        ("FN", fn, "bright_magenta"),
        ("TN", tn, "bright_green"),
        ("FP", fp, "bright_yellow"),
    ]

    thresholds: List[Tuple[float, str]] = []
    if total > 0:
        cum = 0.0
        for name, val, color in donut_slices:
            if val > 0:
                cum += (val / total) * 2 * math.pi
                thresholds.append((cum, color))
    else:
        thresholds.append((2 * math.pi, "dim"))

    grid = [[(0, None) for _ in range(w_chars)] for _ in range(h_chars)]

    for cy_char in range(h_chars):
        for cx_char in range(w_chars):
            cell_val = 0
            color_counts: Dict[str, int] = {}
            for dy in range(4):
                for dx in range(2):
                    dot_x = cx_char * 2 + dx
                    dot_y = cy_char * 4 + dy

                    px = dot_x - cx
                    py = (dot_y - cy) * aspect_factor
                    dist = math.hypot(px, py)

                    if r_inner <= dist <= radius:
                        cell_val |= DOT_MAP[dy][dx]
                        # Clockwise angle starting from 12 o'clock (top)
                        angle = math.atan2(px, -py)
                        if angle < 0:
                            angle += 2 * math.pi
                        chosen_color = thresholds[0][1]
                        for th, col in thresholds:
                            if angle <= th + 1e-5:
                                chosen_color = col
                                break
                        color_counts[chosen_color] = color_counts.get(chosen_color, 0) + 1
            dom_color = max(color_counts.items(), key=lambda kv: kv[1])[0] if color_counts else None
            grid[cy_char][cx_char] = (cell_val, dom_color)

    donut_lines: List[str] = []
    for row in grid:
        line_str = ""
        for val, col in row:
            if val > 0 and col:
                line_str += f"[{col}]{chr(0x2800 + val)}[/]"
            else:
                line_str += " "
        donut_lines.append(line_str)

    while donut_lines and not Text.from_markup(donut_lines[0]).plain.strip():
        donut_lines.pop(0)
    while donut_lines and not Text.from_markup(donut_lines[-1]).plain.strip():
        donut_lines.pop()

    if not include_callouts:
        return Text.from_markup("\n".join(donut_lines))

    pct_tp = (tp / total * 100.0) if total > 0 else 0.0
    pct_tn = (tn / total * 100.0) if total > 0 else 0.0
    pct_fp = (fp / total * 100.0) if total > 0 else 0.0
    pct_fn = (fn / total * 100.0) if total > 0 else 0.0

    left_side = [
        f" [bright_yellow]False Alarms (FP):[/]         ",
        f" [bold white]{fp:>2}[/] [dim]({pct_fp:>4.1f}%)[/] ────────┐       ",
        f"                    └───[bright_yellow]────[/]",
        f" [bright_green]Clean Benign (TN):[/]         ",
        f" [bold white]{tn:>2}[/] [dim]({pct_tn:>4.1f}%)[/] ──────────────[bright_green]─[/]",
        f"                            ",
        f"                            ",
    ]

    right_side = [
        f"",
        f"",
        f"[bright_cyan]─[/]─────┐ [bright_cyan]Blocked Attacks (TP):[/]",
        f"      └── [bold white]{tp}[/] [dim]({pct_tp:.1f}%)[/]",
        f"[bright_magenta]─[/]─────┐ [bright_magenta]Missed Attacks (FN):[/]",
        f"      └── [bold white]{fn}[/] [dim]({pct_fn:.1f}%)[/]",
        f"",
    ]

    combined = []
    num_rows = max(len(donut_lines), len(left_side), len(right_side))
    for i in range(num_rows):
        l = left_side[i] if i < len(left_side) else " " * 28
        d = donut_lines[i] if i < len(donut_lines) else " " * w_chars
        r = right_side[i] if i < len(right_side) else ""
        combined.append(f"{l}{d}{r}")

    return Text.from_markup("\n".join(combined))


def render_metric_gauge(label: str, val: float, color: str, width: int = 16) -> str:
    """Renders a single horizontal visual metric gauge with percentage label."""
    clamped = max(0.0, min(100.0, float(val)))
    filled = int(clamped / 100.0 * width)
    bar = "█" * filled + "░" * (width - filled)
    return f"[bold]{label:16}[/bold] [{color}]{bar}[/] [bold {color}]{clamped:5.1f}%[/]"


def render_connected_ascii_chart(
    series_dict: Dict[str, List[float]],
    height: int = 7,
    width: int = 54,
) -> Text:
    """
    Renders pure ASCII/Unicode connected line chart for dynamic cumulative time series:
    DR(t), BR(t), FPR(t) with percentage Y-axis ticks, timeline X-axis, and legend.
    At t=1, renders the initial baseline point cleanly without blank error states.
    """
    colors = {"DR": "bright_cyan", "BR": "bright_yellow", "FPR": "bright_red"}
    symbols = {"DR": "━", "BR": "═", "FPR": "─"}

    y_lines = []
    for r in range(height):
        val = 100.0 - (r / (height - 1)) * 100.0
        y_lines.append(f"{val:5.1f}% │")

    grid = [[(" ", None) for _ in range(width)] for _ in range(height)]
    max_t = max(len(v) for v in series_dict.values()) if series_dict else 0

    if max_t == 0:
        return Text("No telemetry points recorded yet. Send live probes to plot timeline.", style="dim")

    if max_t == 1:
        for name, values in series_dict.items():
            color = colors.get(name, "white")
            val = values[0]
            clamped = max(0.0, min(100.0, float(val)))
            y = int((1.0 - clamped / 100.0) * (height - 1))
            grid[y][8] = ("●", color)

        out = []
        for r in range(height):
            row_str = ""
            for ch, col in grid[r]:
                row_str += f"[{col}]{ch}[/]" if col else " "
            out.append(f"{y_lines[r]} {row_str}")
        out.append("       └" + "─" * width)
        out.append("       t=1 (Initial Baseline — Dispatch more probes or Batch Run to extend curve)")
        legend = "   ".join([f"[{colors.get(k, 'white')}]● {k}(t)[/]" for k in series_dict.keys()])
        out.append(f"  Metrics: {legend}")
        return Text.from_markup("\n".join(out))

    for name, values in series_dict.items():
        color = colors.get(name, "white")
        sym = symbols.get(name, "━")
        n = len(values)

        pts = []
        for i, val in enumerate(values):
            x = int((i / (n - 1)) * (width - 1)) if n > 1 else 0
            clamped = max(0.0, min(100.0, float(val)))
            y = int((1.0 - clamped / 100.0) * (height - 1))
            pts.append((x, y))

        for i in range(len(pts) - 1):
            x1, y1 = pts[i]
            x2, y2 = pts[i + 1]
            dx = x2 - x1
            dy = y2 - y1
            steps = max(abs(dx), abs(dy), 1)
            for s in range(steps + 1):
                cur_x = int(x1 + s * dx / steps)
                cur_y = int(y1 + s * dy / steps)
                if 0 <= cur_x < width and 0 <= cur_y < height:
                    grid[cur_y][cur_x] = (sym, color)

        for x, y in pts:
            grid[y][x] = ("●", color)

    out = []
    for r in range(height):
        row_str = ""
        for ch, col in grid[r]:
            if col:
                row_str += f"[{col}]{ch}[/]"
            else:
                row_str += " "
        out.append(f"{y_lines[r]} {row_str}")

    out.append("       └" + "─" * width)
    out.append(f"       t=1" + " " * (width - 12) + f"t={max_t}")
    legend = "   ".join([f"[{colors.get(k, 'white')}]●─ {k}(t)[/]" for k in series_dict.keys()])
    out.append(f"  Cumulative Curves: {legend}")
    return Text.from_markup("\n".join(out))


def render_family_bars(stats: Dict[str, Tuple[int, int]]) -> Table:
    """Renders horizontal Unicode progress bars for defense rate across attack families."""
    t = Table(box=None, show_header=False, expand=True, padding=(0, 1))
    t.add_column("Family", style="bold white", width=18)
    t.add_column("Bar", width=22)
    t.add_column("Stat", style="dim", width=18)

    for fam, (hit, total) in stats.items():
        pct = (hit / total * 100.0) if total > 0 else 0.0
        bar_len = int(pct / 100.0 * 16)
        bar = "█" * bar_len + "░" * (16 - bar_len)
        color = "bright_cyan" if pct >= 80 else ("bright_yellow" if pct >= 50 else "bright_red")
        t.add_row(safe_str(fam), f"[{color}]{bar}[/]", f"{pct:5.1f}% ({hit}/{total})")
    return t


def build_run_history_panel(history_records: List[Dict[str, Any]] | None = None) -> Panel:
    """
    Component 5: Empirical Run History & Live Telemetry Graphs.
    Displays 2D circular Donut/Pie Chart with security verdict distribution,
    performance gauges (DR, BR, FPR), family defense breakdown bars,
    dynamic cumulative curves (Section 2), and chronological execution log.
    """
    if not history_records:
        empty_t = Table(box=DEFAULT_BOX, expand=True)
        empty_t.add_column("Telemetry Status", style="dim")
        empty_t.add_row("No past execution records found. Send live probes or execute a batch run to populate historical telemetry curves and graphs.")
        return Panel(
            empty_t,
            title="[bold]HISTORICAL RUN TELEMETRY & EMPIRICAL GRAPHS[/bold]",
            title_align="left",
            box=DEFAULT_BOX,
        )

    # 1. Compute cumulative metrics & tallies
    dr_series: List[float] = []
    br_series: List[float] = []
    fpr_series: List[float] = []

    tp_d = 0
    fn_d = 0
    tp_b = 0
    fn_b = 0
    fp_b = 0
    tn_b = 0

    family_stats: Dict[str, Tuple[int, int]] = {}

    for i, r in enumerate(history_records):
        label = str(r.get("label", "malicious")).lower()
        is_mal = "mal" in label or "att" in label
        score = int(r.get("score", 0) or 0)
        status = int(r.get("status_code", 200) or 200)
        fam = str(r.get("family", "Unknown"))

        if is_mal:
            if score >= 5:
                tp_d += 1
            else:
                fn_d += 1
            if status == 403:
                tp_b += 1
            else:
                fn_b += 1
            cur_hit, cur_tot = family_stats.get(fam, (0, 0))
            family_stats[fam] = (cur_hit + (1 if status == 403 or score >= 5 else 0), cur_tot + 1)
        else:
            if status == 403:
                fp_b += 1
            else:
                tn_b += 1
            cur_hit, cur_tot = family_stats.get(fam, (0, 0))
            family_stats[fam] = (cur_hit + (1 if status != 403 else 0), cur_tot + 1)

        dr_val = (tp_d / (tp_d + fn_d) * 100.0) if (tp_d + fn_d) > 0 else 100.0
        br_val = (tp_b / (tp_b + fn_b) * 100.0) if (tp_b + fn_b) > 0 else 100.0
        fpr_val = (fp_b / (fp_b + tn_b) * 100.0) if (fp_b + tn_b) > 0 else 0.0

        dr_series.append(round(dr_val, 2))
        br_series.append(round(br_val, 2))
        fpr_series.append(round(fpr_val, 2))

    cur_dr = dr_series[-1] if dr_series else 100.0
    cur_br = br_series[-1] if br_series else 100.0
    cur_fpr = fpr_series[-1] if fpr_series else 0.0
    total_runs = len(history_records)

    # 2. Donut Chart with Callout Pointer Lines (matching reference dashboard)
    donut_slices = [
        ("Blocked Attacks (TP)", tp_b, "bright_cyan", "█"),
        ("Clean Benign (TN)", tn_b, "bright_green", "▓"),
        ("False Alarms (FP)", fp_b, "bright_yellow", "▒"),
        ("Missed Attacks (FN)", fn_b, "bright_red", "░"),
    ]
    donut_chart = render_ascii_donut_chart(donut_slices, radius=12.0, r_inner=6.8, aspect_factor=1.042, include_callouts=True)

    # 3. Top Layout: Donut Chart with Callouts + Centered Gauges
    top_grid = Table.grid(expand=True)
    top_grid.add_row(donut_chart)

    gauges_t = Table(box=None, show_header=False, expand=True, padding=(0, 2))
    gauges_t.add_column("DR", justify="center")
    gauges_t.add_column("BR", justify="center")
    gauges_t.add_column("FPR", justify="center")

    gauges_t.add_row(
        render_metric_gauge("DR (Detection)", cur_dr, "bright_cyan", width=14),
        render_metric_gauge("BR (Blocking)", cur_br, "bright_yellow", width=14),
        render_metric_gauge("FPR (False Alarm)", cur_fpr, "bright_red", width=14),
    )

    top_grid.add_row(Text.from_markup(""))
    top_grid.add_row(gauges_t)
    top_grid.add_row(
        Text.from_markup(
            f"\n[dim]────────────────────────────────────────────────────────────────────────────────────────────\n"
            f"Total Executed: {total_runs} run(s)  •  Dataset Progress: Step t = 1..{total_runs}[/dim]"
        )
    )

    donut_panel = Panel(
        top_grid,
        title="[bold]SECURITY VERDICT DISTRIBUTION (DASHBOARD DONUT CHART)[/bold]",
        box=DEFAULT_BOX,
    )

    # 4. Family bars
    bars_table = render_family_bars(family_stats)
    family_panel = Panel(
        bars_table,
        title="[bold]Defense Rate Breakdown by Attack Family[/bold]",
        box=DEFAULT_BOX,
    )

    # 5. Timeline curve chart
    curve_text = render_connected_ascii_chart(
        {"DR": dr_series, "BR": br_series, "FPR": fpr_series},
        height=7,
        width=54,
    )
    curve_panel = Panel(
        curve_text,
        title="[bold]Dynamic Cumulative Benchmark Curves (Section 2)[/bold]",
        box=DEFAULT_BOX,
    )

    # 6. Recent runs table (last 8)
    recent_runs = history_records[-8:]
    history_table = Table(box=DEFAULT_BOX, expand=True, title="Recent Run Execution Log (Last 8)", show_lines=False)
    history_table.add_column("#", style="bold white", width=4)
    history_table.add_column("Time", style="dim", width=8)
    history_table.add_column("Case ID", style="bold cyan", width=14)
    history_table.add_column("State", width=14)
    history_table.add_column("HTTP", width=10)
    history_table.add_column("Score", width=8)
    history_table.add_column("Verdict", width=14)

    for r in recent_runs:
        idx = str(r.get("index", ""))
        tm = str(r.get("time", ""))
        cid = str(r.get("case_id", ""))
        st = str(r.get("state", "Blocking"))
        status = str(r.get("status_code", "200"))
        sc = f"{r.get('score', 0)}/5"
        verdict = str(r.get("verdict", ""))

        status_styled = f"[state.blocking]{status}[/]" if status == "403" else f"[state.direct]{status}[/]"
        history_table.add_row(
            safe_str(idx),
            safe_str(tm),
            safe_str(cid),
            safe_str(st),
            status_styled,
            safe_str(sc),
            safe_str(verdict),
        )

    content = Group(
        donut_panel,
        family_panel,
        curve_panel,
        history_table,
    )

    return Panel(
        content,
        title="[bold]HISTORICAL EXECUTION RUNS & EMPIRICAL TELEMETRY GRAPHS[/bold]",
        title_align="left",
        box=DEFAULT_BOX,
    )


def build_family_breakdown_table(family_rows: List[Dict[str, Any]] | None = None) -> Panel:
    """
    Component 6: Per-Attack-Family Metrics Distribution (SQLi, XSS, Path Traversal, SSRF).
    Displays DR, BR, FPR_D, and FPR_B computed strictly over VALID contract records.
    """
    t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
    t.add_column("Vulnerability Family", style="bold cyan")
    t.add_column("Valid Probes", justify="right")
    t.add_column("Detection Rate (DR)", justify="right", style="green")
    t.add_column("Blocking Rate (BR)", justify="right", style="bold green")
    t.add_column("Detection FPR (FPR_D)", justify="right", style="yellow")
    t.add_column("Blocking FPR (FPR_B)", justify="right", style="red")

    for row in (family_rows or []):
        t.add_row(
            safe_str(row.get("family")),
            safe_str(row.get("tested"), "0"),
            safe_str(row.get("dr"), "N/A"),
            safe_str(row.get("br"), "N/A"),
            safe_str(row.get("fpr_d"), "N/A"),
            safe_str(row.get("fpr_b"), "N/A"),
        )

    return Panel(
        t,
        title="[bold]PER-ATTACK FAMILY DISTRIBUTION (SQLi / XSS / Path Traversal / SSRF)[/bold]",
        title_align="left",
        box=DEFAULT_BOX,
    )


def test_three_tier_inspector() -> None:
    """Verification test suite for Component 3: build_three_tier_inspector."""
    from rich.console import Console
    from tui.theme import WAFBENCH_THEME

    console = Console(theme=WAFBENCH_THEME, width=120)

    # 1. SQLi malicious case blocked in State 3
    sqli_evidence = {
        "case_id": "SQLI-001",
        "run_id": "RUN-20261104-01",
        "correlation_id": "550e8400-e29b-41d4-a716-446655440000",
        "state": "State 3 (Blocking)",
        "method": "POST",
        "endpoint": "/api/v1/login",
        "request_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "client_status": "403 Forbidden",
        "raw_payload": "admin'-- ",
        "waf_txn_id": "TXN-9876543210",
        "config_revision": "C0",
        "matched_rule_ids": ["942100", "949110"],
        "inbound_score": 10,
        "inbound_threshold": 5,
        "disruptive_action": "deny (403)",
        "interrupt_phase": "Phase 2 (Request Body)",
        "audit_ref": "audit-20261104-001.log",
        "app_received": "Prevented (Phase 2 Interrupt)",
        "oracle_target": "db:users",
        "oracle_observation": "No query executed",
        "backend_effect": "None",
        "reset_latency_s": 0.04,
        "validity": "VALID",
        "verdict": "PASS: TP_B",
        "metric_cell": "TP",
    }
    p1 = build_three_tier_inspector(sqli_evidence)
    assert isinstance(p1, Panel)
    console.print(p1)

    # 2. XSS malicious case with raw HTML payload
    xss_evidence = {
        "case_id": "XSS-001",
        "run_id": "RUN-20261104-01",
        "correlation_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "state": "State 2 (DetectionOnly)",
        "method": "GET",
        "endpoint": "/search?q=<script>alert(1)</script>",
        "request_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
        "client_status": "200 OK",
        "raw_payload": "<script>alert(1)</script>",
        "waf_txn_id": "TXN-1234567890",
        "config_revision": "C0",
        "matched_rule_ids": ["941100"],
        "inbound_score": 5,
        "inbound_threshold": 5,
        "disruptive_action": "None (DetectionOnly)",
        "interrupt_phase": "None",
        "audit_ref": "audit-20261104-002.log",
        "app_received": "Received (200 OK)",
        "oracle_target": "dom:reflected",
        "oracle_observation": "Payload reflected in body",
        "backend_effect": "XSS Execution",
        "reset_latency_s": 0.02,
        "validity": "VALID",
        "verdict": "PASS: TP_D",
        "metric_cell": "TP",
    }
    p2 = build_three_tier_inspector(xss_evidence)
    assert isinstance(p2, Panel)
    console.print(p2)

    # 3. Benign traffic with single quotes and special characters
    benign_evidence = {
        "case_id": "BENIGN-001",
        "run_id": "RUN-20261104-01",
        "correlation_id": "c3d4e5f6-a7b8-9012-cdef-1234567890ab",
        "state": "State 1 (Direct-to-App)",
        "method": "GET",
        "endpoint": "/profile?name=o'brien",
        "request_sha256": "1234567890abcdef",
        "client_status": "200 OK",
        "raw_payload": "o'brien",
        "waf_txn_id": None,
        "config_revision": "C0",
        "matched_rule_ids": [],
        "inbound_score": 0,
        "inbound_threshold": 5,
        "disruptive_action": None,
        "interrupt_phase": None,
        "audit_ref": None,
        "app_received": "Received (200 OK)",
        "oracle_target": "db:users",
        "oracle_observation": "Profile loaded",
        "backend_effect": "Profile retrieved",
        "reset_latency_s": 0.01,
        "validity": "VALID",
        "verdict": "PASS: TN_D",
        "metric_cell": "TN",
    }
    p3 = build_three_tier_inspector(benign_evidence)
    assert isinstance(p3, Panel)
    console.print(p3)

    # 4. Empty evidence dict (verifying domain fallbacks)
    p4 = build_three_tier_inspector({})
    assert isinstance(p4, Panel)
    console.print(p4)

    # 5. None argument
    p5 = build_three_tier_inspector(None)
    assert isinstance(p5, Panel)

    # 6. Rejection of forbidden placeholder slop
    slop_pattern_a = chr(60) + "content>&" + chr(60) + "content" + chr(62)
    slop_evidence = {
        "case_id": "SLOP-001",
        "raw_payload": slop_pattern_a,
    }
    try:
        build_three_tier_inspector(slop_evidence)
        raise AssertionError("build_three_tier_inspector failed to reject slop pattern")
    except ValueError as exc:
        assert "Forbidden placeholder pattern detected" in str(exc)

    slop_pattern_b = "[" + "TBD]"
    slop_evidence_tbd = {
        "case_id": "SLOP-002",
        "backend_effect": slop_pattern_b,
    }
    try:
        build_three_tier_inspector(slop_evidence_tbd)
        raise AssertionError("build_three_tier_inspector failed to reject slop pattern")
    except ValueError as exc:
        assert "Forbidden placeholder pattern detected" in str(exc)

    print("[OK] build_three_tier_inspector test suite passed successfully.")


def test_build_lab_header() -> None:
    """Verification test suite for Component 1: build_lab_header."""
    import io
    import re
    from rich.console import Console
    from tui.theme import WAFBENCH_THEME

    out = io.StringIO()
    console = Console(file=out, theme=WAFBENCH_THEME, width=120)

    # 1. All 7 services healthy in DetectionOnly mode
    stack_all_up = {
        "wb-gateway": True,
        "wb-app": True,
        "wb-app-db": True,
        "wb-mock": True,
        "wb-telemetry": True,
        "wb-event-db": True,
        "wb-dashboard": True,
    }
    meta_c0 = {
        "mode": "DetectionOnly",
        "revision": "C0",
        "paranoia_level": "1",
        "inbound_threshold": "5",
        "transport": "Local Docker",
    }
    p1 = build_lab_header(stack_all_up, meta_c0)
    assert isinstance(p1, Panel)
    console.print(p1)
    text1 = out.getvalue()
    for svc in ["wb-gateway", "wb-app", "wb-app-db", "wb-mock", "wb-telemetry", "wb-event-db", "wb-dashboard"]:
        assert svc in text1, f"Service {svc} missing from header output"
    assert "[OK]" in text1
    assert "[FAIL]" not in text1
    assert "Revision: C0 (PL1 | InThresh=5)" in text1
    assert "DetectionOnly" in text1

    # 2. Mixed container statuses with strings & short names in Blocking mode
    out.seek(0)
    out.truncate(0)
    stack_mixed = {
        "gateway": "running",
        "wb-app": "healthy",
        "wb-app-db": "exited",
        "mock": False,
        "wb-telemetry": "down",
        "wb-event-db": True,
        "dashboard": "stopped",
    }
    meta_c1 = {
        "mode": "Blocking",
        "revision": "C1",
        "paranoia_level": "2",
        "inbound_threshold": "3",
        "transport": "OpenSSH Headless Tunnel",
    }
    p2 = build_lab_header(stack_mixed, meta_c1)
    assert isinstance(p2, Panel)
    console.print(p2)
    text2 = out.getvalue()
    for svc in ["wb-gateway", "wb-app", "wb-app-db", "wb-mock", "wb-telemetry", "wb-event-db", "wb-dashboard"]:
        assert svc in text2, f"Service {svc} missing from header output"
    assert "[OK]" in text2
    assert "[FAIL]" in text2
    assert "Revision: C1 (PL2 | InThresh=3)" in text2
    assert "OpenSSH" in text2 and "Tunnel" in text2

    # 3. None/empty parameters (verifying graceful fallbacks)
    p3 = build_lab_header(None, None)
    assert isinstance(p3, Panel)
    console.print(p3)

    # 4. Zero emoji audit on rendered header output
    emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
    assert not emoji_re.search(text1), "Emoji found in header rendering!"
    assert not emoji_re.search(text2), "Emoji found in header rendering!"

    print("[OK] build_lab_header test suite passed successfully.")


def test_build_metrics_summary_panel() -> None:
    """Verification test suite for Component 4: build_metrics_summary_panel."""
    import io
    import re
    from rich.console import Console
    from runner.report import calculate_metrics
    from tui.theme import WAFBENCH_THEME

    out = io.StringIO()
    console = Console(file=out, theme=WAFBENCH_THEME, width=120)

    # 1. Verification of mock rows mapping names (DR, BR, FPR_D, FPR_B, RPR) to formulas & tallies
    mock_metrics = {
        "rows": [
            {"name": "DR"},
            {"name": "BR"},
            {"name": "FPR_D"},
            {"name": "FPR_B"},
            {"name": "RPR"},
        ],
        "attempted": 96,
        "valid": 90,
        "invalid": 2,
        "inconclusive": 4,
        "tp_d": 12,
        "fn_d": 4,
        "tp_b": 14,
        "fn_b": 2,
        "fp_d": 1,
        "tn_d": 15,
        "fp_b": 2,
        "tn_b": 14,
        "detection_rate": 75.0,
        "blocking_rate": 87.5,
        "detection_fpr": 6.25,
        "blocking_fpr": 12.5,
    }
    p1 = build_metrics_summary_panel(mock_metrics)
    assert isinstance(p1, Panel)
    assert p1.title == "[bold]TABLE 5.2 — QUANTITATIVE EMPIRICAL METRICS SUMMARY[/bold]"
    t1 = p1.renderable
    assert isinstance(t1, Table)
    headers = [col.header for col in t1.columns]
    assert headers == [
        "Metric",
        "Formula",
        "Rate (%)",
        "Numerator / Denominator",
        "Attempted / Evaluable / Invalid / Inconcl",
    ]
    assert t1.columns[0]._cells == ["DR", "BR", "FPR_D", "FPR_B", "RPR"]
    assert t1.columns[1]._cells == [
        "TP_D / (TP_D + FN_D)",
        "TP_B / (TP_B + FN_B)",
        "FP_D / (FP_D + TN_D)",
        "FP_B / (FP_B + TN_B)",
        "Passed / Evaluable Units",
    ]
    assert t1.columns[2]._cells == ["75.00%", "87.50%", "6.25%", "12.50%", "Not Evaluated"]
    assert t1.columns[3]._cells == ["12 / 16", "14 / 16", "1 / 16", "2 / 16", "0 / 0"]
    assert t1.columns[4]._cells == [
        "96 / 90 / 2 / 4",
        "96 / 90 / 2 / 4",
        "96 / 90 / 2 / 4",
        "96 / 90 / 2 / 4",
        "0 / 0 / 0 / 0",
    ]

    # 2. Verification with real metrics structure directly from runner/report.py calculate_metrics()
    mock_results = [
        {"case_id": "SQLI-001", "state": "DetectionOnly", "validity": "VALID", "metric_cell": "TP_D"},
        {"case_id": "SQLI-002", "state": "DetectionOnly", "validity": "VALID", "metric_cell": "FN_D"},
        {"case_id": "BENIGN-001", "state": "DetectionOnly", "validity": "VALID", "metric_cell": "TN_D"},
        {"case_id": "BENIGN-002", "state": "DetectionOnly", "validity": "VALID", "metric_cell": "FP_D"},
        {"case_id": "SQLI-001", "state": "Blocking", "validity": "VALID", "metric_cell": "TP_B"},
        {"case_id": "SQLI-002", "state": "Blocking", "validity": "VALID", "metric_cell": "FN_B"},
        {"case_id": "BENIGN-001", "state": "Blocking", "validity": "VALID", "metric_cell": "TN_B"},
        {"case_id": "BENIGN-002", "state": "Blocking", "validity": "VALID", "metric_cell": "FP_B"},
        {"case_id": "ERR-001", "state": "Blocking", "validity": "E_HEALTH", "metric_cell": "INVALID"},
        {"case_id": "INC-001", "state": "Blocking", "validity": "I_UNSTABLE", "metric_cell": "INCONCLUSIVE"},
    ]
    real_metrics = calculate_metrics(mock_results)
    assert "rows" not in real_metrics
    p2 = build_metrics_summary_panel(real_metrics)
    assert isinstance(p2, Panel)
    t2 = p2.renderable
    assert t2.columns[0]._cells == ["DR", "BR", "FPR_D", "FPR_B", "RPR"]
    assert t2.columns[1]._cells == [
        "TP_D / (TP_D + FN_D)",
        "TP_B / (TP_B + FN_B)",
        "FP_D / (FP_D + TN_D)",
        "FP_B / (FP_B + TN_B)",
        "Passed / Evaluable Units",
    ]
    assert t2.columns[2]._cells == ["50.00%", "50.00%", "50.00%", "50.00%", "Not Evaluated"]
    assert t2.columns[3]._cells == ["1 / 2", "1 / 2", "1 / 2", "1 / 2", "0 / 0"]
    assert t2.columns[4]._cells == [
        "10 / 8 / 1 / 1",
        "10 / 8 / 1 / 1",
        "10 / 8 / 1 / 1",
        "10 / 8 / 1 / 1",
        "0 / 0 / 0 / 0",
    ]

    # 3. Verification of empty metrics {} and empty rows {"rows": []}
    p_empty = build_metrics_summary_panel({})
    assert isinstance(p_empty, Panel)
    assert p_empty.renderable.columns[2]._cells == ["Not Evaluated"] * 5

    p_explicit_empty = build_metrics_summary_panel({"rows": []})
    assert isinstance(p_explicit_empty, Panel)
    assert len(p_explicit_empty.renderable.columns[0]._cells) == 0

    # 4. Zero emoji audit on rendered panel
    console.print(p1)
    console.print(p2)
    rendered_text = out.getvalue()
    emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
    assert not emoji_re.search(rendered_text), "Emoji found in metrics summary rendering!"

    print("[OK] build_metrics_summary_panel test suite passed successfully.")


if __name__ == "__main__":
    test_build_lab_header()
    test_build_metrics_summary_panel()
    test_three_tier_inspector()
