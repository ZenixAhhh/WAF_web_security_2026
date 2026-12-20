"""
View 5: Local Pre-Release WAF QA, Benign HAR Replay & 4-Tier Ablation Workbench.
Adheres strictly to academic ANSI theme rules: zero emojis, zero raw HTML entities,
loopback-only active probes, and passive offline site-report inspection.
"""

from argparse import Namespace
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

import pandas as pd
from rich.align import Align
from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Label, Select, Static, TabbedContent, TabPane

from cli.commands.site_report import analyze as analyze_site_report
from runner.ablation import compute_four_tier_ablation
from runner.benign_replay import replay_benign_capture
from runner.targets.schema import builtin_targets
from tui.db_client import fetch_events_and_config
from tui.renderables import render_ascii_donut_chart
from tui.sanitizers import safe_str
from tui.theme import DEFAULT_BOX


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BENIGN_HAR = REPO_ROOT / "corpus" / "benign_har" / "realistic_dev_browsing.har"


class LocalQAAblationView(Container):
    """
    View 5: Local Pre-Release QA, Benign Traffic Replay & 4-Tier Methodology Ablation.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.active_target_id: str = "lab_express"
        self.last_replay_summary: Optional[Dict[str, Any]] = None
        self.last_site_report: Optional[Dict[str, Any]] = None
        self.last_ablation_rows: List[Dict[str, Any]] = []
        self.ablation_source_label: str = "No measured batch loaded"
        self.donut_counts: Dict[str, int] = {"TP": 0, "FN": 0, "TN": 0, "FP": 0}
        self._is_busy: bool = False

    def compose(self) -> ComposeResult:
        target_ids = list(builtin_targets().keys())
        with Horizontal(id="qa-main-split"):
            with Vertical(id="qa-sidebar"):
                yield Label("PRE-RELEASE LOCAL QA", id="qa-sidebar-title")
                yield Select.from_values(
                    target_ids,
                    value=self.active_target_id,
                    prompt="Target Profile...",
                    allow_blank=False,
                    id="qa-target-select",
                )
                yield Static(self._render_target_card(), id="qa-target-card")
                with Vertical(id="qa-actions"):
                    yield Button("Compute 4-Tier Ablation", id="btn-qa-ablation")
                    yield Button("Replay Benign HAR (20x)", id="btn-qa-replay")
                    yield Button("Passive Site-Report (M4)", id="btn-qa-sitereport")

            with Vertical(id="qa-workspace"):
                with TabbedContent(id="qa-tabs"):
                    with TabPane("4-Tier Ablation & Donut", id="tab-qa-ablation"):
                        with VerticalScroll(classes="evidence-scroll-container"):
                            yield Static(self._render_ablation_panel(), id="qa-ablation-view")
                    with TabPane("Benign HAR Replay (FPR)", id="tab-qa-replay"):
                        with VerticalScroll(classes="evidence-scroll-container"):
                            yield Static(self._render_replay_panel(), id="qa-replay-view")
                    with TabPane("Passive Site-Report (M4)", id="tab-qa-sitereport"):
                        with VerticalScroll(classes="evidence-scroll-container"):
                            yield Static(self._render_sitereport_panel(), id="qa-sitereport-view")

    def on_mount(self) -> None:
        self.refresh_data()

    def refresh_data(self) -> None:
        """Loads latest measured CSV or event-db transactions for 4-tier ablation."""
        records: List[Dict[str, Any]] = []
        results_dir = REPO_ROOT / "runner" / "results"
        csv_candidates = sorted(
            [
                p for p in results_dir.glob("*.csv")
                if not p.name.endswith(("_summary.csv", "_meta.csv", "_comparable.csv"))
                and not p.name.startswith("matrix_")
            ],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ) if results_dir.exists() else []

        for latest in csv_candidates:
            try:
                df = pd.read_csv(latest)
                if {"state", "client_status", "label"}.issubset(set(df.columns)):
                    records = df.where(pd.notnull(df), None).to_dict(orient="records")
                    self.ablation_source_label = f"Measured CSV: {latest.name} ({len(records)} rows)"
                    break
            except Exception:
                records = []

        if not records:
            events, _, source = fetch_events_and_config()
            if events and source == "PostgreSQL event-db":
                records = events
                self.ablation_source_label = f"PostgreSQL event-db ({len(records)} rows)"

        if records:
            self.last_ablation_rows = compute_four_tier_ablation(records)
            self.donut_counts = {
                "TP": sum(1 for r in records if r.get("metric_cell") == "TP_B"),
                "FN": sum(1 for r in records if r.get("metric_cell") in ("FN_B", "FN_B_STAR")),
                "TN": sum(1 for r in records if r.get("metric_cell") == "TN_B"),
                "FP": sum(1 for r in records if r.get("metric_cell") == "FP_B"),
            }
        else:
            self.last_ablation_rows = []
            self.donut_counts = {"TP": 0, "FN": 0, "TN": 0, "FP": 0}

        if self.last_site_report is None and DEFAULT_BENIGN_HAR.is_file():
            try:
                ns = Namespace(
                    har=DEFAULT_BENIGN_HAR,
                    edge=None,
                    waf=None,
                    app=None,
                    host="localhost",
                    environment="lab",
                    client_timing=False,
                )
                self.last_site_report = analyze_site_report(ns)
            except Exception:
                self.last_site_report = None

        self._refresh_widgets()

    def _refresh_widgets(self) -> None:
        try:
            self.query_one("#qa-target-card", Static).update(self._render_target_card())
            self.query_one("#qa-ablation-view", Static).update(self._render_ablation_panel())
            self.query_one("#qa-replay-view", Static).update(self._render_replay_panel())
            self.query_one("#qa-sitereport-view", Static).update(self._render_sitereport_panel())
        except Exception:
            pass

    def _render_target_card(self) -> Panel:
        prof = builtin_targets().get(self.active_target_id, builtin_targets()["lab_express"])
        corpus_dir = prof.resolved_corpus_path()
        count = sum(1 for _ in corpus_dir.rglob("*.json")) if corpus_dir.exists() else 0
        t = Table(box=None, show_header=False, expand=True, padding=(0, 1))
        t.add_column("K", style="bold cyan", width=11)
        t.add_column("V", style="white")
        t.add_row("Target", safe_str(prof.target_id))
        t.add_row("Evidence", safe_str(prof.evidence_mode))
        t.add_row("Direct", safe_str(prof.direct_url))
        t.add_row("Gateway", safe_str(prof.gateway_url))
        t.add_row("C1 Rules", safe_str(prof.c1_profile))
        t.add_row("QA Cases", str(count))
        t.add_row("Scope", "Loopback 127.0.0.1 Only")
        return Panel(t, title="[bold]Active Target Profile[/bold]", box=DEFAULT_BOX)

    def _render_ablation_panel(self) -> Panel:
        header_note = Text(
            f"Source: {self.ablation_source_label} | Strict Loopback 3-Tier Verification vs HTTP-Status-Only",
            style="bold cyan",
        )
        t = Table(
            title="TABLE 5.4 — 4-TIER METHODOLOGY ABLATION (HTTP-403 vs CALIBRATED vs GRAY-BOX vs 3-TIER)",
            box=DEFAULT_BOX,
            expand=True,
        )
        t.add_column("Evidence Tier", style="bold cyan", no_wrap=True)
        t.add_column("Methodology", style="white")
        t.add_column("Evaluable", justify="right")
        t.add_column("DR (%)", justify="right")
        t.add_column("BR / OBR (%)", justify="right", style="bold yellow")
        t.add_column("95% Wilson CI", justify="right", style="dim white")
        t.add_column("FPR_B (%)", justify="right")
        t.add_column("Excluded", justify="right")
        t.add_column("FN_B_STAR", justify="right")
        t.add_column("Inflation vs M3", justify="right", style="bold magenta")

        if not self.last_ablation_rows:
            t.add_row(
                "PENDING",
                "Run `python3 runner/test.py` or load event-db batch to populate empirical ablation",
                "0",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                "0",
                "0",
                "N/A",
            )
            return Panel(Group(header_note, t), title="[bold]4-Tier Methodology Ablation[/bold]", box=DEFAULT_BOX)

        for row in self.last_ablation_rows:
            dr_s = f"{row['detection_rate_pct']:.2f}%" if row["detection_rate_pct"] is not None else "N/A"
            br_s = f"{row['blocking_or_obr_pct']:.2f}%" if row["blocking_or_obr_pct"] is not None else "N/A"
            ci = row.get("blocking_ci_95")
            ci_s = f"[{ci[0]:.1f}, {ci[1]:.1f}]" if isinstance(ci, (list, tuple)) and len(ci) == 2 and ci[0] is not None else "N/A"
            fpr_s = f"{row['fpr_blocking_pct']:.2f}%" if row["fpr_blocking_pct"] is not None else "N/A"
            inf_s = f"{row['br_inflation_vs_m3_pct']:+.2f}%" if row["br_inflation_vs_m3_pct"] is not None else "N/A"
            t.add_row(
                safe_str(row["evidence_tier"]),
                safe_str(row["methodology"]),
                str(row["evaluable_blocking"]),
                dr_s,
                br_s,
                ci_s,
                fpr_s,
                str(row["unattributed_or_unresolved"]),
                str(row["fn_b_star_caught"]),
                inf_s,
            )

        total_donut = sum(self.donut_counts.values())
        if total_donut > 0:
            donut = render_ascii_donut_chart([
                ("TP", self.donut_counts["TP"], "bright_cyan", "*"),
                ("FN", self.donut_counts["FN"], "bright_magenta", "*"),
                ("TN", self.donut_counts["TN"], "bright_green", "*"),
                ("FP", self.donut_counts["FP"], "bright_yellow", "*"),
            ])
            donut_panel = Panel(
                Align.center(donut),
                title="[bold]M3 Verified Blocking Distribution (Isotropic Braille Donut)[/bold]",
                box=DEFAULT_BOX,
            )
            body = Group(header_note, donut_panel, t)
        else:
            body = Group(header_note, t)

        return Panel(body, title="[bold]4-Tier Methodology Ablation & Verified Distribution[/bold]", box=DEFAULT_BOX)

    def _render_replay_panel(self) -> Panel:
        t = Table(title="Realistic Benign HAR Replay False-Positive QA (Loopback Gateway)", box=DEFAULT_BOX, expand=True)
        t.add_column("Metric / Observation", style="bold cyan")
        t.add_column("Measured Value", style="bold white")
        t.add_column("Interpretation", style="dim white")

        if not self.last_replay_summary:
            t.add_row(
                "Status",
                "Ready (Not yet executed in this session)",
                "Press [Replay Benign HAR (20x)] to replay corpus/benign_har/realistic_dev_browsing.har against 127.0.0.1:8080",
            )
            return Panel(t, title="[bold]Benign HAR Replay False-Positive QA[/bold]", box=DEFAULT_BOX)

        s = self.last_replay_summary
        fpr_d = f"{s['detection_fpr_pct']}%" if s["detection_fpr_pct"] is not None else "N/A"
        fpr_b = f"{s['blocking_fpr_pct']}%" if s["blocking_fpr_pct"] is not None else "N/A"
        rules = ", ".join(f"{k} ({v})" for k, v in s["top_triggered_rules"].items()) or "None"
        t.add_row("Evidence Level", safe_str(s["evidence_level"]), "Sanitized HAR replayed locally with UUIDv4 X-Request-ID")
        t.add_row("Capture File", safe_str(s["capture_file"]), f"SHA-256: {s['input_sha256'][:20]}...")
        t.add_row("Replayed / Audit Matched", f"{s['total_replayed']} / {s['evaluable_with_audit']}", "1:1 join against ModSecurity JSON audit telemetry")
        t.add_row("Detection FPR (FPR_D)", f"{fpr_d} (FP_D={s['fp_d']}, TN_D={s['tn_d']})", "Benign requests exceeding CRS anomaly threshold")
        t.add_row("Blocking FPR (FPR_B)", f"{fpr_b} (FP_B={s['fp_b']}, TN_B={s['tn_b']})", "Confirmed disruptive blocks when engine is Enabled")
        t.add_row("Latency p50 / p95 / p99", f"{s['p50_ms']} / {s['p95_ms']} / {s['p99_ms']} ms", "Local gateway round-trip timing")
        t.add_row("Triggered CRS Rule IDs", safe_str(rules), "Candidate rules for surgical C1 parameter exclusion")
        return Panel(t, title="[bold]Benign HAR Replay False-Positive QA[/bold]", box=DEFAULT_BOX)

    def _render_sitereport_panel(self) -> Panel:
        t = Table(title="Passive Website Evidence Intake (M4_MONITORING — Zero Outbound Traffic)", box=DEFAULT_BOX, expand=True)
        t.add_column("Field", style="bold cyan")
        t.add_column("Value", style="bold white")
        t.add_column("Contract Guarantee", style="dim white")

        if not self.last_site_report:
            t.add_row("Status", "No HAR loaded", "Use `./wafbench site-report --har <file> --host <host> --environment production`")
            return Panel(t, title="[bold]Passive Site-Report Observability[/bold]", box=DEFAULT_BOX)

        r = self.last_site_report
        counts = r.get("counts", {})
        t.add_row("Evidence Level", safe_str(r.get("evidence_level", "M4_MONITORING")), "Offline parse only; never contacts external hosts")
        t.add_row("Observed Host / Env", f"{safe_str(r.get('host'))} / {safe_str(r.get('environment'))}", safe_str(r.get("source")))
        t.add_row("HTTP Responses Matched", str(counts.get("http_responses", 0)), f"2xx={counts.get('http_2xx', 0)}, 403={counts.get('http_403', 0)}")
        t.add_row("Latency p50 / p95 / p99", f"{r.get('p50_ms')} / {r.get('p95_ms')} / {r.get('p99_ms')} ms", "Linear percentile interpolation")
        t.add_row("DR / BR / FPR / RPR", "N/A / N/A / N/A / N/A", "Omitted by contract without labeled corpus & backend oracle")
        return Panel(t, title="[bold]Passive Site-Report Observability (M4_MONITORING)[/bold]", box=DEFAULT_BOX)

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "qa-target-select" and event.value != Select.BLANK:
            self.active_target_id = str(event.value)
            self._refresh_widgets()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-qa-ablation":
            self.refresh_data()
            self.notify("Recomputed 4-tier methodology ablation")
        elif bid == "btn-qa-replay" and not self._is_busy:
            self._is_busy = True
            event.button.disabled = True
            self._run_benign_replay_worker()
        elif bid == "btn-qa-sitereport":
            self.refresh_data()
            self.notify("Refreshed passive M4 site-report summary")

    @work(thread=True)
    def _run_benign_replay_worker(self) -> None:
        prof = builtin_targets().get(self.active_target_id, builtin_targets()["lab_express"])
        out_dir = REPO_ROOT / "runner" / "results" / "benign_replay" / f"tui_{uuid.uuid4().hex[:8]}"
        try:
            summary = replay_benign_capture(
                capture_path=DEFAULT_BENIGN_HAR,
                gateway_url=prof.gateway_url,
                host_header=prof.host_header,
                output_dir=out_dir,
                max_requests=50,
            )
            err = None
        except Exception as exc:
            summary = None
            err = str(exc)
        self.app.call_from_thread(self._finish_benign_replay, summary, err)

    def _finish_benign_replay(self, summary: Optional[Dict[str, Any]], err: Optional[str]) -> None:
        self._is_busy = False
        try:
            self.query_one("#btn-qa-replay", Button).disabled = False
        except Exception:
            pass
        if err:
            self.notify(f"Benign replay error: {err}", severity="error")
            return
        self.last_replay_summary = summary
        self._refresh_widgets()
        try:
            self.query_one("#qa-tabs", TabbedContent).active = "tab-qa-replay"
        except Exception:
            pass
        self.notify("Completed local benign HAR replay with SHA256SUMS")
