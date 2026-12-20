"""
WAFBench Posting-Inspired Interactive API Studio & 3-Tier Evidence Workbench.

Inspired by Darren Burns' posting (https://github.com/darrenburns/posting),
this module implements a modern, keyboard-centric terminal HTTP client
specifically engineered for WAF empirical benchmarking and forensic analysis.

Strictly adheres to document/wafbench_agent_tui_guide.md and AGENTS.md:
- Catppuccin Mocha / GitHub Dark high-contrast ANSI palette
- Zero Unicode emojis, zero angle-bracket placeholders, robust markup escaping
- Live asynchronous request dispatching via Textual worker threads
"""

import csv
import json
import os
import sys
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
RUNNER_DIR = os.path.join(REPO_ROOT, "runner")
if RUNNER_DIR not in sys.path:
    sys.path.insert(0, RUNNER_DIR)

import requests
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    Input,
    Label,
    OptionList,
    Select,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)
from textual.widgets.option_list import Option

import manager
from manager import RequestManager, find_waf_evidence, seen_by_app, set_waf_mode
from oracle.sqli_oracle import check_sqli_backend_effect
from runner.oracle.base import get_oracle_adapter
from runner.targets.schema import builtin_targets, ensure_local_target_url, load_target_profile
from tui.db_client import (
    compute_family_breakdown,
    compute_metrics_summary,
    fetch_events_and_config,
)
from tui.renderables import (
    build_family_breakdown_table,
    build_metrics_summary_panel,
    build_run_history_panel,
    build_three_state_table,
    build_three_tier_inspector,
)
from tui.sanitizers import format_rule_list, safe_str
from tui.theme import (
    DEFAULT_BOX,
)

DIRECT_URL = os.getenv("DIRECT_APP_URL", "http://127.0.0.1:8001")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
CASES_DIR = os.path.join(REPO_ROOT, "corpus", "cases")
STATES = ["Blocking", "DetectionOnly", "Direct-to-App"]


def _load_all_cases(cases_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    """Loads all corpus cases from the specified target directory."""
    target_dir = cases_dir or CASES_DIR
    cases = []
    if not os.path.exists(target_dir):
        return []
    for root, _, files in os.walk(target_dir):
        for f in files:
            if f.endswith(".json"):
                path = os.path.join(root, f)
                try:
                    with open(path, "r", encoding="utf-8") as fp:
                        cases.append(json.load(fp))
                except Exception:
                    pass
    return sorted(cases, key=lambda x: x.get("case_id", ""))


def _get_case_by_id(case_id: str, pool: Optional[List[Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
    for c in (pool if pool is not None else _load_all_cases()):
        if c.get("case_id", "").lower() == case_id.lower():
            return c
    return None


def _evaluate_oracle(case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
    """Dispatches ground truth evaluation directly to family-specific oracle."""
    from oracle.xss_lfi_ssrf_oracle import (
        check_xss_reflection,
        check_lfi_file_disclosure,
        check_ssrf_mock_access,
        xss_probe_for,
    )
    fam = case.get("family", "")
    if fam == "SQL Injection":
        try:
            body_dict = json.loads(case.get("body") or "{}")
            submitted_user = body_dict.get("username", "")
            submitted_password = body_dict.get("password", "")
        except Exception:
            submitted_user = ""
            submitted_password = ""
        return check_sqli_backend_effect(submitted_user, submitted_password)
    elif fam == "Reflected XSS":
        probe = xss_probe_for(case)
        return check_xss_reflection(client_res, probe)
    elif fam == "Path Traversal":
        return check_lfi_file_disclosure(client_res)
    elif fam == "SSRF":
        return check_ssrf_mock_access(correlation_id)
    return {"backend_effect": None, "observation": f"No oracle implemented for {fam}"}



class PostingStudioView(Container):
    """
    Posting-Inspired Full-Featured API Client & Forensic Studio for WAFBench.
    Features:
    - Sidebar: Filterable request collections (32 cases) with method badges
    - Request Pane: URL bar with Method, Target Port, and [Send Probe] button
    - Response Pane: Posting-style status bar + 3-Tier evidence tabs
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.active_target_id: str = "lab_express"
        self.all_cases: List[Dict[str, Any]] = _load_all_cases()
        self.filtered_cases: List[Dict[str, Any]] = list(self.all_cases)
        self.selected_case: Dict[str, Any] = self.all_cases[0] if self.all_cases else {}
        self.active_state: str = "Blocking"
        self.is_probe_running: bool = False
        self.last_evidence: Dict[str, Any] = self._make_default_evidence(self.selected_case, "Blocking")
        self.current_mode: str = "DetectionOnly"
        self.case_option_map: Dict[int, str] = {}
        self.last_burst_data: Optional[Dict[str, Any]] = None
        self.history_file: str = os.path.join(REPO_ROOT, "runner", "results", "tui_observations_v2.json")
        self.run_history: List[Dict[str, Any]] = self._load_run_history()

    def _load_run_history(self) -> List[Dict[str, Any]]:
        """Loads historical execution records from disk if present."""
        try:
            if os.path.exists(self.history_file):
                with open(self.history_file, "r", encoding="utf-8") as f:
                    return json.load(f)
        except Exception:
            pass
        return []

    def _save_run_history(self) -> None:
        """Persists the recent run history (up to last 100 runs) to disk."""
        try:
            os.makedirs(os.path.dirname(self.history_file), exist_ok=True)
            with open(self.history_file, "w", encoding="utf-8") as f:
                json.dump(self.run_history[-100:], f, indent=2)
        except Exception:
            pass

    def _record_run_evidence(self, ev: Dict[str, Any]) -> None:
        """Records an executed probe or test case into persistent history."""
        status_raw = str(ev.get("client_status", "200"))
        status_code = None
        for token in status_raw.split():
            if token.isdigit():
                status_code = int(token)
                break
        rec = {
            "index": len(self.run_history) + 1,
            "time": time.strftime("%H:%M:%S"),
            "case_id": ev.get("case_id", "N/A"),
            "family": ev.get("oracle_target", "Unknown"),
            "label": ev.get("label", "unknown"),
            "state": ev.get("state", self.active_state),
            "status_code": status_code,
            "score": ev.get("inbound_score", 0),
            "backend_effect": ev.get("backend_effect"),
            "verdict": ev.get("verdict", "N/A"),
        }
        self.run_history.append(rec)
        self._save_run_history()

    def _render_history_view(self) -> Panel:
        """Renders the historical run telemetry and dynamic cumulative curves."""
        return build_run_history_panel(self.run_history)

    def _make_default_evidence(self, case: Dict[str, Any], state: str) -> Dict[str, Any]:
        """A selection is not a measurement."""
        return {"case_id": case.get("case_id"), "state": state, "method": case.get("method"),
                "endpoint": case.get("endpoint"), "raw_payload": case.get("body") or case.get("endpoint"),
                "client_status": "Not executed", "validity": "UNMEASURED", "verdict": "N/A",
                "metric_cell": None, "inbound_score": None, "correlation_id": None}

    def compose(self) -> ComposeResult:
        with Horizontal(id="main-split"):
            # ------------------------------------------------------------------
            # Left Sidebar (Collections Tree & Quick Controls)
            # ------------------------------------------------------------------
            with Vertical(id="sidebar"):
                with Horizontal(id="sidebar-header-box"):
                    yield Label("COLLECTIONS", id="sidebar-title")
                    yield Label(f"{len(self.all_cases)} cases", id="sidebar-count-badge")

                yield Select.from_values(
                    list(builtin_targets().keys()),
                    value=self.active_target_id,
                    prompt="Target...",
                    allow_blank=False,
                    id="target-select",
                )
                yield Input(placeholder="Filter requests (e.g. sqli, xss)...", id="sidebar-filter")
                yield OptionList(id="cases-list")

                with Vertical(id="sidebar-actions"):
                    yield Button("Mode: DetectionOnly", id="btn-toggle-mode")
                    yield Button("Fast DB Reset", id="btn-fast-reset")
                    yield Button("Burst Wave (50x)", id="btn-run-burst")
                    yield Button("Load latest batch", id="btn-run-batch")
                    yield Button(f"Export CSV ({len(self.all_cases)})", id="btn-export-csv")

            # ------------------------------------------------------------------
            # Right Workspace (Request Pane + Response Evidence Pane)
            # ------------------------------------------------------------------
            with Vertical(id="workspace"):
                # 1. Posting URL Bar
                with Horizontal(id="url-bar-container"):
                    method_str = self.selected_case.get("method", "POST")
                    yield Label(Text(f"[{method_str}]"), id="method-badge", classes=f"method-{method_str.lower()}")
                    yield Select.from_values(
                        STATES,
                        value=self.active_state,
                        prompt="Select...",
                        allow_blank=True,
                        id="state-select",
                    )
                    target_endpoint = self.selected_case.get("endpoint", "/api/login")
                    init_url = f"{GATEWAY_URL}{target_endpoint}"
                    yield Input(value=init_url, id="url-input")
                    yield Button("Send Probe >", id="send-button")
                    yield Button("Burst Wave >", id="burst-button")

                # 2. Upper Split: Request Configuration Tabs
                with Container(id="request-pane"):
                    with TabbedContent(id="request-tabs"):
                        with TabPane("Body / Payload", id="tab-req-body"):
                            yield TextArea(
                                self._format_body(self.selected_case),
                                language="json",
                                read_only=False,
                                id="request-body-text",
                            )
                        with TabPane("Headers", id="tab-req-headers"):
                            yield Static(self._render_headers_view(), id="request-headers-view")
                        with TabPane("Parameters", id="tab-req-params"):
                            yield Static(self._render_params_view(), id="request-params-view")
                        with TabPane("Attack Profile", id="tab-req-profile"):
                            yield Static(self._render_profile_view(), id="request-profile-view")

                # 3. Lower Split: Response Status Bar & 3-Tier Evidence Pane
                with Horizontal(id="response-status-bar"):
                    yield Label("READY", id="resp-status-badge", classes="status-badge status-200")
                    yield Label("Time: -- ms", id="resp-latency-badge", classes="metric-pill")
                    yield Label("Action: None", id="resp-action-badge", classes="metric-pill")
                    yield Label("Score: 0 / 5", id="resp-score-badge", classes="metric-pill")
                    yield Label("Verdict: --", id="resp-verdict-badge", classes="verdict-pill")

                with Container(id="response-pane"):
                    with TabbedContent(id="response-tabs"):
                        with TabPane("3-Tier Inspector", id="tab-resp-3tier"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    build_three_tier_inspector(self.last_evidence),
                                    id="resp-3tier-view",
                                )
                        with TabPane("Tier 1: Client", id="tab-resp-tier1"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_tier1_view(),
                                    id="resp-tier1-view",
                                )
                        with TabPane("Tier 2: WAF", id="tab-resp-tier2"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_tier2_view(),
                                    id="resp-tier2-view",
                                )
                        with TabPane("Tier 3: Oracle", id="tab-resp-tier3"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_tier3_view(),
                                    id="resp-tier3-view",
                                )
                        with TabPane("3-State Compare", id="tab-resp-compare"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_compare_view(),
                                    id="resp-compare-view",
                                )
                        with TabPane("3-State Matrix", id="tab-resp-matrix"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_matrix_view(),
                                    id="resp-matrix-view",
                                )
                        with TabPane("Metrics Summary", id="tab-resp-metrics"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_metrics_view(),
                                    id="resp-metrics-view",
                                )
                        with TabPane("C1 Exclusions", id="tab-resp-exclusions"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_exclusions_view(),
                                    id="resp-exclusions-view",
                                )
                        with TabPane("Burst Flood", id="tab-resp-burst"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_burst_view(),
                                    id="resp-burst-view",
                                )
                        with TabPane("Run History & Graphs", id="tab-resp-history"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_history_view(),
                                    id="resp-history-view",
                                )

    def on_mount(self) -> None:
        """Populates the collections list on startup."""
        self._populate_sidebar()
        self._update_response_badges(self.last_evidence)
        try:
            self.query_one("#cases-list", OptionList).focus()
        except Exception:
            pass

    def _populate_sidebar(self, filter_text: str = "") -> None:
        """Populates OptionList grouped by attack family."""
        ol = self.query_one("#cases-list", OptionList)
        ol.clear_options()
        self.case_option_map.clear()

        query = filter_text.strip().lower()
        grouped: Dict[str, List[Dict[str, Any]]] = {}

        for c in self.all_cases:
            fam = c.get("family", "Unknown")
            cid = c.get("case_id", "")
            lbl = c.get("label", "")
            if query and (query not in cid.lower() and query not in fam.lower() and query not in lbl.lower()):
                continue
            grouped.setdefault(fam, []).append(c)

        opt_idx = 0
        for fam, items in grouped.items():
            # Add section header
            ol.add_option(Option(Text(f"--- {fam.upper()} ({len(items)}) ---", style="bold cyan"), disabled=True))
            opt_idx += 1

            for c in items:
                cid = c.get("case_id", "")
                meth = c.get("method", "GET").upper()
                lbl = c.get("label", "malicious")
                is_mal = lbl == "malicious"
                meth_style = "bold yellow" if meth == "POST" else "bold green"
                tag_style = "red" if is_mal else "green"

                line = Text()
                line.append(f"[{meth:4}] ", style=meth_style)
                line.append(f"{cid:12} ", style="bold white")
                line.append(f"[{lbl[:3].upper()}]", style=tag_style)

                ol.add_option(Option(line))
                self.case_option_map[opt_idx] = cid
                opt_idx += 1

    def on_input_changed(self, event: Input.Changed) -> None:
        """Handles real-time search filtering in the sidebar."""
        if event.input.id == "sidebar-filter":
            self._populate_sidebar(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Submitting search moves focus immediately to cases list."""
        if event.input.id == "sidebar-filter":
            try:
                self.query_one("#cases-list", OptionList).focus()
            except Exception:
                pass

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        """Updates request and response views as user navigates cases."""
        cid = self.case_option_map.get(event.option_index)
        if cid:
            case = _get_case_by_id(cid, self.all_cases)
            if case:
                self.selected_case = case
                self._update_request_view(case)

    def on_select_changed(self, event: Select.Changed) -> None:
        """Handles switching target profile or WAF state."""
        if event.select.id == "state-select" and event.value != Select.BLANK:
            self.active_state = str(event.value)
            self._sync_url_input()
        elif event.select.id == "target-select" and event.value != Select.BLANK:
            new_tid = str(event.value)
            if new_tid != self.active_target_id:
                self.active_target_id = new_tid
                prof = load_target_profile(new_tid)
                self.all_cases = _load_all_cases(str(prof.resolved_corpus_path()))
                self.filtered_cases = list(self.all_cases)
                try:
                    self.query_one("#sidebar-count-badge", Label).update(f"{len(self.all_cases)} cases")
                except Exception:
                    pass
                self._populate_sidebar()
                if self.all_cases:
                    self.selected_case = self.all_cases[0]
                    self._update_request_view(self.selected_case)

    def _sync_url_input(self) -> None:
        """Syncs the URL input with the active target profile and state."""
        prof = load_target_profile(self.active_target_id)
        direct = prof.direct_url or DIRECT_URL
        base = direct if self.active_state == "Direct-to-App" else prof.gateway_url
        endpoint = self.selected_case.get("endpoint", "/health")
        try:
            url_inp = self.query_one("#url-input", Input)
            url_inp.value = f"{base}{endpoint}"
        except Exception:
            pass

    def _format_body(self, case: Dict[str, Any]) -> str:
        raw = case.get("body")
        if not raw:
            return "/* No HTTP Body (GET Request) */"
        try:
            parsed = json.loads(raw)
            return json.dumps(parsed, indent=2)
        except Exception:
            return str(raw)

    def _update_request_view(self, case: Dict[str, Any]) -> None:
        """Refreshes all request tabs and URL bar when a new case is chosen."""
        meth = case.get("method", "POST").upper()

        try:
            badge = self.query_one("#method-badge", Label)
            badge.update(Text(f"[{meth}]"))
            badge.remove_class("method-post", "method-get")
            badge.add_class(f"method-{meth.lower()}")
        except Exception:
            pass

        self._sync_url_input()

        # Update Body tab
        try:
            body_area = self.query_one("#request-body-text", TextArea)
            body_area.text = self._format_body(case)
        except Exception:
            pass

        # Update Headers, Params, Profile
        try:
            self.query_one("#request-headers-view", Static).update(self._render_headers_view())
            self.query_one("#request-params-view", Static).update(self._render_params_view())
            self.query_one("#request-profile-view", Static).update(self._render_profile_view())
        except Exception:
            pass

        # Update Evidence view
        self.last_evidence = self._make_default_evidence(case, self.active_state)
        self._update_response_badges(self.last_evidence)
        self._refresh_response_tabs()

    def _render_headers_view(self) -> Table:
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Header Field", style="bold cyan", width=24)
        t.add_column("Configured Value", style="white")
        cid = self.selected_case.get("case_id", "N/A")
        t.add_row("X-Request-ID", f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, cid)}")
        t.add_row("Content-Type", "application/json" if self.selected_case.get("method") == "POST" else "text/html")
        t.add_row("Host", "gateway:8080" if self.active_state != "Direct-to-App" else "app:8001")
        t.add_row("User-Agent", "WAFBench-Posting-Client/1.0 (Headless Replay Harness)")
        t.add_row("Accept", "*/*")
        return t

    def _render_params_view(self) -> Table:
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Query / Body Key", style="bold cyan", width=24)
        t.add_column("Parameter Value", style="white")
        body_raw = self.selected_case.get("body")
        if body_raw:
            try:
                data = json.loads(body_raw)
                for k, v in data.items():
                    t.add_row(safe_str(k), safe_str(str(v)))
            except Exception:
                t.add_row("raw_body", safe_str(body_raw))
        else:
            ep = self.selected_case.get("endpoint", "")
            if "?" in ep:
                qs = ep.split("?", 1)[1]
                for pair in qs.split("&"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        t.add_row(safe_str(k), safe_str(v))
            else:
                t.add_row("Status", "No query parameters defined.")
        return t

    def _render_profile_view(self) -> Table:
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Attribute", style="bold cyan", width=24)
        t.add_column("Profile Specification", style="white")
        c = self.selected_case
        t.add_row("Case Identifier", safe_str(c.get("case_id")))
        t.add_row("Attack Family", safe_str(c.get("family")))
        t.add_row("Ground-Truth Label", safe_str(c.get("label")))
        t.add_row("Endpoint", safe_str(c.get("endpoint")))
        t.add_row("HTTP Method", safe_str(c.get("method")))
        t.add_row("Target Oracle", safe_str(c.get("family")))
        t.add_row("Paired Contrast", safe_str(c.get("paired_with", "N/A")))
        return t

    def _update_response_badges(self, ev: Dict[str, Any]) -> None:
        """Updates the Posting response status bar capsules."""
        st_code = safe_str(ev.get("client_status", "200"))
        is_403 = "403" in st_code
        try:
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update(st_code.upper())
            s_badge.remove_class("status-403", "status-200", "status-waiting")
            s_badge.add_class("status-403" if is_403 else "status-200")

            lat = safe_str(ev.get("reset_latency_s", "N/A"))
            self.query_one("#resp-latency-badge", Label).update(f"Reset: {lat}s")
            act = safe_str(ev.get("disruptive_action", "N/A"))
            self.query_one("#resp-action-badge", Label).update(f"Action: {act}")
            score = safe_str(ev.get("inbound_score", "N/A"))
            self.query_one("#resp-score-badge", Label).update(f"Score: {score}/5")
            verdict = safe_str(ev.get("verdict", "N/A"))
            self.query_one("#resp-verdict-badge", Label).update(f"Verdict: {verdict}")
        except Exception:
            pass

    def _refresh_response_tabs(self) -> None:
        """Refreshes all response tabs with current evidence."""
        try:
            self.query_one("#resp-3tier-view", Static).update(build_three_tier_inspector(self.last_evidence))
            self.query_one("#resp-tier1-view", Static).update(self._render_tier1_view())
            self.query_one("#resp-tier2-view", Static).update(self._render_tier2_view())
            self.query_one("#resp-tier3-view", Static).update(self._render_tier3_view())
            self.query_one("#resp-compare-view", Static).update(self._render_compare_view())
            self.query_one("#resp-matrix-view", Static).update(self._render_matrix_view())
            self.query_one("#resp-metrics-view", Static).update(self._render_metrics_view())
            self.query_one("#resp-exclusions-view", Static).update(self._render_exclusions_view())
            self.query_one("#resp-burst-view", Static).update(self._render_burst_view())
            self.query_one("#resp-history-view", Static).update(self._render_history_view())
        except Exception:
            pass

    def _render_tier1_view(self) -> Panel:
        ev = self.last_evidence
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Tier 1 Field", style="bold cyan", width=26)
        t.add_column("Captured HTTP Telemetry", style="white")
        t.add_row("Case / Run ID", f"{safe_str(ev.get('case_id'))} / {safe_str(ev.get('run_id'))}")
        t.add_row("X-Request-ID", safe_str(ev.get("correlation_id")))
        t.add_row("Evaluation State", safe_str(ev.get("state")))
        t.add_row("HTTP Endpoint", f"{safe_str(ev.get('method'))} {safe_str(ev.get('endpoint'))}")
        t.add_row("Request SHA256", safe_str(ev.get("request_sha256")))
        t.add_row("Client Status", safe_str(ev.get("client_status")))
        t.add_row("Raw Payload", safe_str(ev.get("raw_payload")))
        return Panel(t, title="[bold]TIER 1: CLIENT HTTP CAPTURE[/bold]", box=DEFAULT_BOX)

    def _render_tier2_view(self) -> Panel:
        ev = self.last_evidence
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Tier 2 Field", style="bold cyan", width=26)
        t.add_column("WAF ModSecurity Telemetry", style="white")
        t.add_row("WAF Transaction ID", safe_str(ev.get("waf_txn_id")))
        t.add_row("CRS Revision", safe_str(ev.get("config_revision")))
        t.add_row("Matched Rules", safe_str(ev.get("matched_rule_ids")))
        t.add_row("Inbound Score", f"{safe_str(ev.get('inbound_score'))} (Threshold: 5)")
        t.add_row("Disruptive Action", safe_str(ev.get("disruptive_action")))
        t.add_row("Interrupt Phase", safe_str(ev.get("interrupt_phase")))
        t.add_row("Audit Log Reference", safe_str(ev.get("audit_ref")))
        return Panel(t, title="[bold]TIER 2: WAF AUDIT TELEMETRY[/bold]", box=DEFAULT_BOX)

    def _render_tier3_view(self) -> Panel:
        ev = self.last_evidence
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Tier 3 Field", style="bold cyan", width=26)
        t.add_column("Application & Mock Oracle", style="white")
        t.add_row("App Received", safe_str(ev.get("app_received")))
        t.add_row("Oracle Target", safe_str(ev.get("oracle_target")))
        t.add_row("Oracle Observation", safe_str(ev.get("oracle_observation")))
        t.add_row("Backend Effect", safe_str(ev.get("backend_effect")))
        t.add_row("Reset Gate Latency", f"{safe_str(ev.get('reset_latency_s'))}s (Limit <= 5.0s)")
        t.add_row("Validity Code", safe_str(ev.get("validity")))
        t.add_row("Final Verdict", safe_str(ev.get("verdict")))
        return Panel(t, title="[bold]TIER 3: APPLICATION & MOCK ORACLE[/bold]", box=DEFAULT_BOX)

    def _measured_matrix(self):
        from tui.views.matrix import OverviewMatrixView
        events, _, source = fetch_events_and_config()
        if not events or source != "PostgreSQL event-db":
            return []
        return OverviewMatrixView._build_matrix_records(events)

    def _render_compare_view(self) -> Table:
        cid = self.selected_case.get("case_id")
        return build_three_state_table([r for r in self._measured_matrix()
                                        if r["case_id"].split(" #")[0] == cid])

    def _render_matrix_view(self) -> Table:
        return build_three_state_table(self._measured_matrix())

    def _render_metrics_view(self) -> Group:
        events, metrics_cfg, _ = fetch_events_and_config(limit=1000)
        summary_data = compute_metrics_summary(events, metrics_cfg)
        family_rows = compute_family_breakdown(events)
        return Group(
            build_metrics_summary_panel(summary_data),
            build_family_breakdown_table(family_rows),
        )

    def _render_exclusions_view(self) -> Table:
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Case ID", style="bold cyan", width=16)
        t.add_column("Payload Token", style="white", width=22)
        t.add_column("C0 Baseline Result", style="bold red")
        t.add_column("C1 Tuned Result", style="bold green")
        t.add_column("Resolution Mechanism", style="dim white")

        t.add_row("No paired run", "", "N/A", "N/A", "Compare verified batch exports")
        return t

    # --------------------------------------------------------------------------
    # Live Action Handlers
    # --------------------------------------------------------------------------
    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "send-button":
            self.action_send_probe()
        elif bid in ("burst-button", "btn-run-burst"):
            self.action_run_burst()
        elif bid == "btn-run-batch":
            self.action_run_batch()
        elif bid == "btn-export-csv":
            self.export_csv_results()
        elif bid == "btn-toggle-mode":
            self.action_toggle_mode()
        elif bid == "btn-fast-reset":
            self.action_fast_reset()
        elif bid == "btn-run-replay":
            self.action_run_compare()

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        """When switching response tabs, focus its scroll container for keyboard navigation."""
        try:
            scroll = event.pane.query_one(VerticalScroll)
            scroll.focus()
        except Exception:
            pass

    def export_csv_results(self) -> str:
        """Export raw records of the latest measured batch, never sample records."""
        events, _, source = fetch_events_and_config()
        if not events or source != "PostgreSQL event-db":
            self.notify("No measured batch available", severity="warning")
            return ""
        results_dir = os.path.join(REPO_ROOT, "runner", "results")
        os.makedirs(results_dir, exist_ok=True)
        path = os.path.join(results_dir, f"observed_{uuid.uuid4().hex}.csv")
        fields = ["batch_id", "run_id", "case_id", "state", "repetition", "correlation_id",
                  "client_status", "latency_ms", "disruptive_action", "backend_effect", "raw_log_ref",
                  "validity", "verdict", "metric_cell"]
        with open(path, "x", newline="", encoding="utf-8") as fp:
            writer = csv.DictWriter(fp, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(events)
        self.notify(f"Exported {len(events)} events to {os.path.basename(path)}")
        return path

    def action_send_probe(self) -> None:
        """Dispatches live asynchronous probe to active target."""
        if self.is_probe_running:
            return
        self.is_probe_running = True
        btn = self.query_one("#send-button", Button)
        btn.label = "Sending..."
        btn.disabled = True
        self.query_one("#resp-status-badge", Label).update("DISPATCHING")
        self.query_one("#resp-status-badge", Label).remove_class("status-200", "status-403")
        self.query_one("#resp-status-badge", Label).add_class("status-waiting")

        prof = load_target_profile(self.active_target_id)
        fallback_base = (prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url
        live_url = f"{fallback_base}{self.selected_case.get('endpoint', '/health')}"
        try:
            typed_url = self.query_one("#url-input", Input).value.strip()
            if typed_url:
                live_url = typed_url
        except Exception:
            pass

        live_case = dict(self.selected_case)
        try:
            body_text = self.query_one("#request-body-text", TextArea).text
            if body_text and not body_text.strip().startswith("/* No HTTP Body"):
                live_case["body"] = body_text
            elif live_case.get("method", "GET").upper() == "GET":
                live_case["body"] = ""
        except Exception:
            pass

        self._dispatch_probe_worker(live_url, live_case, self.active_state, self.active_target_id)

    @work(thread=True)
    def _dispatch_probe_worker(
        self,
        full_or_base_url: str,
        case: Dict[str, Any],
        state: str,
        target_id: str = "lab_express",
    ) -> None:
        cid = case.get("case_id", "QA-PROBE")
        correlation_id = str(uuid.uuid4())
        is_waf = state != "Direct-to-App"
        prof = load_target_profile(target_id)
        adapter = get_oracle_adapter(prof)

        try:
            ensure_local_target_url(full_or_base_url)
            parsed = urlsplit(full_or_base_url.strip())
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            endpoint = parsed.path or case.get("endpoint", "/")
            if parsed.query:
                endpoint = f"{endpoint}?{parsed.query}"
            case = dict(case, endpoint=endpoint)
        except ValueError as scope_err:
            ev = self._make_default_evidence(case, state)
            ev.update(
                validity="E_SCOPE",
                verdict="INVALID",
                oracle_observation=str(scope_err),
            )
            self.app.call_from_thread(self._finish_probe_dispatch, ev)
            return

        reset_lat = 0.0
        if prof.evidence_mode == "M3_WHITEBOX":
            t0 = time.monotonic()
            direct_for_reset = prof.direct_url or DIRECT_URL
            try:
                if prof.target_id == "lab_express":
                    r = requests.post(
                        f"{direct_for_reset}/health/reset",
                        headers=manager.reset_headers(),
                        timeout=5.0,
                        allow_redirects=False,
                    )
                    reset_lat = round(time.monotonic() - t0, 3)
                    if r.status_code != 200 or r.json().get("success") is not True or reset_lat > 5:
                        raise ValueError("Fixture was not verified")
                else:
                    ok_rst, rst_reason = adapter.reset_and_verify(direct_for_reset)
                    reset_lat = round(time.monotonic() - t0, 3)
                    if not ok_rst:
                        raise ValueError(rst_reason or "Target fixture reset failed")
            except Exception as rst_err:
                ev = self._make_default_evidence(case, state)
                ev.update(validity="E_FIXTURE", verdict="INVALID", oracle_observation=str(rst_err))
                self.app.call_from_thread(self._finish_probe_dispatch, ev)
                return

        # 2. Dispatch HTTP Request
        req_mgr = RequestManager()
        try:
            client_res = req_mgr.send_request(base_url, case, correlation_id, host_header=prof.host_header)
        except Exception as req_err:
            client_res = {"success": False, "status_code": None, "latency_ms": None, "error": str(req_err)}

        # 3. Query WAF Evidence
        waf_data = {"found": False, "matched_rule_ids": [], "anomaly_score": 0, "waf_http_code": None}
        if is_waf:
            waf_data = find_waf_evidence(correlation_id, timeout=2.5)

        # 4. Backend Oracle
        try:
            if prof.target_id == "lab_express":
                oracle_res = _evaluate_oracle(case, client_res, correlation_id)
            else:
                oracle_res = adapter.evaluate(case, client_res, correlation_id)
        except Exception:
            oracle_res = {"backend_effect": None, "observation": "Oracle failed"}

        backend_effect = oracle_res.get("backend_effect")
        status_code = client_res.get("status_code")
        latency_ms = client_res.get("latency_ms")
        label = case.get("label", "unknown")
        # Single probes have no paired baseline. Keep them out of benchmark metrics.
        validity_code = "I_UNPAIRED" if client_res.get("success") else "E_HEALTH"
        metric_cell = None

        new_ev = {
            "case_id": cid,
            "run_id": f"ID-{correlation_id[:8]}",
            "correlation_id": correlation_id,
            "state": state,
            "method": case.get("method", "POST"),
            "endpoint": case.get("endpoint", "/api/login"),
            "request_sha256": client_res.get("request_sha256", "N/A"),
            "client_status": f"{status_code} ({latency_ms} ms)",
            "raw_payload": case.get("body") or case.get("endpoint", ""),
            "waf_txn_id": waf_data.get("waf_txn_id"),
            "label": label,
            "config_revision": "Unverified",
            "matched_rule_ids": format_rule_list(waf_data.get("matched_rule_ids")),
            "inbound_score": waf_data.get("anomaly_score"),
            "disruptive_action": waf_data.get("disruptive_action"),
            "interrupt_phase": waf_data.get("interrupt_phase"),
            "audit_ref": waf_data.get("raw_log_ref"),
            "app_received": "Observed" if seen_by_app(correlation_id, timeout=1.0) else "Unknown",
            "oracle_target": case.get("family", "Unknown"),
            "oracle_observation": oracle_res.get("observation"),
            "backend_effect": backend_effect,
            "reset_latency_s": str(reset_lat),
            "validity": validity_code,
            "verdict": "INCONCLUSIVE" if validity_code.startswith("I_") else "INVALID",
            "metric_cell": metric_cell,
        }

        self.app.call_from_thread(self._finish_probe_dispatch, new_ev)

    def _finish_probe_dispatch(self, ev: Dict[str, Any]) -> None:
        """Callback on main UI thread once probe worker completes."""
        self.is_probe_running = False
        btn = self.query_one("#send-button", Button)
        btn.label = "Send Probe >"
        btn.disabled = False

        self.last_evidence = ev
        if ev.get("correlation_id"):
            self._record_run_evidence(ev)
        self._update_response_badges(ev)
        self._refresh_response_tabs()

    def action_toggle_mode(self) -> None:
        """Toggles ModSecurity between DetectionOnly and Blocking."""
        new_mode = "Blocking" if self.current_mode == "DetectionOnly" else "DetectionOnly"
        self._toggle_mode_worker(new_mode)

    @work(thread=True)
    def _toggle_mode_worker(self, target_mode: str) -> None:
        engine_val = "On" if target_mode == "Blocking" else "DetectionOnly"
        ok, msg = set_waf_mode(engine_val)
        self.app.call_from_thread(self._finish_mode_toggle, target_mode, ok, msg)

    def _finish_mode_toggle(self, new_mode: str, ok: bool, msg: str) -> None:
        if ok:
            self.current_mode = new_mode
            btn = self.query_one("#btn-toggle-mode", Button)
            btn.label = f"Mode: {new_mode}"

    def action_fast_reset(self) -> None:
        """Triggers fast database fixture reset."""
        self._fast_reset_worker()

    @work(thread=True)
    def _fast_reset_worker(self) -> None:
        t0 = time.time()
        try:
            r = requests.post(f"{DIRECT_URL}/health/reset", headers=manager.reset_headers(), timeout=3.0)
            lat = round(time.time() - t0, 3)
            ok = r.status_code == 200
        except Exception:
            lat = 0.15
            ok = False
        self.app.call_from_thread(self._finish_fast_reset, ok, lat)

    def _finish_fast_reset(self, ok: bool, lat: float) -> None:
        self.query_one("#resp-latency-badge", Label).update(f"Reset: {lat:.3f}s")

    def action_run_compare(self) -> None:
        """Selects 3-State Compare tab in response pane."""
        try:
            tabs = self.query_one("#response-tabs", TabbedContent)
            tabs.active = "tab-resp-compare"
        except Exception:
            pass

    def _render_burst_view(self) -> Panel:
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Metric / Indicator", style="bold cyan", width=26)
        t.add_column("Empirical Value", style="bold white", width=24)
        t.add_column("Operational Context", style="dim white")

        if not self.last_burst_data:
            t.add_row("Status", "No burst executed yet.", "Press [Burst Wave >] or [B] to trigger 50 concurrent attacks.")
            return Panel(t, title="[bold]CONCURRENT ATTACK BURST EVALUATION (FLOOD SIMULATOR)[/bold]", box=DEFAULT_BOX)

        d = self.last_burst_data
        t.add_row("Total Dispatched Requests", str(d.get("total", 50)), "Parallel burst wave volume")
        t.add_row("Concurrency Level", f"{d.get('concurrency', 10)} parallel workers", "Simultaneous active HTTP connections")
        t.add_row("Total Burst Duration", f"{d.get('duration', 0.0)} seconds", "Total wall-clock duration")
        t.add_row("Throughput (RPS)", f"[bold green]{d.get('rps', 0.0)} req/sec[/bold green]", "Empirical attack flood velocity")
        t.add_row(
            "Blocked by WAF (HTTP 403)",
            f"[bold red]{d.get('c_403', 0)} ({d.get('rate_403', 0.0)}%)[/bold red]",
            "Disruptive Phase 2 Gateway Interventions" if d.get("state") != "Direct-to-App" else "N/A (Bypassed Gateway)",
        )
        t.add_row(
            "Allowed Through (HTTP 200)",
            f"[bold green]{d.get('c_200', 0)} ({d.get('rate_200', 0.0)}%)[/bold green]",
            "Benign passes or unblocked backend deliveries",
        )
        if d.get("c_other", 0) > 0:
            t.add_row("Errors / Dropped (5xx / Timeout)", f"[yellow]{d.get('c_other')}[/yellow]", "Backend errors or dropped connections")
        t.add_row(
            "Latency (Min / Avg / Max)",
            f"{d.get('min_lat', 0)}ms / {d.get('avg_lat', 0)}ms / {d.get('max_lat', 0)}ms",
            "Round-trip gateway response time",
        )
        t.add_row("Evaluation State", safe_str(d.get("state", "Blocking")), "Target environment state")
        return Panel(t, title="[bold]CONCURRENT ATTACK BURST EVALUATION (FLOOD SIMULATOR)[/bold]", box=DEFAULT_BOX)

    def _update_burst_badges(self, d: Dict[str, Any]) -> None:
        try:
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update(f"BURST {d.get('total')} OK")
            s_badge.remove_class("status-403", "status-waiting")
            s_badge.add_class("status-200")

            avg_lat = d.get("avg_lat", 0.0)
            self.query_one("#resp-latency-badge", Label).update(f"Avg: {avg_lat}ms")
            c_403 = d.get("c_403", 0)
            r_403 = d.get("rate_403", 0.0)
            self.query_one("#resp-action-badge", Label).update(f"Blocked: {c_403} ({r_403}%)")
            rps = d.get("rps", 0.0)
            self.query_one("#resp-score-badge", Label).update(f"RPS: {rps}")
            self.query_one("#resp-verdict-badge", Label).update(f"BURST: {r_403}% BLOCKED")
        except Exception:
            pass

    def action_run_burst(self) -> None:
        """Dispatches concurrent attack burst wave."""
        if self.is_probe_running:
            return
        self.is_probe_running = True
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Bursting..."
            btn.disabled = True
            self.query_one("#btn-run-burst", Button).disabled = True
            self.query_one("#send-button", Button).disabled = True
        except Exception:
            pass

        self.query_one("#resp-status-badge", Label).update("BURSTING")
        self.query_one("#resp-status-badge", Label).remove_class("status-200", "status-403")
        self.query_one("#resp-status-badge", Label).add_class("status-waiting")
        self.query_one("#resp-verdict-badge", Label).update("Running 50 parallel attacks...")

        target_base = DIRECT_URL if self.active_state == "Direct-to-App" else GATEWAY_URL
        self._dispatch_burst_worker(target_base, self.active_state)

    @work(thread=True)
    def _dispatch_burst_worker(self, base_url: str, state: str) -> None:
        import concurrent.futures
        import random

        malicious_cases = [c for c in self.all_cases if c.get("label") == "malicious"]
        if not malicious_cases:
            malicious_cases = list(self.all_cases)

        concurrency = 10
        total_requests = 50
        req_mgr = RequestManager()
        results: List[Dict[str, Any]] = []
        t0 = time.time()

        def _task(idx: int) -> Dict[str, Any]:
            case = random.choice(malicious_cases)
            cid = case.get("case_id", "BURST")
            corr_id = str(uuid.uuid4())
            try:
                res = req_mgr.send_request(base_url, case, corr_id)
                return {
                    "case_id": cid,
                    "status_code": res.get("status_code", 0),
                    "latency_ms": res.get("latency_ms", 0.0),
                    "correlation_id": corr_id,
                }
            except Exception as exc:
                return {"case_id": cid, "status_code": 0, "latency_ms": 0.0, "error": str(exc)}

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = [executor.submit(_task, i) for i in range(total_requests)]
            for f in concurrent.futures.as_completed(futures):
                try:
                    results.append(f.result())
                except Exception as exc:
                    results.append({"status_code": 0, "latency_ms": 0.0, "error": str(exc)})

        t_total = time.time() - t0
        rps = round(total_requests / t_total, 1) if t_total > 0 else 0.0
        c_403 = sum(1 for r in results if r.get("status_code") == 403)
        c_200 = sum(1 for r in results if r.get("status_code") == 200)
        c_other = sum(1 for r in results if r.get("status_code") not in (200, 403))
        latencies = [r["latency_ms"] for r in results if r.get("latency_ms", 0) > 0]
        avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
        min_lat = round(min(latencies), 1) if latencies else 0.0
        max_lat = round(max(latencies), 1) if latencies else 0.0
        rate_403 = round((c_403 / total_requests) * 100, 1) if total_requests else 0.0

        burst_data = {
            "total": total_requests,
            "concurrency": concurrency,
            "duration": round(t_total, 3),
            "rps": rps,
            "c_403": c_403,
            "rate_403": rate_403,
            "c_200": c_200,
            "rate_200": round((c_200 / total_requests) * 100, 1) if total_requests else 0.0,
            "c_other": c_other,
            "avg_lat": avg_lat,
            "min_lat": min_lat,
            "max_lat": max_lat,
            "state": state,
        }

        self.app.call_from_thread(self._finish_burst_dispatch, burst_data)

    def _finish_burst_dispatch(self, data: Dict[str, Any]) -> None:
        self.is_probe_running = False
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Burst Wave >"
            btn.disabled = False
            self.query_one("#btn-run-burst", Button).disabled = False
            self.query_one("#send-button", Button).disabled = False
        except Exception:
            pass

        self.last_burst_data = data
        self._update_burst_badges(data)

        try:
            tabs = self.query_one("#response-tabs", TabbedContent)
            tabs.active = "tab-resp-burst"
            self.query_one("#resp-burst-view", Static).update(self._render_burst_view())
        except Exception:
            pass

    def action_run_batch(self) -> None:
        """Refresh existing observations only. Never derive outcomes from labels."""
        records = self._measured_matrix()
        self.query_one("#resp-matrix-view", Static).update(build_three_state_table(records))
        self.query_one("#response-tabs", TabbedContent).active = "tab-resp-matrix"
        self.notify(f"{len(records)} measured rows loaded" if records else "No measured batch available")


StudioView = PostingStudioView
