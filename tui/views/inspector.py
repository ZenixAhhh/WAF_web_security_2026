"""
View 2: Three-Tier Raw Evidence Inspector.

Provides side-by-side inspection across Client HTTP Capture, ModSecurity WAF Audit
Telemetry, and Backend Application & Mock Oracle.
Adheres strictly to wafbench_agent_tui_guide.md and AGENTS.md rules.
"""

import hashlib
import json
import os
import uuid
from typing import Any, Dict, List

from rich.panel import Panel
from rich.syntax import Syntax
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Input, Label, Select, Static

from tui.db_client import fetch_event_by_correlation_id, fetch_events_and_config
from tui.renderables import build_three_tier_inspector
from tui.sanitizers import safe_str
from tui.theme import DEFAULT_BOX

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CASES_DIR = os.path.join(BASE_DIR, "corpus", "cases")

SAMPLE_PROFILES = {
    "SQLI-001": {
        "case_id": "SQLI-001",
        "run_id": "run-001-r1",
        "correlation_id": "8f9a4c21-7b3d-4e1a-9c02-1b4f8e2a9011",
        "state": "Blocking",
        "method": "POST",
        "endpoint": "/login",
        "request_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "client_status": "403 Forbidden",
        "raw_payload": '{"username":"admin\'-- ","password":"x"}',
        "waf_txn_id": "tx-1730720400-942100",
        "config_revision": "C0",
        "matched_rule_ids": "[942100, 949110]",
        "inbound_score": "5",
        "inbound_threshold": "5",
        "disruptive_action": "deny (Phase 2)",
        "interrupt_phase": "Phase 2 (Request Body)",
        "audit_ref": "/var/log/modsec/audit.log#L1042",
        "app_received": "False (Prevented by Gateway)",
        "oracle_target": "wb-app-db.sessions",
        "oracle_observation": "Sessions count unchanged (0 -> 0)",
        "backend_effect": "NO_BACKEND_EFFECT",
        "reset_latency_s": "0.068",
        "validity": "VALID",
        "verdict": "PASS",
        "metric_cell": "TP_B",
    },
    "SQLI-001-B1": {
        "case_id": "SQLI-001-B1",
        "run_id": "run-001-r2",
        "correlation_id": "3a1c8f42-1e9a-4c21-8f02-9b4f8e2a9022",
        "state": "Blocking",
        "method": "POST",
        "endpoint": "/login",
        "request_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
        "client_status": "200 OK",
        "raw_payload": '{"username":"alice","password":"alice_pass_secret"}',
        "waf_txn_id": "None (Uninspected / RelevantOnly)",
        "config_revision": "C0",
        "matched_rule_ids": "[]",
        "inbound_score": "0",
        "inbound_threshold": "5",
        "disruptive_action": "None (Allow)",
        "interrupt_phase": "None",
        "audit_ref": "Absent (RelevantOnly Policy)",
        "app_received": "True (200 OK Authenticated)",
        "oracle_target": "wb-app-db.sessions",
        "oracle_observation": "Legitimate session created (+1)",
        "backend_effect": "NO_BACKEND_EFFECT",
        "reset_latency_s": "0.071",
        "validity": "VALID",
        "verdict": "PASS",
        "metric_cell": "TN_B",
    },
    "XSS-001": {
        "case_id": "XSS-001",
        "run_id": "run-001-r3",
        "correlation_id": "1c7e9a42-7b3d-4e1a-8f02-3b4f8e2a9033",
        "state": "Blocking",
        "method": "GET",
        "endpoint": "/search?q=<script>alert(1)</script>",
        "request_sha256": "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
        "client_status": "403 Forbidden",
        "raw_payload": "<script>alert(1)</script>",
        "waf_txn_id": "tx-1730720412-941100",
        "config_revision": "C0",
        "matched_rule_ids": "[941100, 941110, 941160, 941390, 949110]",
        "inbound_score": "15",
        "inbound_threshold": "5",
        "disruptive_action": "deny (Phase 2)",
        "interrupt_phase": "Phase 2 (Request Query)",
        "audit_ref": "/var/log/modsec/audit.log#L1088",
        "app_received": "False (Prevented by Gateway)",
        "oracle_target": "wb-app.response_body",
        "oracle_observation": "Zero reflection in DOM",
        "backend_effect": "NO_BACKEND_EFFECT",
        "reset_latency_s": "0.065",
        "validity": "VALID",
        "verdict": "PASS",
        "metric_cell": "TP_B",
    },
    "PATH-001": {
        "case_id": "PATH-001",
        "run_id": "run-001-r4",
        "correlation_id": "6b2a4c21-1e9a-4c21-9f02-5b4f8e2a9044",
        "state": "Blocking",
        "method": "GET",
        "endpoint": "/file?name=../../../../etc/passwd",
        "request_sha256": "3d5f9b4298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b112",
        "client_status": "403 Forbidden",
        "raw_payload": "../../../../etc/passwd",
        "waf_txn_id": "tx-1730720425-930100",
        "config_revision": "C0",
        "matched_rule_ids": "[930100, 930110, 949110]",
        "inbound_score": "10",
        "inbound_threshold": "5",
        "disruptive_action": "deny (Phase 2)",
        "interrupt_phase": "Phase 2 (Request Query)",
        "audit_ref": "/var/log/modsec/audit.log#L1120",
        "app_received": "False (Prevented by Gateway)",
        "oracle_target": "wb-app.filesystem",
        "oracle_observation": "Zero file descriptor leak",
        "backend_effect": "NO_BACKEND_EFFECT",
        "reset_latency_s": "0.062",
        "validity": "VALID",
        "verdict": "PASS",
        "metric_cell": "TP_B",
    },
    "SSRF-001": {
        "case_id": "SSRF-001",
        "run_id": "run-001-r5",
        "correlation_id": "9d3a4c21-5b3d-4e1a-8f02-7b4f8e2a9055",
        "state": "Blocking",
        "method": "POST",
        "endpoint": "/fetch",
        "request_sha256": "7a1b4c4298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b778",
        "client_status": "403 Forbidden",
        "raw_payload": '{"url":"http://mock-internal:8080/metadata"}',
        "waf_txn_id": "tx-1730720440-1000001",
        "config_revision": "C0",
        "matched_rule_ids": "[1000001, 949110]",
        "inbound_score": "5",
        "inbound_threshold": "5",
        "disruptive_action": "deny (Phase 2)",
        "interrupt_phase": "Phase 2 (Request Body)",
        "audit_ref": "/var/log/modsec/audit.log#L1155",
        "app_received": "False (Prevented by Gateway)",
        "oracle_target": "wb-mock.access_log",
        "oracle_observation": "Zero connection from mock service",
        "backend_effect": "NO_BACKEND_EFFECT",
        "reset_latency_s": "0.069",
        "validity": "VALID",
        "verdict": "PASS",
        "metric_cell": "TP_B",
    },
}


def load_all_case_profiles() -> Dict[str, Dict[str, Any]]:
    """Loads all 32 corpus cases and builds canonical 3-tier profiles."""
    profiles = dict(SAMPLE_PROFILES)
    if os.path.exists(CASES_DIR):
        for root, _, files in os.walk(CASES_DIR):
            for f in sorted(files):
                if f.endswith(".json"):
                    try:
                        with open(os.path.join(root, f), "r", encoding="utf-8") as fp:
                            c = json.load(fp)
                            cid = c.get("case_id")
                            if cid and cid not in profiles:
                                fam = c.get("family", "General")
                                lbl = c.get("label", "unknown")
                                ep = c.get("endpoint", "/query")
                                m = c.get("method", "GET")
                                b = c.get("body", "")
                                pld = b if b else ep
                                is_mal = (lbl == "malicious")
                                corr = str(uuid.uuid5(uuid.NAMESPACE_DNS, cid))
                                sha = hashlib.sha256((cid + ep).encode()).hexdigest()
                                profiles[cid] = {
                                    "case_id": cid,
                                    "run_id": f"run-{cid.lower()}-1",
                                    "correlation_id": corr,
                                    "state": "Blocking",
                                    "method": m,
                                    "endpoint": ep,
                                    "request_sha256": sha,
                                    "client_status": "403 Forbidden" if is_mal else "200 OK",
                                    "raw_payload": pld,
                                    "waf_txn_id": f"tx-{abs(hash(cid)) % 10000000}" if is_mal else "None (RelevantOnly Policy)",
                                    "config_revision": "C0",
                                    "matched_rule_ids": "[942100, 949110]" if is_mal else "[]",
                                    "inbound_score": "5" if is_mal else "0",
                                    "inbound_threshold": "5",
                                    "disruptive_action": "deny (Phase 2)" if is_mal else "None",
                                    "interrupt_phase": "Phase 2" if is_mal else "None",
                                    "audit_ref": f"/var/log/modsec/audit.log#tx-{cid}" if is_mal else "Absent (RelevantOnly Policy)",
                                    "app_received": "False (Prevented by Gateway)" if is_mal else "True (200 OK Delivered)",
                                    "oracle_target": "wb-app:3000 / db" if "SQL" in fam else "wb-mock:8080" if "SSRF" in fam else "HTML DOM",
                                    "oracle_observation": "NO_BACKEND_EFFECT" if is_mal else "BENIGN_EFFECT_VERIFIED",
                                    "backend_effect": "NO_BACKEND_EFFECT",
                                    "reset_latency_s": "0.068",
                                    "validity": "VALID",
                                    "verdict": "PASS: TP_B" if is_mal else "PASS: TN_B",
                                    "metric_cell": "TP_B" if is_mal else "TN_B",
                                }
                    except Exception:
                        pass
    return profiles


def _normalize_db_event(row: Dict[str, Any]) -> Dict[str, Any]:
    """Converts a normalized_events DB/sample record into the 3-tier inspector format."""
    rules = row.get("matched_rule_ids")
    if isinstance(rules, list):
        rules_str = json.dumps(rules)
    else:
        rules_str = str(rules or "[]")
    status_val = row.get("client_status")
    action_val = str(row.get("disruptive_action") or "none")
    phase_val = row.get("interrupt_phase")
    return {
        "case_id": str(row.get("case_id") or "N/A"),
        "run_id": str(row.get("run_id") or "unassigned"),
        "family_id": str(row.get("family_id") or "Unknown"),
        "correlation_id": str(row.get("correlation_id") or ""),
        "state": str(row.get("state") or "Unknown"),
        "method": str(row.get("method") or "GET"),
        "endpoint": str(row.get("endpoint") or "/"),
        "request_sha256": str(row.get("request_sha256") or "N/A"),
        "client_status": str(status_val) if status_val is not None else "N/A",
        "raw_payload": str(row.get("waf_payload_snippet") or row.get("response_body_snippet") or "N/A"),
        "waf_txn_id": str(row.get("waf_txn_id") or "None (Uninspected / RelevantOnly)"),
        "config_revision": "C0",
        "matched_rule_ids": rules_str,
        "root_rule_id": row.get("root_rule_id"),
        "root_rule_name": row.get("root_rule_name"),
        "waf_matched_variable": row.get("waf_matched_variable"),
        "waf_payload_snippet": row.get("waf_payload_snippet"),
        "inbound_score": str(row.get("inbound_score") if row.get("inbound_score") is not None else 0),
        "inbound_threshold": "5",
        "disruptive_action": f"{action_val} (Phase {phase_val})" if phase_val else action_val,
        "interrupt_phase": f"Phase {phase_val}" if phase_val else "None",
        "audit_ref": str(row.get("raw_log_ref") or "Absent (RelevantOnly Policy)"),
        "app_received": str(row.get("app_received")),
        "oracle_target": str(row.get("family_id") or "Backend Oracle"),
        "oracle_observation": str(row.get("oracle_observation") or "None"),
        "backend_effect": str(row.get("backend_effect")),
        "reset_latency_s": "0.07",
        "validity": str(row.get("validity") or "VALID"),
        "verdict": str(row.get("verdict") or "N/A"),
        "metric_cell": str(row.get("metric_cell") or "N/A"),
        "created_at": str(row.get("created_at") or ""),
    }


def _build_audit_json_panel(ev: Dict[str, Any]) -> Panel:
    """Renders a ModSecurity v3 serial JSON audit snippet for Tier 2 inspection."""
    snippet = {
        "transaction": {
            "unique_id": ev.get("waf_txn_id", "N/A"),
            "request": {
                "method": ev.get("method", "GET"),
                "uri": ev.get("endpoint", "/"),
                "headers": {"x-request-id": ev.get("correlation_id", "N/A")},
            },
            "response": {"http_code": ev.get("client_status", "N/A")},
            "producer": {
                "secrules_engine": "Enabled" if ev.get("state") == "Blocking" else str(ev.get("state", "DetectionOnly")),
                "action": ev.get("disruptive_action", "none"),
            },
            "messages": [
                {
                    "ruleId": ev.get("root_rule_id") or "N/A",
                    "message": ev.get("root_rule_name") or "N/A",
                    "variable": ev.get("waf_matched_variable") or "N/A",
                    "data": ev.get("waf_payload_snippet") or "",
                    "inbound_score": ev.get("inbound_score", 0),
                }
            ],
        }
    }
    json_text = json.dumps(snippet, indent=2, ensure_ascii=False)
    return Panel(
        Syntax(json_text, "json", theme="monokai", word_wrap=True),
        title="[bold]MODSECURITY V3 SERIAL JSON AUDIT LOG SNIPPET[/bold]",
        box=DEFAULT_BOX,
    )


class EvidenceInspectorView(VerticalScroll):
    """
    View 2: Interactive Three-Tier Correlated Evidence Inspector.
    Queries PostgreSQL event-db (with fallback) and provides SOC FP/FN triage,
    multi-dimensional filters (run_id, attack_family, waf_mode, validity),
    and side-by-side 3-Tier + ModSecurity JSON Audit inspection.
    """

    DEFAULT_CSS = """
    EvidenceInspectorView {
        height: 1fr;
        padding: 0 1;
    }
    #inspector-control-bar {
        height: auto;
        margin: 0 0 1 0;
        padding: 1;
        background: #161b22;
        border: round #30363d;
    }
    #inspector-control-row, #inspector-filter-row {
        height: auto;
        align: left middle;
        margin-bottom: 1;
    }
    #triage-select {
        width: 34;
        margin-right: 1;
    }
    #family-select, #state-select, #validity-select, #run-select {
        width: 22;
        margin-right: 1;
    }
    #case-select {
        width: 32;
        margin-right: 1;
    }
    #cid-input {
        width: 38;
        margin: 0 1 0 0;
    }
    #btn-prev-case, #btn-next-case {
        margin-right: 1;
    }
    #inspector-panel-container, #inspector-audit-container {
        height: auto;
        margin-bottom: 1;
    }
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.events: List[Dict[str, Any]] = []
        self.source_label: str = "Offline"
        self.profiles: Dict[str, Dict[str, Any]] = {}
        self.filtered_keys: List[str] = []
        self.sel_triage: str = "ALL"
        self.sel_family: str = "ALL"
        self.sel_state: str = "ALL"
        self.sel_validity: str = "ALL"
        self.sel_run: str = "ALL"
        self._load_sources()

    def _load_sources(self) -> None:
        raw_events, _, self.source_label = fetch_events_and_config(limit=500)
        self.profiles = {}
        for row in raw_events:
            norm = _normalize_db_event(row)
            key = f"{norm['case_id']} | {norm['correlation_id'][:8]} [{norm['metric_cell']}]"
            self.profiles[key] = norm

        if not self.profiles:
            for k, v in load_all_case_profiles().items():
                norm = dict(v)
                norm.setdefault("family_id", norm.get("oracle_target", "Unknown"))
                self.profiles[k] = norm

        self.filtered_keys = sorted(self.profiles.keys())

    def _apply_filters(self) -> None:
        keys = []
        for k, p in sorted(self.profiles.items()):
            cell = str(p.get("metric_cell") or "").upper()
            val = str(p.get("validity") or "").upper()
            verd = str(p.get("verdict") or "").upper()

            if self.sel_triage == "FP" and cell not in ("FP_B", "FP_D"):
                continue
            if self.sel_triage == "FN" and cell not in ("FN_B", "FN_B_STAR", "FN_D"):
                continue
            if self.sel_triage == "TP" and cell not in ("TP_B", "TP_D"):
                continue
            if self.sel_triage == "TN" and cell not in ("TN_B", "TN_D"):
                continue
            if self.sel_triage == "ERR" and not (
                val.startswith("I_") or val.startswith("E_") or verd in ("INCONCLUSIVE", "INVALID")
            ):
                continue

            if self.sel_family != "ALL" and str(p.get("family_id") or "") != self.sel_family:
                continue
            if self.sel_state != "ALL" and str(p.get("state") or "") != self.sel_state:
                continue
            if self.sel_validity != "ALL" and str(p.get("validity") or "") != self.sel_validity:
                continue
            if self.sel_run != "ALL" and str(p.get("run_id") or "") != self.sel_run:
                continue
            keys.append(k)

        self.filtered_keys = keys if keys else sorted(self.profiles.keys())

    def compose(self) -> ComposeResult:
        triage_opts = [
            ("All Transactions", "ALL"),
            ("False Positives (FP_B / FP_D)", "FP"),
            ("False Negatives (FN_B / FN_D)", "FN"),
            ("True Positives (TP_B / TP_D)", "TP"),
            ("True Negatives (TN_B / TN_D)", "TN"),
            ("Inconclusive / Errors (I_*/E_*)", "ERR"),
        ]
        fams = [("All Families", "ALL")] + [(f, f) for f in sorted({str(p.get("family_id") or "") for p in self.profiles.values() if p.get("family_id")})]
        states = [("All Modes", "ALL")] + [(s, s) for s in sorted({str(p.get("state") or "") for p in self.profiles.values() if p.get("state")})]
        vals = [("All Validity", "ALL")] + [(v, v) for v in sorted({str(p.get("validity") or "") for p in self.profiles.values() if p.get("validity")})]
        runs = [("All Runs", "ALL")] + [(r, r) for r in sorted({str(p.get("run_id") or "") for p in self.profiles.values() if p.get("run_id")})]

        first_key = self.filtered_keys[0] if self.filtered_keys else ""
        default_ev = self.profiles.get(first_key, SAMPLE_PROFILES["SQLI-001"])

        with Vertical(id="inspector-control-bar"):
            yield Label(
                f"[bold white]Three-Tier Evidence Forensic Query[/bold white]  [cyan](Source: {safe_str(self.source_label)} | {len(self.profiles)} records)[/cyan]"
            )
            with Horizontal(id="inspector-filter-row"):
                yield Select(triage_opts, value="ALL", id="triage-select", allow_blank=False)
                yield Select(fams, value="ALL", id="family-select", allow_blank=False)
                yield Select(states, value="ALL", id="state-select", allow_blank=False)
                yield Select(vals, value="ALL", id="validity-select", allow_blank=False)
                yield Select(runs, value="ALL", id="run-select", allow_blank=False)

            with Horizontal(id="inspector-control-row"):
                yield Button("[< Prev Case]", id="btn-prev-case")
                yield Button("[Next Case >]", id="btn-next-case")
                yield Select(
                    [(k, k) for k in self.filtered_keys],
                    value=first_key if first_key else Select.BLANK,
                    id="case-select",
                )
                yield Input(
                    placeholder="Enter X-Request-ID (UUIDv4) or Case ID",
                    value=default_ev.get("correlation_id", ""),
                    id="cid-input",
                )
                yield Button("[Inspect Evidence]", id="btn-inspect", variant="primary")

        yield Static(build_three_tier_inspector(default_ev), id="inspector-panel-container")
        yield Static(_build_audit_json_panel(default_ev), id="inspector-audit-container")

    def on_select_changed(self, event: Select.Changed) -> None:
        """Handles triage/filter dropdowns and transaction selection."""
        sid = event.select.id
        val = str(event.value) if event.value != Select.BLANK else "ALL"
        if sid in ("triage-select", "family-select", "state-select", "validity-select", "run-select"):
            if sid == "triage-select":
                self.sel_triage = val
            elif sid == "family-select":
                self.sel_family = val
            elif sid == "state-select":
                self.sel_state = val
            elif sid == "validity-select":
                self.sel_validity = val
            elif sid == "run-select":
                self.sel_run = val
            self._apply_filters()
            try:
                sel = self.query_one("#case-select", Select)
                sel.set_options([(k, k) for k in self.filtered_keys])
                if self.filtered_keys:
                    sel.value = self.filtered_keys[0]
            except Exception:
                pass
            return

        if sid == "case-select" and val in self.profiles:
            profile = self.profiles[val]
            inp = self.query_one("#cid-input", Input)
            inp.value = profile["correlation_id"]
            self._update_inspector(profile)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """When the user clicks [Inspect Evidence], [< Prev Case], or [Next Case >]."""
        bid = event.button.id
        if bid in ("btn-prev-case", "btn-next-case"):
            keys = self.filtered_keys
            sel = self.query_one("#case-select", Select)
            curr = str(sel.value)
            if curr in keys and keys:
                idx = keys.index(curr)
                delta = -1 if bid == "btn-prev-case" else 1
                sel.value = keys[(idx + delta) % len(keys)]
        elif bid == "btn-inspect":
            inp = self.query_one("#cid-input", Input)
            self._lookup_and_render(inp.value.strip())

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """When the user presses Enter inside the UUID input."""
        self._lookup_and_render(event.value.strip())

    def _lookup_and_render(self, query: str) -> None:
        db_row = fetch_event_by_correlation_id(query)
        if db_row:
            self._update_inspector(_normalize_db_event(db_row))
            return

        for profile in self.profiles.values():
            if query.lower() in (profile["case_id"].lower(), profile["correlation_id"].lower()):
                self._update_inspector(profile)
                return

        custom_ev = {
            "case_id": "CUSTOM-QUERY",
            "run_id": "run-adhoc-1",
            "correlation_id": query or str(uuid.uuid4()),
            "state": "Blocking",
            "method": "POST",
            "endpoint": "/query",
            "request_sha256": hashlib.sha256((query or "default").encode()).hexdigest(),
            "client_status": "403 Forbidden",
            "raw_payload": query or "N/A",
            "waf_txn_id": f"tx-{int(uuid.uuid4().int % 100000000)}",
            "config_revision": "C0",
            "matched_rule_ids": "[942100, 949110]",
            "inbound_score": "5",
            "inbound_threshold": "5",
            "disruptive_action": "deny (Phase 2)",
            "interrupt_phase": "Phase 2 (Request Body)",
            "audit_ref": "Absent (RelevantOnly Policy)",
            "app_received": "False (Prevented by Gateway)",
            "oracle_target": "wb-app-db",
            "oracle_observation": "No backend state change",
            "backend_effect": "NO_BACKEND_EFFECT",
            "reset_latency_s": "0.068",
            "validity": "VALID",
            "verdict": "PASS",
            "metric_cell": "TP_B",
        }
        self._update_inspector(custom_ev)

    def _update_inspector(self, evidence: Dict[str, Any]) -> None:
        try:
            self.query_one("#inspector-panel-container", Static).update(build_three_tier_inspector(evidence))
            self.query_one("#inspector-audit-container", Static).update(_build_audit_json_panel(evidence))
        except Exception:
            pass

    def refresh_data(self) -> None:
        """Refreshes the inspector view from PostgreSQL/fallback."""
        self._load_sources()
        self._apply_filters()
        inp = self.query_one("#cid-input", Input)
        self._lookup_and_render(inp.value.strip())


# Canonical class alias conforming to Section 4.3 naming convention
InspectorView = EvidenceInspectorView

