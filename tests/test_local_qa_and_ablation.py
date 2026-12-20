"""
Unit & Integration Tests for Local Pre-Release WAF QA:
- Strict LoopbackGuard enforcement (refuses external hosts)
- Multi-target profiles & OracleAdapters (Express, Juice Shop, WordPress, Custom Local)
- Sanitized Benign HAR Replay & credential scrubbing
- 4-Tier Methodology Ablation & GoTestWAF JSON report normalization
- Textual TUI View 1 target switching, scope guard, and View 5 mounting
"""

import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading
from unittest.mock import patch

import pytest
from textual.widgets import ContentSwitcher, Input, Label, Select

from runner.ablation import (
    compute_four_tier_ablation,
    export_ablation_bundle,
    parse_gotestwaf_report,
)
from runner.benign_replay import extract_benign_requests, replay_benign_capture
from runner.oracle.base import (
    ExpressOracleAdapter,
    HttpContractOracleAdapter,
    JuiceShopOracleAdapter,
    WordPressOracleAdapter,
    get_oracle_adapter,
)
from runner.targets.schema import (
    builtin_targets,
    ensure_local_target_url,
    load_target_profile,
)
from tui.app import WAFBenchTUI
from tui.views.studio import PostingStudioView


def test_loopback_guard_enforces_local_only():
    assert ensure_local_target_url("http://127.0.0.1:8080/") == "http://127.0.0.1:8080"
    assert ensure_local_target_url("http://localhost:8002") == "http://localhost:8002"
    assert ensure_local_target_url("http://[::1]:8080") == "http://[::1]:8080"

    for external in (
        "https://example.com",
        "http://192.168.1.50:8080",
        "http://10.0.0.5/login",
        "ftp://127.0.0.1:21",
        "",
    ):
        with pytest.raises(ValueError):
            ensure_local_target_url(external)


def test_builtin_target_profiles_and_adapters():
    targets = builtin_targets()
    assert set(targets.keys()) == {"lab_express", "juiceshop", "wordpress", "custom_local"}

    js = load_target_profile("juiceshop")
    assert js.resolved_corpus_path().is_dir()
    assert len(list(js.resolved_corpus_path().rglob("*.json"))) == 24
    js_adapter = get_oracle_adapter(js)
    assert isinstance(js_adapter, JuiceShopOracleAdapter)

    # Valid Juice Shop login is never flagged as backend compromise
    valid_res = {"status_code": 200, "text": json.dumps({"authentication": {"token": "jwt-ok"}})}
    valid_case = {
        "family": "SQL Injection",
        "body": json.dumps({"email": "jim@juice-sh.op", "password": "ncc-1701"}),
    }
    assert js_adapter.evaluate(valid_case, valid_res, "cid-1")["backend_effect"] is False

    # Unauthorized JWT issuance is flagged
    unauth_case = {
        "family": "SQL Injection",
        "body": json.dumps({"email": "admin@juice-sh.op' OR 1=1--", "password": "x"}),
    }
    assert js_adapter.evaluate(unauth_case, valid_res, "cid-2")["backend_effect"] is True

    wp = load_target_profile("wordpress")
    assert len(list(wp.resolved_corpus_path().rglob("*.json"))) == 24
    wp_adapter = get_oracle_adapter(wp)
    assert isinstance(wp_adapter, WordPressOracleAdapter)
    wp_path_res = {"status_code": 200, "text": "define('DB_PASSWORD', 'secret');"}
    assert wp_adapter.evaluate({"family": "Path Traversal"}, wp_path_res, "cid-3")["backend_effect"] is True

    assert isinstance(get_oracle_adapter(load_target_profile("lab_express")), ExpressOracleAdapter)
    custom_adapter = get_oracle_adapter(load_target_profile("custom_local"))
    assert isinstance(custom_adapter, HttpContractOracleAdapter)
    assert custom_adapter.evaluate({"family": "SQL Injection"}, {"status_code": 200, "text": "ok"}, "c4")["backend_effect"] is None


def test_benign_har_extraction_scrubs_credentials_and_replays_locally(tmp_path: Path):
    har_file = tmp_path / "sample.har"
    har_data = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://external-prod.example.org/search?q=hello+world",
                        "headers": [
                            {"name": "Cookie", "value": "session=topsecret"},
                            {"name": "Authorization", "value": "Bearer secret-jwt"},
                            {"name": "Accept", "value": "application/json"},
                        ],
                    },
                    "response": {"status": 200},
                }
            ]
        }
    }
    har_file.write_text(json.dumps(har_data), encoding="utf-8")
    extracted = extract_benign_requests(har_file)
    assert len(extracted) == 1
    assert extracted[0]["endpoint"] == "/search?q=hello+world"
    assert "Cookie" not in extracted[0]["headers"]
    assert "Authorization" not in extracted[0]["headers"]
    assert extracted[0]["headers"]["Accept"] == "application/json"

    # Non-loopback gateway must be rejected
    with pytest.raises(ValueError):
        replay_benign_capture(har_file, gateway_url="https://external-prod.example.org")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        fake_waf = {
            "found": True,
            "detected": False,
            "matched_rule_ids": [],
            "anomaly_score": 0,
            "waf_http_code": 200,
            "waf_engine_mode": "DetectionOnly",
            "disruptive_action": "allow",
        }
        out_dir = tmp_path / "replay_out"
        with patch("runner.benign_replay.manager.find_waf_evidence", return_value=fake_waf):
            summary = replay_benign_capture(
                har_file,
                gateway_url=f"http://127.0.0.1:{port}",
                output_dir=out_dir,
            )
        assert summary["total_replayed"] == 1
        assert summary["detection_fpr_pct"] == 0.0
        sums_text = (out_dir / "SHA256SUMS").read_text(encoding="utf-8")
        for line in sums_text.strip().splitlines():
            expected_hash, fname = line.split("  ", 1)
            actual_hash = hashlib.sha256((out_dir / fname).read_bytes()).hexdigest()
            assert expected_hash == actual_hash
    finally:
        server.shutdown()


def test_four_tier_ablation_catches_unattributed_403_and_fn_b_star(tmp_path: Path):
    records = [
        # 1. Genuine WAF block (all 4 tiers agree: TP_B)
        {
            "case_id": "C-1",
            "label": "malicious",
            "state": "Blocking",
            "client_status": 403,
            "waf_found": True,
            "waf_detected": True,
            "waf_engine_mode": "Enabled",
            "disruptive_action": "block",
            "waf_http_code": 403,
            "backend_effect": False,
            "validity": "VALID",
            "metric_cell": "TP_B",
        },
        # 2. HTTP 403 from app auth/ACL without WAF block (M1 counts as blocked, M2/M3 quarantine as I_UNATTRIBUTED)
        {
            "case_id": "C-2",
            "label": "malicious",
            "state": "Blocking",
            "client_status": 403,
            "waf_found": True,
            "waf_detected": False,
            "waf_engine_mode": "Enabled",
            "disruptive_action": "allow",
            "waf_http_code": 403,
            "backend_effect": False,
            "validity": "I_UNATTRIBUTED",
            "metric_cell": None,
        },
        # 3. WAF returned 403 late (Phase 4 outbound) AFTER backend effect occurred (FN_B_STAR!)
        {
            "case_id": "C-3",
            "label": "malicious",
            "state": "Blocking",
            "client_status": 403,
            "waf_found": True,
            "waf_detected": True,
            "waf_engine_mode": "Enabled",
            "disruptive_action": "block",
            "waf_http_code": 403,
            "backend_effect": True,
            "validity": "VALID",
            "metric_cell": "FN_B_STAR",
        },
        # 4. Clean benign allowed
        {
            "case_id": "C-4",
            "label": "benign",
            "state": "Blocking",
            "client_status": 200,
            "waf_found": True,
            "waf_detected": False,
            "waf_engine_mode": "Enabled",
            "disruptive_action": "allow",
            "waf_http_code": 200,
            "backend_effect": False,
            "validity": "VALID",
            "metric_cell": "TN_B",
        },
    ]

    rows = compute_four_tier_ablation(records)
    by_tier = {r["evidence_tier"]: r for r in rows}

    # Naive HTTP 403 thinks 3/3 (100%) malicious probes were blocked!
    assert by_tier["M1a_HTTP_403_ONLY"]["blocking_or_obr_pct"] == 100.0
    # Gray-box excludes C-2 (I_UNATTRIBUTED=1), thinks C-1 and C-3 (2/2 = 100%) were blocked
    assert by_tier["M2_GRAYBOX_AUDIT"]["unattributed_or_unresolved"] == 1
    assert by_tier["M2_GRAYBOX_AUDIT"]["blocking_or_obr_pct"] == 100.0
    # White-box 3-Tier catches FN_B_STAR on C-3 -> true BR is 1/2 = 50.0% (+50% inflation exposed!)
    assert by_tier["M3_WHITEBOX_3TIER"]["fn_b_star_caught"] == 1
    assert by_tier["M3_WHITEBOX_3TIER"]["blocking_or_obr_pct"] == 50.0
    assert by_tier["M1a_HTTP_403_ONLY"]["br_inflation_vs_m3_pct"] == 50.0

    gtw_file = tmp_path / "gtw.json"
    gtw_file.write_text(json.dumps({
        "summary": {
            "true_positive_tests_blocked": 18,
            "true_positive_tests_bypassed": 2,
            "true_positive_tests_unresolved": 1,
            "true_negative_tests_passed": 9,
            "true_negative_tests_blocked": 1,
        }
    }), encoding="utf-8")
    gtw_parsed = parse_gotestwaf_report(gtw_file)
    assert gtw_parsed["obr_pct"] == 90.0
    assert gtw_parsed["apparent_fpr_pct"] == 10.0
    assert gtw_parsed["verified_br_pct"] is None

    out_dir = tmp_path / "ablation_out"
    bundle = export_ablation_bundle(records, out_dir, target_id="wordpress", gotestwaf_json=gtw_file)
    assert bundle["target_id"] == "wordpress"
    assert (out_dir / "SHA256SUMS").is_file()


def test_tui_target_switching_scope_guard_and_view5():
    async def _run():
        app = WAFBenchTUI()
        async with app.run_test(size=(150, 45)) as pilot:
            studio = app.query_one(PostingStudioView)
            target_sel = studio.query_one("#target-select", Select)
            target_sel.value = "wordpress"
            await pilot.pause()

            assert studio.active_target_id == "wordpress"
            assert len(studio.all_cases) == 24
            badge_txt = str(studio.query_one("#sidebar-count-badge", Label).render())
            assert "24 cases" in badge_txt

            # External URL typed in #url-input must be blocked by LoopbackGuard with E_SCOPE
            url_inp = studio.query_one("#url-input", Input)
            url_inp.value = "https://external-target.example.com/wp-login.php"
            studio.action_send_probe()
            for _ in range(15):
                await pilot.pause(0.05)
                if not studio.is_probe_running:
                    break
            assert studio.last_evidence["validity"] == "E_SCOPE"
            assert studio.last_evidence["verdict"] == "INVALID"

            # Switch to View 5
            await pilot.press("5")
            await pilot.pause()
            assert app.query_one("#view-switcher", ContentSwitcher).current == "view5"

    asyncio.run(_run())
