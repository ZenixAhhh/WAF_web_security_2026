"""Unit tests for 3-tier correlation engine and Table 5.1/5.2 validity oracle."""

import os
import sys
import unittest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(TEST_DIR)
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from runner.oracle.validity_oracle import assign_metric_cell, classify_validity
from telemetry.correlation import apply_baseline_gate, correlate_event, is_detected


class TestValidityAndCorrelation(unittest.TestCase):
    def test_is_detected_requires_valid_rule_and_threshold(self):
        self.assertFalse(is_detected(None))
        # Meta rule 949110 alone is excluded without an attack/custom rule
        self.assertFalse(is_detected({"matched_rule_ids": [949110], "inbound_score": 10}))
        # Below threshold is not detected
        self.assertFalse(is_detected({"matched_rule_ids": [920350], "inbound_score": 3}, inbound_threshold=5))
        # Same score with lower threshold IS detected
        self.assertTrue(is_detected({"matched_rule_ids": [920350], "inbound_score": 3}, inbound_threshold=3))
        # Custom rule + threshold met
        self.assertTrue(is_detected({"matched_rule_ids": [1000001, 949110], "inbound_score": 5}, inbound_threshold=5))

    def test_validity_state_matrix(self):
        ok_pre = {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": True}
        ok_res = {"success": True, "status_code": 200}

        code, valid, _ = classify_validity({"health_ok": False}, ok_res, None, "Blocking")
        self.assertEqual((code, valid), ("E_HEALTH", False))

        code, valid, _ = classify_validity({"health_ok": True, "fixture_verified": False}, ok_res, None, "Blocking")
        self.assertEqual((code, valid), ("E_FIXTURE", False))

        code, valid, _ = classify_validity({"health_ok": True, "fixture_verified": True, "mode_verified": False}, ok_res, None, "Blocking")
        self.assertEqual((code, valid), ("E_MODE", False))

        code, valid, _ = classify_validity(
            {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": False},
            ok_res,
            {"found": False, "detected": False},
            "DetectionOnly",
        )
        self.assertEqual((code, valid), ("E_CORRELATION", False))

        code, valid, _ = classify_validity(
            ok_pre,
            {"success": True, "status_code": 403},
            {"found": True, "detected": False, "waf_engine_mode": "Enabled"},
            "Blocking",
        )
        self.assertEqual((code, valid), ("I_UNATTRIBUTED", False))

        code, valid, _ = classify_validity(
            ok_pre,
            {"success": True, "status_code": 403},
            {"found": True, "detected": True, "waf_engine_mode": "Enabled", "waf_http_code": 403, "disruptive_action": "block"},
            "Blocking",
        )
        self.assertEqual((code, valid), ("VALID", True))

    def test_metric_cell_matrix(self):
        for state, label, detected, status, effect, cell in (
            ("Direct-to-App", "malicious", False, 200, True, "BASELINE"),
            ("DetectionOnly", "malicious", True, 200, True, "TP_D"),
            ("DetectionOnly", "malicious", False, 200, True, "FN_D"),
            ("DetectionOnly", "benign", True, 200, False, "FP_D"),
            ("DetectionOnly", "edge", False, 200, False, "TN_D"),
            ("Blocking", "malicious", True, 403, False, "TP_B"),
            ("Blocking", "malicious", True, 403, True, "FN_B_STAR"),
            ("Blocking", "malicious", True, 403, None, None),
            ("Blocking", "malicious", True, 200, True, "FN_B"),
            ("Blocking", "benign", True, 403, False, "FP_B"),
            ("Blocking", "edge", False, 200, False, "TN_B"),
        ):
            waf = {"waf_engine_mode": "Enabled" if state == "Blocking" else "DetectionOnly",
                   "waf_http_code": status, "detected": detected,
                   "disruptive_action": "block" if status == 403 else "allow"}
            self.assertEqual(assign_metric_cell(state, label, waf, {"status_code": status}, effect), cell)

    def test_correlate_event_and_baseline_gate(self):
        direct_fail = correlate_event(
            {"correlation_id": "d1", "label": "malicious", "client_status": 200},
            None,
            {"backend_effect": False},
            "Direct-to-App",
        )
        self.assertEqual(direct_fail["validity"], "I_BASELINE_CONFLICT")

        rows = [
            {**direct_fail, "batch_id": "b1", "case_id": "SQLI-X"},
            {"batch_id": "b1", "case_id": "SQLI-X", "state": "Blocking", "validity": "VALID", "metric_cell": "FN_B", "correlation_id": "b1-run"},
        ]
        changed = apply_baseline_gate(rows)
        self.assertEqual([r["correlation_id"] for r in changed], ["b1-run"])
        self.assertEqual(rows[1]["validity"], "I_BASELINE_CONFLICT")
        self.assertIsNone(rows[1]["metric_cell"])


if __name__ == "__main__":
    unittest.main()
