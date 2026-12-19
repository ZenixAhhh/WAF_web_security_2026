"""Unit tests for metrics reporting, latency profiling, and multi-batch sync."""

import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import pandas as pd

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(TEST_DIR)
RUNNER_DIR = os.path.join(REPO_DIR, "runner")
for p in (REPO_DIR, RUNNER_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from latency import LatencyProfiler
from report import build_comparable_benchmark, calculate_http_status_only_metrics, calculate_metrics, wilson_ci_95
from sync import sync_csv_to_event_db


class TestReportAndLatency(unittest.TestCase):
    def test_wilson_ci_and_comparable_metrics(self):
        lo, hi, margin = wilson_ci_95(96, 100)
        self.assertGreater(lo, 89.0)
        self.assertLess(hi, 99.0)
        self.assertGreater(margin, 0.0)

        rows = [
            {"family": "SQL Injection", "label": "malicious", "state": "DetectionOnly", "validity": "VALID", "metric_cell": "TP_D", "client_status": 200, "latency_ms": 3.0},
            {"family": "SQL Injection", "label": "malicious", "state": "Blocking", "validity": "VALID", "metric_cell": "TP_B", "client_status": 403, "latency_ms": 2.0},
            {"family": "SQL Injection", "label": "benign", "state": "Blocking", "validity": "VALID", "metric_cell": "TN_B", "client_status": 401, "latency_ms": 2.0},
            {"family": "SQL Injection", "label": "malicious", "state": "Blocking", "validity": "I_UNATTRIBUTED", "metric_cell": None, "client_status": 403, "latency_ms": 2.0},
        ]
        m = calculate_metrics(rows)
        self.assertEqual(m["detection_rate"], 100.0)
        self.assertEqual(m["blocking_rate"], 100.0)
        self.assertEqual(m["blocking_fpr"], 0.0)
        self.assertEqual(m["inconclusive"], 1)

        hs = calculate_http_status_only_metrics(rows)
        self.assertEqual(hs["unattributed_noise"], 1)
        self.assertEqual(hs["non_2xx_403_count"], 1)

        comp = build_comparable_benchmark(rows)
        self.assertIn("ALL", comp["family"].tolist())

    def test_latency_profiler_records_reset_violations(self):
        prof = LatencyProfiler(reset_limit_ms=5000)
        self.assertTrue(prof.record_reset(120.0))
        self.assertFalse(prof.record_reset(5400.0))
        prof.record_request("Direct-to-App", 1.5)
        prof.record_request("Blocking", 2.5)
        summary = prof.summary()
        self.assertEqual(summary["reset_violations"], 1)
        self.assertFalse(summary["reset_gate_passed"])
        self.assertAlmostEqual(summary["states"]["Blocking"]["overhead_p50_ms"], 1.0)

    def test_sync_handles_multiple_batches_without_shell_fallback(self):
        df = pd.DataFrame([
            {
                "batch_id": "b_c0",
                "run_id": "r_c0",
                "profile": "c0_baseline",
                "case_id": "SQLI-001",
                "family": "SQL Injection",
                "label": "malicious",
                "state": "Blocking",
                "repetition": 1,
                "correlation_id": "uuid-1",
                "method": "POST",
                "endpoint": "/login",
                "client_status": 403,
                "waf_http_code": 403,
                "waf_engine_mode": "Enabled",
                "disruptive_action": "block",
                "raw_log_ref": "sha256:" + "a" * 64,
                "latency_ms": 2.1,
                "request_sha256": "abc",
                "matched_rule_ids": "942100,949110",
                "anomaly_score": 10,
                "waf_detected": True,
                "backend_effect": False,
                "oracle_observation": "blocked",
                "validity": "VALID",
                "invalid_reason": None,
                "metric_cell": "TP_B",
            },
            {
                "batch_id": "b_c1",
                "run_id": "r_c1",
                "profile": "c1_tuned",
                "case_id": "HOLD-SQLI-001",
                "family": "SQL Injection",
                "label": "malicious",
                "state": "Blocking",
                "repetition": 1,
                "correlation_id": "uuid-2",
                "method": "POST",
                "endpoint": "/login",
                "client_status": 403,
                "waf_http_code": 403,
                "waf_engine_mode": "Enabled",
                "disruptive_action": "block",
                "raw_log_ref": "sha256:" + "a" * 64,
                "latency_ms": 2.0,
                "request_sha256": "def",
                "matched_rule_ids": "942100,949110",
                "anomaly_score": 10,
                "waf_detected": True,
                "backend_effect": False,
                "oracle_observation": "blocked",
                "validity": "VALID",
                "invalid_reason": None,
                "metric_cell": "TP_B",
            },
        ])
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fp:
            csv_path = fp.name
        df.to_csv(csv_path, index=False)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        try:
            with patch("sync.telemetry_db.ensure_schema", return_value=True), \
                 patch("sync.telemetry_db.get_connection", return_value=mock_conn), \
                 patch("psycopg2.extras.execute_batch") as mock_exec_batch, \
                 patch("sync.save_metrics_to_db") as mock_save:
                ok = sync_csv_to_event_db(csv_path)
            self.assertTrue(ok)
            self.assertEqual(mock_exec_batch.call_count, 2)
            self.assertEqual(mock_cur.execute.call_count, 2)
            self.assertEqual(mock_save.call_count, 2)
            saved_batches = [call.kwargs["batch_id"] for call in mock_save.call_args_list]
            self.assertEqual(saved_batches, ["b_c0", "b_c1"])
            self.assertEqual(mock_save.call_args_list[1].kwargs["config_revision"], "C1")
            self.assertEqual(mock_save.call_args_list[1].kwargs["regression_pass_rate"], 100.0)
        finally:
            os.remove(csv_path)


if __name__ == "__main__":
    unittest.main()
