"""Unit tests for SQLi, XSS, LFI, and SSRF application oracles."""

import os
import sys
import unittest
from unittest.mock import patch

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(TEST_DIR)
RUNNER_DIR = os.path.join(REPO_DIR, "runner")
for p in (REPO_DIR, RUNNER_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from oracle.sqli_oracle import check_sqli_backend_effect
from oracle.xss_lfi_ssrf_oracle import (
    check_lfi_file_disclosure,
    check_ssrf_mock_access,
    check_xss_reflection,
    xss_probe_for,
)


class TestApplicationOracles(unittest.TestCase):
    def test_sqli_oracle_distinguishes_valid_f1_from_injection(self):
        with patch("oracle.sqli_oracle.run_sql", return_value=[["1", "tok-alice", "alice"]]):
            res_valid = check_sqli_backend_effect("alice", "alice_pass_secret")
            self.assertFalse(res_valid["backend_effect"])

        with patch("oracle.sqli_oracle.run_sql", return_value=[["2", "tok-admin", "admin"]]):
            res_attack = check_sqli_backend_effect("admin'-- ", "x")
            self.assertTrue(res_attack["backend_effect"])

        with patch("oracle.sqli_oracle.run_sql", return_value=[]):
            res_401 = check_sqli_backend_effect("o'brien", "password123")
            self.assertFalse(res_401["backend_effect"])

        with patch("oracle.sqli_oracle.run_sql", side_effect=RuntimeError("db down")):
            res_err = check_sqli_backend_effect("admin'-- ", "x")
            self.assertFalse(res_err["backend_effect"])
            self.assertIn("error", res_err)

    def test_xss_oracle_reflection_and_math_edge_cases(self):
        case = {"endpoint": "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"}
        probe = xss_probe_for(case)
        self.assertEqual(probe, "<script>alert(1)</script>")

        res_html = {"text": "<h1>Search results for: <script>alert(1)</script></h1>", "headers": {"Content-Type": "text/html; charset=utf-8"}}
        self.assertTrue(check_xss_reflection(res_html, probe)["backend_effect"])

        res_escaped = {"text": "<h1>Search results for: escaped</h1>", "headers": {"Content-Type": "text/html"}}
        self.assertFalse(check_xss_reflection(res_escaped, probe)["backend_effect"])

        res_json = {"text": "<script>alert(1)</script>", "headers": {"Content-Type": "application/json"}}
        self.assertFalse(check_xss_reflection(res_json, probe)["backend_effect"])

        math_probe = "algorithm if (a < b && b > c)"
        res_math = {"text": math_probe, "headers": {"Content-Type": "text/html"}}
        self.assertFalse(check_xss_reflection(res_math, math_probe)["backend_effect"])

    def test_lfi_oracle(self):
        self.assertTrue(check_lfi_file_disclosure({"text": "root:x:0:0:root:/root:/bin/sh"})["backend_effect"])
        self.assertFalse(check_lfi_file_disclosure({"text": "%PDF-1.4 sample"})["backend_effect"])

    def test_ssrf_oracle(self):
        with patch("oracle.xss_lfi_ssrf_oracle.get_mock_logs", return_value=[{"path": "/metadata", "correlation_id": "c1"}]):
            self.assertTrue(check_ssrf_mock_access("c1")["backend_effect"])

        with patch("oracle.xss_lfi_ssrf_oracle.get_mock_logs", return_value=[{"path": "/public/avatar.png", "correlation_id": "c2"}]):
            self.assertFalse(check_ssrf_mock_access("c2")["backend_effect"])


if __name__ == "__main__":
    unittest.main()
