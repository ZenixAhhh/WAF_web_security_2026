"""Unit tests for ModSecurity v3 serial JSON log parser and telemetry worker."""

import json
import os
import sys
import tempfile
import unittest

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(TEST_DIR)
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from telemetry.log_parser import (
    extract_scores,
    identify_root_rule,
    is_valid_detection_rule,
    parse_audit_record,
)
from telemetry.worker import _LogFollower, process_app_line, process_audit_line


class TestLogParser(unittest.TestCase):
    def test_valid_detection_rule_filters_meta_and_config_rules(self):
        for non_det in (949110, 959100, 980130, 980140, 980170, 1000005, 1000100, 900000, 901100):
            self.assertFalse(is_valid_detection_rule(non_det), f"{non_det} should not be a detection rule")
        for det in (942100, 941100, 930100, 1000001):
            self.assertTrue(is_valid_detection_rule(det), f"{det} should be a valid detection rule")
        self.assertFalse(is_valid_detection_rule("not-an-int"))

    def test_blocking_sqli_record(self):
        record = json.dumps({
            "transaction": {
                "client_ip": "127.0.0.1",
                "unique_id": "tx-sqli-1",
                "interrupted": True,
                "request": {
                    "method": "POST",
                    "uri": "/login",
                    "headers": {"X-Request-ID": "cid-sqli-1", "Content-Type": "application/json"},
                },
                "response": {"http_code": 403},
                "producer": {"secrules_engine": "Enabled"},
                "messages": [
                    {
                        "message": "SQL Injection Attack Detected via libinjection",
                        "details": {
                            "ruleId": "942100",
                            "data": "Matched Data: s&1c found within ARGS:json.username: admin'-- ",
                            "severity": "2",
                        },
                    },
                    {
                        "message": "Inbound Anomaly Score Exceeded (Total Score: 10)",
                        "details": {"ruleId": "949110", "data": ""},
                    },
                ],
            }
        })
        parsed = parse_audit_record(record)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["correlation_id"], "cid-sqli-1")
        self.assertEqual(parsed["matched_rule_ids"], [942100, 949110])
        self.assertEqual(parsed["root_rule_id"], 942100)
        self.assertEqual(parsed["inbound_score"], 10)
        self.assertEqual(parsed["disruptive_action"], "block")
        self.assertEqual(parsed["waf_matched_variable"], "ARGS:json.username")

    def test_detection_only_with_backend_403_is_not_waf_block(self):
        record = json.dumps({
            "transaction": {
                "unique_id": "tx-det-403",
                "request": {"method": "POST", "uri": "/fetch", "headers": {"X-Request-ID": "cid-det-403"}},
                "response": {"http_code": 403},
                "producer": {"secrules_engine": "DetectionOnly"},
                "messages": [],
            }
        })
        parsed = parse_audit_record(record)
        self.assertEqual(parsed["disruptive_action"], "allow")
        self.assertEqual(parsed["inbound_score"], 0)

    def test_blocking_403_without_waf_rules_or_interrupted_is_not_waf_block(self):
        record = json.dumps({
            "transaction": {
                "unique_id": "tx-app-403",
                "request": {"method": "POST", "uri": "/fetch", "headers": {"X-Request-ID": "cid-app-403"}},
                "response": {"http_code": 403},
                "producer": {"secrules_engine": "Enabled"},
                "messages": [],
            }
        })
        parsed = parse_audit_record(record)
        self.assertEqual(parsed["disruptive_action"], "none")

    def test_subthreshold_rule_hit_extracts_severity_score(self):
        messages = [
            {
                "message": "Numeric IP Host header",
                "details": {"ruleId": "920350", "severity": "4", "data": "Matched Data: 127.0.0.1"},
            }
        ]
        inbound, outbound = extract_scores(messages)
        self.assertEqual(inbound, 3)
        self.assertEqual(outbound, 0)
        root_id, _, _, _ = identify_root_rule(messages)
        self.assertEqual(root_id, 920350)

    def test_custom_ssrf_rule_1000001_parsed(self):
        record = json.dumps({
            "transaction": {
                "unique_id": "tx-ssrf-1",
                "is_interrupted": True,
                "request": {"method": "POST", "uri": "/fetch", "headers": {"x-request-id": "cid-ssrf-1"}},
                "response": {"http_code": 403},
                "producer": {"secrules_engine": "Enabled"},
                "messages": [
                    {"message": "SSRF Attempt to Internal Metadata Service Detected", "details": {"ruleId": "1000001", "data": ""}},
                    {"message": "Inbound Anomaly Score Exceeded (Total Inbound Score: 5)", "details": {"ruleId": "949110", "data": ""}},
                ],
            }
        })
        parsed = parse_audit_record(record)
        self.assertEqual(parsed["root_rule_id"], 1000001)
        self.assertEqual(parsed["inbound_score"], 5)
        self.assertEqual(parsed["disruptive_action"], "block")

    def test_malformed_and_partial_lines_handled(self):
        self.assertIsNone(parse_audit_record(""))
        self.assertIsNone(parse_audit_record("{broken json"))
        self.assertIsNone(parse_audit_record('{"no_transaction": true}'))

        with tempfile.NamedTemporaryFile("wb", delete=False) as fp:
            path = fp.name
            fp.write(b'{"transaction": {"unique_id": "1", "request": {"headers": {"X-Request-ID": "p1"}}')

        seen = []
        try:
            follower = _LogFollower(path, lambda line, persist: (seen.append(line), True), persist_db=False, continuous=True)
            n1, ok1 = follower.poll()
            self.assertTrue(ok1)
            self.assertEqual(n1, 0)
            self.assertEqual(seen, [])

            with open(path, "ab") as fp:
                fp.write(b', "response": {"http_code": 200}, "producer": {"secrules_engine": "DetectionOnly"}, "messages": []}}\n')

            n2, ok2 = follower.poll()
            self.assertTrue(ok2)
            self.assertEqual(n2, 1)
            self.assertEqual(len(seen), 1)
            parsed, ok_parse = process_audit_line(seen[0], persist_db=False)
            self.assertTrue(ok_parse)
            self.assertEqual(parsed["correlation_id"], "p1")
            follower.close()
        finally:
            os.remove(path)

    def test_process_app_line_filters_non_app_tiers(self):
        entry, ok = process_app_line(json.dumps({"tier": "vulnerable-app", "correlation_id": "app-1", "status": 200}), persist_db=False)
        self.assertTrue(ok)
        self.assertEqual(entry["correlation_id"], "app-1")
        other, ok2 = process_app_line(json.dumps({"tier": "other", "correlation_id": "x"}), persist_db=False)
        self.assertTrue(ok2)
        self.assertIsNone(other)


if __name__ == "__main__":
    unittest.main()
