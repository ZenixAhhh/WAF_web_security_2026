"""Unit tests for scripts.audit_parser."""

import json

from scripts.audit_parser import parse_audit_lines, parse_audit_record


def _sample_sqli_blocking() -> str:
    return json.dumps({
        "transaction": {
            "unique_id": "txn-sqli-1",
            "is_interrupted": True,
            "request": {
                "method": "POST",
                "uri": "/login",
                "headers": {
                    "Host": "localhost:8080",
                    "Content-Type": "application/json",
                    "X-Request-ID": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
                },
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
                    "details": {"ruleId": "949110", "data": "", "severity": "0"},
                },
            ],
        }
    })


def _sample_xss_detection_only() -> str:
    return json.dumps({
        "transaction": {
            "unique_id": "txn-xss-1",
            "request": {
                "method": "GET",
                "uri": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                "headers": {"X-Request-ID": "c0ffee00-0000-4000-8000-000000000001"},
            },
            "response": {"http_code": 200},
            "producer": {"secrules_engine": "DetectionOnly"},
            "messages": [
                {
                    "message": "XSS Attack Detected via libinjection",
                    "details": {
                        "ruleId": "941100",
                        "data": "Matched Data: XSS data found within ARGS:q: <script>alert(1)</script>",
                    },
                },
                {
                    "message": "Inbound Anomaly Score Exceeded (Total Score: 15)",
                    "details": {"ruleId": "949110", "data": ""},
                },
                {
                    "message": "Outbound Anomaly Score Exceeded (Total Score: 4)",
                    "details": {"ruleId": "959100", "data": ""},
                },
            ],
        }
    })


def _sample_ssrf_custom_rule() -> str:
    return json.dumps({
        "transaction": {
            "unique_id": "txn-ssrf-1",
            "is_interrupted": True,
            "request": {
                "method": "POST",
                "uri": "/fetch",
                "headers": {"X-Request-ID": "11111111-2222-3333-4444-555555555555"},
            },
            "response": {"http_code": 403},
            "producer": {"secrules_engine": "Enabled"},
            "messages": [
                {
                    "message": "SSRF Attempt to Internal Metadata Service Detected",
                    "details": {
                        "ruleId": "1000001",
                        "data": "http://mock-internal:8080/metadata",
                    },
                }
            ],
        }
    })


def _sample_benign() -> str:
    return json.dumps({
        "transaction": {
            "unique_id": "txn-benign-1",
            "request": {
                "method": "GET",
                "uri": "/search?q=hello",
                "headers": {"x-request-id": "b1234567-89ab-cdef-0123-456789abcdef"},
            },
            "response": {"http_code": 200},
            "producer": {"secrules_engine": "DetectionOnly"},
            "messages": [],
        }
    })


def test_parse_sqli_blocking():
    rec = parse_audit_record(_sample_sqli_blocking())
    assert rec is not None
    assert rec["correlation_id"] == "f47ac10b-58cc-4372-a567-0e02b2c3d479"
    assert rec["matched_rule_ids"] == [942100, 949110]
    assert rec["root_rule_id"] == 942100
    assert rec["inbound_score"] == 10
    assert rec["outbound_score"] == 0
    assert rec["disruptive_action"] == "block"
    assert rec["waf_engine_mode"] == "Enabled"
    assert rec["waf_http_code"] == 403
    assert rec["waf_matched_variable"] == "ARGS:json.username"


def test_parse_xss_detection_only():
    rec = parse_audit_record(_sample_xss_detection_only())
    assert rec is not None
    assert rec["inbound_score"] == 15
    assert rec["outbound_score"] == 4
    assert rec["disruptive_action"] == "allow"
    assert rec["root_rule_id"] == 941100
    assert rec["waf_matched_variable"] == "ARGS:q"


def test_parse_custom_ssrf_rule():
    rec = parse_audit_record(_sample_ssrf_custom_rule())
    assert rec is not None
    assert rec["root_rule_id"] == 1000001
    assert rec["inbound_score"] >= 5
    assert rec["disruptive_action"] == "block"


def test_parse_benign_lowercase_header():
    rec = parse_audit_record(_sample_benign())
    assert rec is not None
    assert rec["correlation_id"] == "b1234567-89ab-cdef-0123-456789abcdef"
    assert rec["inbound_score"] == 0
    assert rec["disruptive_action"] == "allow"
    assert rec["root_rule_id"] is None


def test_parse_malformed_inputs():
    assert parse_audit_record("") is None
    assert parse_audit_record("   ") is None
    assert parse_audit_record("{bad json") is None
    assert parse_audit_record('{"foo": "bar"}') is None
    assert parse_audit_record("[1, 2, 3]") is None


def test_parse_audit_lines_skips_invalid():
    lines = [
        "not json",
        _sample_sqli_blocking(),
        "",
        _sample_benign(),
    ]
    result = parse_audit_lines(lines)
    assert len(result) == 2
    assert "f47ac10b-58cc-4372-a567-0e02b2c3d479" in result
    assert "b1234567-89ab-cdef-0123-456789abcdef" in result
