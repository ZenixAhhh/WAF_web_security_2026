"""Schema and coverage validation tests for corpus/smoke_cases.json."""

import json
from pathlib import Path

CORPUS_PATH = Path(__file__).resolve().parents[1] / "corpus" / "smoke_cases.json"
REQUIRED_KEYS = {"case_id", "family", "label", "method", "endpoint", "headers", "body", "description"}
VALID_LABELS = {"malicious", "benign", "edge"}
VALID_METHODS = {"GET", "POST"}
EXPECTED_FAMILIES = {"SQL Injection", "Reflected XSS", "Path Traversal", "SSRF"}


def _load_cases():
    data = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list) and len(data) > 0
    return data


def test_unique_ids_and_required_fields():
    cases = _load_cases()
    seen = set()
    for case in cases:
        assert REQUIRED_KEYS.issubset(case.keys()), f"Missing keys in {case}"
        assert case["case_id"] not in seen, f"Duplicate case_id: {case['case_id']}"
        seen.add(case["case_id"])
        assert case["label"] in VALID_LABELS
        assert case["method"] in VALID_METHODS
        assert case["endpoint"].startswith("/")
        assert isinstance(case["headers"], dict)
        assert isinstance(case["body"], str)


def test_family_and_edge_coverage():
    cases = _load_cases()
    for fam in EXPECTED_FAMILIES:
        labels = {c["label"] for c in cases if c["family"] == fam}
        assert "malicious" in labels, f"Missing malicious case for {fam}"
        assert "benign" in labels, f"Missing benign case for {fam}"
    edge_cases = [c for c in cases if c["label"] == "edge"]
    assert len(edge_cases) >= 2, "Expected at least 2 edge cases for C0/C1 false-positive tuning demo"


def test_json_bodies_are_valid_json():
    cases = _load_cases()
    for case in cases:
        content_type = {k.lower(): v for k, v in case["headers"].items()}.get("content-type", "")
        if "application/json" in content_type.lower():
            parsed = json.loads(case["body"])
            assert isinstance(parsed, dict), f"Body for {case['case_id']} must be a JSON object"
