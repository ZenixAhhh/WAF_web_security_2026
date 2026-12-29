import pytest

from scripts.demo_waf import ROOT, check, load_cases


@pytest.mark.parametrize("engine,status,action,passes", [
    (None, 401, None, True),
    (None, 200, None, False),
    ("DetectionOnly", 401, "allow", True),
    ("DetectionOnly", 200, "allow", False),
    ("DetectionOnly", 401, "block", False),
    ("Enabled", 403, "block", True),
    ("Enabled", 401, "allow", False),
])
def test_login_response_and_waf_action(engine, status, action, passes):
    cases = load_cases(ROOT / "corpus/smoke_cases.json")
    case = next(c for c in cases if c["case_id"] == "SQLI-002")
    row = {"case": case, "status": status, "error": None}
    if engine:
        row["audit"] = {
            "waf_engine_mode": engine, "waf_http_code": status, "method": "POST",
            "disruptive_action": action, "matched_rule_ids": [942100, 949110],
            "root_rule_id": 942100, "inbound_score": 5,
        }
    issue = check(row, engine, "c0", 5, audited=bool(engine), direct=engine is None)
    assert (issue is None) == passes
