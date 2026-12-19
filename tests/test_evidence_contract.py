"""Offline counterexamples. No HTTP traffic or live benchmark data in these tests."""
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest

from telemetry.correlation import correlate_event, calculate_batch_metrics, apply_baseline_gate
from telemetry.log_parser import parse_audit_record
from runner.report import calculate_metrics, mark_flaky, generate_cumulative_time_series

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
import manager
from sync import _to_verdict, _prepare_row_tuple, sync_csv_to_event_db


def outcome(status=403, action="block", effect=False, engine="Enabled", cid="abc"):
    return correlate_event(
        {"correlation_id": "abc", "label": "malicious", "client_status": status},
        {"correlation_id": cid, "waf_engine_mode": engine, "waf_http_code": status,
         "disruptive_action": action, "matched_rule_ids": [942100], "inbound_score": 5},
        {"backend_effect": effect}, "Blocking")


@pytest.mark.parametrize("status,action,effect,cell,validity", [
    (403, "block", False, "TP_B", "VALID"),
    (403, "block", True, "FN_B_STAR", "VALID"),
    (403, "allow", False, None, "I_UNATTRIBUTED"),
    (403, "block", None, None, "I_ORACLE"),
    (200, "allow", False, None, "I_BASELINE_CONFLICT"),
    (200, "allow", True, "FN_B", "VALID"),
    (503, "allow", False, None, "E_HEALTH"),
])
def test_decision(status, action, effect, cell, validity):
    row = outcome(status, action, effect)
    assert (row["metric_cell"], row["validity"]) == (cell, validity)
    assert _to_verdict(validity, cell) == row["verdict"]


def test_excluded_and_failed_rows_never_inflate_br():
    rows = [outcome(), outcome(effect=True), outcome(effect=None), outcome(cid="wrong")]
    for calc in (calculate_metrics, calculate_batch_metrics):
        result = calc(rows)
        assert (result["blocking_rate"], result["fn_b"]) == (50.0, 1)
    assert rows[1]["verdict"] == "FAIL"
    assert rows[2]["backend_effect"] is None
    assert rows[3]["validity"] == "E_CORRELATION"
    assert outcome(engine="DetectionOnly")["validity"] == "E_MODE"
    assert _to_verdict("VALID", "PENDING_TELEMETRY") != "PASS"


def test_no_baseline_or_unstable_repetitions_are_excluded():
    rows = [dict(outcome(), batch_id="a", case_id="c")]
    assert apply_baseline_gate(rows)[0]["metric_cell"] is None
    rows = [dict(outcome(effect=x), case_id="c") for x in (False, False, True)]
    mark_flaky(rows)
    assert all(r["validity"] == "I_UNSTABLE" and r["metric_cell"] is None for r in rows)
    assert calculate_metrics(rows)["blocking_rate"] is None


@pytest.mark.parametrize("txn", [[], [1], "string", {"request": 1}, {"messages": ["bad"]},
                                  {"request": {"headers": []}}, {"messages": [{"details": 1}]}])
def test_malformed_telemetry(txn):
    assert parse_audit_record(json.dumps({"transaction": txn})) is None


def test_parser_does_not_turn_403_and_rule_into_deny():
    txn = {"producer": {"secrules_engine": "Enabled"}, "response": {"http_code": 403},
           "messages": [{"details": {"ruleId": "942100"}}, {"details": {"ruleId": "949110"}}]}
    for value, expected in ((False, "allow"), (True, "block"), (None, "none")):
        txn["is_interrupted"] = value
        assert parse_audit_record(json.dumps({"transaction": txn}))["disruptive_action"] == expected


def test_excluded_rows_preserve_nulls():
    row = pd.Series({"state": "Blocking", "validity": "I_ORACLE", "client_status": 403,
                     "backend_effect": None, "metric_cell": "TP_B", "waf_detected": True})
    data = _prepare_row_tuple(row)
    assert data[16] == "none" and data[18] is None and data[19] is None
    assert data[-2:] == ("INCONCLUSIVE", None)


def test_unattributed_historical_csv_rejected_before_db(tmp_path):
    path = tmp_path / "legacy.csv"
    pd.DataFrame([{"correlation_id": "x", "metric_cell": "TP_B"}]).to_csv(path, index=False)
    assert sync_csv_to_event_db(str(path)) is False


def test_undefined_rate_is_not_a_perfect_score():
    series = generate_cumulative_time_series([outcome(), outcome(effect=True)])
    assert pd.isna(series["cum_dr"].iloc[0])
    assert series["cum_br"].iloc[-1] == 50


def test_docker_timeout():
    with patch.object(manager.shutil, "which", return_value="/usr/bin/docker"), patch.object(
            manager.subprocess, "run", side_effect=subprocess.TimeoutExpired("docker", 1)):
        assert manager._run_docker_cmd(["docker", "ps"]).returncode == 124
