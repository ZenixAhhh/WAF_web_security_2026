import json
from argparse import Namespace
from uuid import uuid4

import pytest

from cli.commands.site_report import analyze, run


def capture(tmp_path, rows):
    edge = tmp_path / "edge"
    edge.write_text("".join(json.dumps(row)+"\n" for row in rows))
    return Namespace(har=None, edge=edge, app=None, waf=None, host="localhost", environment="lab")


def record():
    return dict(host="localhost", timestamp="2026-12-19T00:00:00Z", status=403,
                correlation_id=str(uuid4()), elapsed_ms=3)


def test_ambiguous_ids(tmp_path):
    a = record()
    args = capture(tmp_path, [a, a, dict(a, host="elsewhere"), dict(a, status=0)])
    args.app = tmp_path / "receipt"
    args.app.write_text(json.dumps(a))
    result = analyze(args)
    assert result["counts"]["ambiguous_id"] == 2
    assert result["counts"]["http_responses"] == 2
    assert all(r["app_receipt"] is None for r in result["observations"])
    assert result["BR"] is None


def test_waf_receipt_is_not_protection(tmp_path):
    a = record()
    args = capture(tmp_path, [a])
    args.waf = tmp_path / "audit"
    args.app = tmp_path / "application"
    args.app.write_text(json.dumps(a))
    event = dict(a, waf_engine_mode="Enabled", waf_http_code=403, disruptive_action="block")
    args.waf.write_text(json.dumps(event))
    result = analyze(args)
    assert result["counts"]["deny_with_app_receipt"] == 1
    assert result["BR"] is None
    args.waf.write_text(json.dumps(dict(event, waf_http_code=200)))
    assert analyze(args)["counts"]["audit_status_conflict"] == 1
    args.waf.write_text((json.dumps(event)+"\n")*2)
    assert analyze(args)["observations"][0]["audit_action"] is None


def test_har_redaction(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    args = capture(tmp_path, [])
    args.har, args.edge = args.edge, None
    args.har.write_text(json.dumps({"log": {"entries": [
        {"request": {"url": "https://localhost/?token=private123"},
         "response": {"status": 403, "content": {"text": "private123"}},
         "time": t, "startedDateTime": "2026-12-19T08:00:00+07:00"} for t in (1, 5, -1)]}}))
    run(args)
    data = next(tmp_path.rglob("evidence.json")).read_text()
    assert "private123" not in data
    result = json.loads(data)
    assert result["p50_ms"] == 3 and result["p95_ms"] == 4.8
    assert result["counts"]["missing_duration"] == 1
    assert result["BR"] is None and result["observations"][0]["audit_action"] is None


def test_no_observations(tmp_path):
    with pytest.raises(ValueError):
        analyze(capture(tmp_path, []))
