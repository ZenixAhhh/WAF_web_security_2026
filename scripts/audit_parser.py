#!/usr/bin/env python3
"""Minimal stdlib-only parser for ModSecurity v3 serial JSON audit logs."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

INBOUND_EVAL_RULE = 949110
OUTBOUND_EVAL_RULE = 959100
META_RULES = {INBOUND_EVAL_RULE, OUTBOUND_EVAL_RULE, 980130, 980140, 980170}
NON_DETECTION_RULE_IDS = META_RULES | {1000005, 1000100}

_TOTAL_SCORE = re.compile(r"Total (?:Inbound |Outbound )?Score:\s*(\d+)", re.IGNORECASE)
_MATCHED_VAR = re.compile(r"found within ([A-Z_]+(?::[^:\s]+)?)")
_MATCH_AGAINST_VAR = re.compile(r"against variable `([^']+)'")

_SEVERITY_POINTS = {
    "2": 5,
    "CRITICAL": 5,
    "3": 4,
    "ERROR": 4,
    "4": 3,
    "WARNING": 3,
    "5": 2,
    "NOTICE": 2,
    "6": 1,
    "INFO": 1,
}


def is_valid_detection_rule(rule_id: Any) -> bool:
    """Return True if rule_id is a CRS or custom detection rule (not meta/config)."""
    try:
        rid = int(rule_id)
    except (TypeError, ValueError):
        return False
    if rid in NON_DETECTION_RULE_IDS:
        return False
    if 900000 <= rid <= 911999:
        return False
    return True


def _message_text(msg: Dict[str, Any]) -> str:
    details = msg.get("details", {}) or {}
    return f"{msg.get('message', '')} {details.get('data', '')}"


def _rule_id(msg: Dict[str, Any]) -> Optional[int]:
    raw = (msg.get("details", {}) or {}).get("ruleId")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def extract_scores(messages: List[Dict[str, Any]]) -> Tuple[int, int]:
    """Extract (inbound_score, outbound_score) from ModSecurity rule messages."""
    inbound, outbound = 0, 0
    fallback_inbound = 0
    for msg in messages:
        match = _TOTAL_SCORE.search(_message_text(msg))
        if match:
            score = int(match.group(1))
            rid = _rule_id(msg)
            text = msg.get("message", "").lower()
            if rid == OUTBOUND_EVAL_RULE or "outbound" in text:
                outbound = max(outbound, score)
            else:
                inbound = max(inbound, score)
            continue

        rid = _rule_id(msg)
        if is_valid_detection_rule(rid):
            details = msg.get("details", {}) or {}
            sev_raw = str(details.get("severity") or "").strip().upper()
            pts = _SEVERITY_POINTS.get(sev_raw, 0)
            if pts == 0 and rid is not None and rid >= 1000000:
                msg_lower = _message_text(msg).lower()
                if any(tok in msg_lower for tok in ("attack", "ssrf", "block", "attempt", "detected")):
                    pts = 5
            fallback_inbound += pts

    if inbound == 0 and fallback_inbound > 0:
        inbound = fallback_inbound
    return inbound, outbound


def identify_root_rule(messages: List[Dict[str, Any]]) -> Tuple[Optional[int], Optional[str], Optional[str], Optional[str]]:
    """Identify (root_rule_id, root_rule_name, payload_snippet, matched_variable)."""
    root: Tuple[Optional[int], Optional[str], Optional[str], Optional[str]] = (None, None, None, None)
    for msg in messages:
        rule_id = _rule_id(msg)
        if rule_id is None or not is_valid_detection_rule(rule_id):
            continue
        details = msg.get("details", {}) or {}
        data = details.get("data")
        variable = details.get("variable")
        if not variable:
            found = _MATCHED_VAR.search(data or "") or _MATCH_AGAINST_VAR.search(details.get("match") or "")
            variable = found.group(1) if found else None
        candidate = (rule_id, details.get("ruleName") or msg.get("message"), data, variable)
        if 930000 <= rule_id <= 944999:
            return candidate
        if root[0] is None:
            root = candidate
    return root


def parse_audit_record(json_str: str) -> Optional[Dict[str, Any]]:
    """Parse one ModSecurity v3 serial JSON audit line into a normalized dict."""
    if not json_str or not json_str.strip():
        return None

    try:
        data = json.loads(json_str.strip())
    except (json.JSONDecodeError, ValueError):
        return None

    txn = data.get("transaction", {}) if isinstance(data, dict) else {}
    if not isinstance(txn, dict) or not txn:
        return None

    for key in ("request", "response", "producer"):
        if not isinstance(txn.get(key, {}), dict):
            return None
    req = txn.get("request", {}) or {}
    headers = req.get("headers", {}) or {}
    if not isinstance(headers, dict):
        return None
    messages = txn.get("messages", []) or []
    if not isinstance(messages, list):
        return None
    for msg in messages:
        if not isinstance(msg, dict) or not isinstance(msg.get("details", {}), dict):
            return None
        if not isinstance(msg.get("message", ""), str):
            return None
        if any(not isinstance(msg.get("details", {}).get(k, ""), str) for k in ("match", "data")):
            return None

    raw_log_ref = "sha256:" + hashlib.sha256(json_str.strip().encode("utf-8")).hexdigest()
    waf_txn_id = txn.get("unique_id") or txn.get("transaction_id")

    correlation_id = None
    for k, v in headers.items():
        if k.lower() == "x-request-id":
            correlation_id = v.strip() if isinstance(v, str) and len(v) <= 64 else None
            break

    matched_rule_ids: List[int] = []
    for msg in messages:
        rid = _rule_id(msg)
        if rid is not None and rid not in matched_rule_ids:
            matched_rule_ids.append(rid)

    root_id, root_name, payload_snippet, matched_var = identify_root_rule(messages)
    inbound_score, outbound_score = extract_scores(messages)

    producer = txn.get("producer", {}) or {}
    engine_mode = producer.get("secrules_engine")
    waf_http_code = (txn.get("response", {}) or {}).get("http_code")
    legacy_action = str(producer.get("action", "")).lower()
    interrupted = txn.get("is_interrupted", txn.get("interrupted"))
    explicitly_denied = interrupted is True or (
        interrupted is None and legacy_action in ("interrupted", "block", "deny")
    )
    if engine_mode == "Enabled" and explicitly_denied:
        disruptive_action = "block"
    elif interrupted is False or engine_mode == "DetectionOnly" or legacy_action == "allow":
        disruptive_action = "allow"
    else:
        disruptive_action = "none"

    return {
        "waf_txn_id": waf_txn_id,
        "correlation_id": correlation_id,
        "matched_rule_ids": matched_rule_ids,
        "root_rule_id": root_id,
        "root_rule_name": root_name,
        "inbound_score": inbound_score,
        "outbound_score": outbound_score,
        "disruptive_action": disruptive_action,
        "waf_engine_mode": engine_mode,
        "waf_http_code": waf_http_code,
        "waf_matched_variable": matched_var,
        "waf_payload_snippet": payload_snippet,
        "raw_log_ref": raw_log_ref,
        "method": req.get("method"),
        "uri": req.get("uri"),
    }


def parse_audit_lines(lines: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Parse multiple JSON audit lines into a {correlation_id: parsed_record} map."""
    by_cid: Dict[str, Dict[str, Any]] = {}
    for line in lines:
        rec = parse_audit_record(line)
        if rec and rec.get("correlation_id"):
            by_cid[rec["correlation_id"]] = rec
    return by_cid


def _format_summary(rec: Dict[str, Any]) -> str:
    rules = ",".join(str(r) for r in rec["matched_rule_ids"]) or "-"
    cid = rec["correlation_id"] or "-"
    return (
        f"{rec['method'] or '?':<5} {rec['uri'] or '-':<40} "
        f"code={rec['waf_http_code']} engine={rec['waf_engine_mode'] or '?':<13} "
        f"action={rec['disruptive_action']:<5} score={rec['inbound_score']:<3} "
        f"rules=[{rules}] id={cid}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true", help="Read JSON audit lines from stdin")
    parser.add_argument("--file", type=Path, help="Read JSON audit lines from a file")
    parser.add_argument("--json", action="store_true", help="Output parsed records as JSON lines")
    args = parser.parse_args()

    if args.file:
        lines: Iterable[str] = args.file.read_text(encoding="utf-8", errors="replace").splitlines()
    elif args.stdin or not sys.stdin.isatty():
        lines = sys.stdin
    else:
        parser.print_help()
        return

    count = 0
    for line in lines:
        rec = parse_audit_record(line)
        if not rec:
            continue
        count += 1
        if args.json:
            print(json.dumps(rec))
        else:
            print(_format_summary(rec))
    if count == 0 and not args.json:
        print("No valid ModSecurity JSON audit records found.")


if __name__ == "__main__":
    main()
