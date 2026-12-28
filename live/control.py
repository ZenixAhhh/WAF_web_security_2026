"""Bounded, read-only audit view and versioned policy editor."""
import json
from datetime import datetime, timedelta, timezone
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.request import urlopen

from audit_parser import parse_audit_record

ROOT = Path("/policy")
ACTIVE = ROOT / "active"
LOCK = threading.Lock()


def policy():
    lines = ACTIVE.read_text().splitlines()
    rev, mode, score = lines[0].split()
    rules = []
    for line in lines[1:]:
        number, field, action, word = line.split()
        rules.append({"id": int(number), "field": field, "action": action, "word": word})
    return {"rev": rev, "mode": mode, "threshold": int(score), "rules": rules}


def apply(data):
    with LOCK:
        if not isinstance(data, dict) or data.get("rev") != policy()["rev"]:
            return 409, {"error": "Policy changed. Reload the active version first."}
        if any((ROOT / p).exists() for p in ("pending", "candidate")):
            return 409, {"error": "A policy update is in progress."}
        mode, score, rules = data["mode"], data["threshold"], data["rules"]
        if mode not in ("On", "DetectionOnly") or type(score) is not int or not 1 <= score <= 20:
            return 400, {"error": "Select a mode. Set the threshold to a whole number from 1 to 20."}
        if not isinstance(rules, list) or len(rules) > 20:
            return 400, {"error": "You can add up to 20 rules."}
        rev = secrets.token_hex(8)
        lines = [f"{rev} {mode} {score}"]
        used = set()
        for rule in rules:
            rid, field, action, word = (rule[k] for k in ("id", "field", "action", "word"))
            if type(rid) is not int or not 1100000 <= rid <= 1199999 or rid in used:
                return 400, {"error": "Choose a unique rule ID from 1100000 to 1199999."}
            if field not in ("q", "title", "body") or action not in ("deny", "log") or not re.fullmatch(r"[a-z0-9_-]{1,40}", word):
                return 400, {"error": "Check the field, action or search text."}
            used.add(rid)
            lines.append(f"{rid} {field} {action} {word}")
        tmp = ROOT / "draft"
        tmp.write_text("\n".join(lines) + "\n")
        tmp.replace(ROOT / "pending")
        for _ in range(80):
            time.sleep(.15)
            current = policy()
            if current["rev"] == rev:
                return 200, current
            rejected = ROOT / "rejected"
            if rejected.exists() and rejected.read_text().startswith(rev):
                return 422, {"error": "Gateway rejected this policy. Check gateway logs."}
        return 504, {"error": "No confirmation yet. Check the active revision before retrying."}


def vietnam_time(stamp):
    # The gateway writes UTC, with no offset in the ModSecurity timestamp.
    try:
        instant = datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return instant.astimezone(timezone(timedelta(hours=7))).isoformat()


def events():
    items = []
    engine = {}
    for name in ("audit.log", "audit.log.1", "audit.log.2"):
        try:
            with open("/audit/" + name, "rb") as f:
                size = f.seek(0, 2)
                f.seek(max(0, size - 1024 * 1024))
                lines = f.read(1024 * 1024).splitlines()
        except FileNotFoundError:
            continue
        for line in reversed(lines):
            if b'"/api/' not in line:
                continue
            text = line.decode(errors="replace")
            rec = parse_audit_record(text)
            if not rec:
                continue
            route = rec["uri"].split("?", 1)[0]
            if route not in ("/api/search", "/api/notes", "/api/remove", "/api/login", "/api/logout"):
                continue
            txn = json.loads(text)["transaction"]
            if not engine:
                engine = txn["producer"]
            headers = {k.lower(): v for k, v in txn["response"].get("headers", {}).items()}
            backend = headers.get("x-notebook") == "received"
            action = rec["disruptive_action"]
            if action == "block" and not backend:
                decision = "Blocked"
            elif backend and action != "block":
                decision = "Observed" if rec["matched_rule_ids"] else "Passed"
                if rec["waf_http_code"] >= 400:
                    decision = "Unauthorized" if rec["waf_http_code"] == 401 else "App error"
            else:
                decision = "Unverified"
            parts = rec["waf_txn_id"].split("-")
            version = parts[1] if len(parts) == 3 else headers.get("x-policy")
            threshold = int(parts[2]) if len(parts) == 3 else None
            items.append(dict(id=rec["waf_txn_id"], time=txn.get("time_stamp"), local_time=vietnam_time(txn.get("time_stamp")), route=route,
                              method=rec["method"], code=rec["waf_http_code"], decision=decision,
                              mode=rec["waf_engine_mode"], backend=backend, score=rec["inbound_score"],
                              source=rec["inbound_source"], field=rec["waf_matched_variable"],
                              rev=version, threshold=threshold, ids=rec["matched_rule_ids"],
                              messages=[{"id": m.get("details", {}).get("ruleId"), "message": m.get("message", "")}
                                        for m in txn.get("messages", [])]))
            if len(items) == 100:
                break
        if len(items) == 100:
            break
    return items, engine


def live():
    current = policy()
    try:
        with urlopen("http://gateway/health", timeout=1.5) as response:
            ready = response.headers.get("X-Policy") == current["rev"]
    except OSError:
        ready = False
    items, engine = events()
    return dict(policy=current, ready=ready, events=items, engine=engine, installed=(ROOT / "installed").read_text())


def builtin_rules():
    rules = []
    families = {'941': 'XSS', '942': 'SQLi', '949': 'Threshold', '920': 'HTTP'}
    for line in Path('/audit/rules.tsv').read_text().splitlines():
        rid, phase, message = line.split('\t', 2)
        rules.append(dict(id=int(rid), family=families[rid[:3]], phase=int(phase), message=message))
    return sorted(rules, key=lambda r: (r['family'] not in ('XSS', 'SQLi'), r['id']))
