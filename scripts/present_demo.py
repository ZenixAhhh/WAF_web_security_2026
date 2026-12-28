#!/usr/bin/env python3
"""Show how ModSecurity handles inert HTML and SQL examples on the local classroom site."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit
import uuid

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import gateway
from scripts.audit_window import AuditWindow
from scripts.demo_waf import live_settings
from scripts.inputs import load_cases

PAGE = "/public/lesson.html"
RULE = "modsec/rules/classroom.conf"
EXAMPLES = ROOT / "app/public/lesson.json"
FAMILIES = {"normal": None, "html": 941, "sql": 942, "marker": 1000200}
LABELS = {"normal": "Normal search", "html": "XSS pattern", "sql": "SQLi pattern", "marker": "Marker present"}


def heading(number, text):
    print(f"\n{'=' * 72}\n{number}   {text}\n{'=' * 72}", flush=True)


def pause(enabled):
    if enabled:
        input("\nEnter to continue   |   Ctrl+C to restore and exit   ")


def address(service, port):
    bound = gateway.compose("port", service, str(port), capture=True).strip()
    if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", bound):
        raise RuntimeError(f"Expected a local port for {service}. Start the lab with make up.")
    return "http://" + bound


def installed():
    result = subprocess.run(["docker", "compose", "exec", "-T", "waf-gateway", "nginx", "-t"],
                            cwd=ROOT, text=True, capture_output=True, timeout=20, check=True)
    output = result.stdout + result.stderr
    for line in output.splitlines():
        if "ModSecurity-nginx" in line or "libmodsecurity3" in line:
            print(line.split(": ", 1)[-1])
    if "ModSecurity-nginx" not in output or "libmodsecurity3" not in output:
        raise RuntimeError("Missing ModSecurity connector or library evidence in nginx -t")
    if gateway.compose("exec", "-T", "waf-gateway", "sh", "-c",
                       "test -r /etc/modsecurity.d/rules/classroom.conf || echo missing", capture=True).strip():
        raise RuntimeError("This gateway predates the lesson. Run make up before presenting.")
    rule = gateway.compose("exec", "-T", "waf-gateway", "cat",
                           "/etc/modsecurity.d/rules/classroom.conf", capture=True)
    if rule != (ROOT / "gateway" / RULE).read_text():
        raise RuntimeError("The running gateway uses different classroom rules. Rebuild with make up.")
    return rule


def preflight(session, direct, waf):
    print("Installation check   docker compose exec -T waf-gateway nginx -t")
    rule = installed()
    for filename in ("lesson.html", "lesson.json"):
        reply = session.get(direct + "/public/" + filename, timeout=4, allow_redirects=False)
        if reply.status_code != 200 or reply.content != (ROOT / "app/public" / filename).read_bytes():
            raise RuntimeError(f"Site missing or out of date: {filename}. Run make up.")
    mode, profile = gateway.active()
    print(f"Gateway              {waf.replace('127.0.0.1', 'localhost')}{PAGE}")
    print(f"Express              {direct}{PAGE}")
    print(f"Original settings    {mode} / {profile}")
    return rule, (mode, profile)


def issue(session, base, key, target, value=None):
    cid = str(uuid.uuid4())
    headers = {"Host": "localhost", "X-Request-ID": cid}
    if key == "marker":
        headers["X-Classroom"] = "trace"
    try:
        res = session.get(base + target, params={"topic": value} if value is not None else None,
                          headers=headers, timeout=(2, 5), allow_redirects=False)
    except requests.RequestException as exc:
        raise RuntimeError(f"{key} did not return an HTTP response ({type(exc).__name__})") from exc
    from_app = (res.headers.get("X-Request-ID") == cid and res.headers.get("X-WAFBench-App") == "vulnerable-app")
    if target == PAGE and res.status_code == 200 and res.content != (ROOT / "app/public/lesson.html").read_bytes():
        raise RuntimeError(f"{key}: the response differs from the static website")
    return cid, res.status_code, from_app


def verdict(key, status, app, rec, engine, threshold, path, tuned):
    if engine is None:
        return "" if status == 200 and app else "missing direct HTTP 200 from Express"
    if not rec:
        return "missing matching audit record"
    if (rec["waf_engine_mode"] != engine or rec["method"] != "GET" or
            urlsplit(rec["uri"]).path != path or rec["waf_http_code"] != status):
        return "audit mode, route, method or HTTP code differs"
    ids = rec["matched_rule_ids"]
    family = FAMILIES.get(key)
    if (1000200 in ids) != (key == "marker"):
        return "marker must match only the marked request"
    if family in (941, 942) and not any(rid // 1000 == family for rid in ids):
        return f"missing {family}xxx evidence"
    if key in ("normal", "marker") and any(rid // 1000 in (941, 942) for rid in ids):
        return "unexpected detection on the control"
    flagged = family in (941, 942) or (path == "/search" and not tuned)
    if flagged and (949110 not in ids or rec["inbound_score"] < threshold):
        return "missing inbound threshold evidence"
    if path == "/search" and tuned and 949110 in ids:
        return "unexpected threshold event after tuning"
    block = flagged and engine == "Enabled"
    expected = (403, "block", False) if block else (200, "allow", True)
    if (status, rec["disruptive_action"], app) != expected:
        return f"expected HTTP {expected[0]} / {expected[1]}"
    return ""


def show(session, base, examples, desired=None):
    engine, threshold, window, tuned = None, None, None, False
    if desired:
        engine, profile, threshold = live_settings()
        if (engine, profile) != desired:
            raise RuntimeError(f"Expected {desired}, observed {engine}/{profile}")
        tuned = profile == "c1"
        window = AuditWindow()
        print(f"{engine}   /   {profile.upper()}   /   inbound threshold {threshold}")
    rows = [(key, urlsplit(target).path, *issue(session, base, key, target, data))
            for key, target, data in examples]
    records = window.collect({item[2] for item in rows}) if window else {}
    print(f"{'Example':<17} HTTP  {'Action':<8} {'Score':<6} {'Rule IDs':<30} {'ID prefix':<10} Result")
    errors = 0
    for key, path, cid, status, app in rows:
        rec = records.get(cid)
        error = verdict(key, status, app, rec, engine, threshold, path, tuned)
        errors += bool(error)
        record = rec or {}
        score = str(record.get("inbound_score", "-")) + ("~" if record.get("inbound_source") == "estimate" else "")
        rules = ",".join(map(str, record.get("matched_rule_ids", []))) or "-"
        print(f"{LABELS.get(key,key):<17} {status:<5} {record.get('disruptive_action','-'):<8} "
              f"{score:<6} {rules:<30} {cid[:8]:<10} {'FAIL' if error else 'OK'}")
        if error:
            print(f"  {error}   request {cid}")
    summary = f"{len(rows)-errors}/{len(rows)} checks met"
    if window:
        summary += f"   |   {len(records)}/{len(rows)} audit matches"
    print(summary, flush=True)
    if errors:
        raise RuntimeError("Stage failed. Review the request ID before drawing a conclusion.")
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-pause", action="store_true")
    parser.add_argument("--step", type=int, choices=(1, 2, 3, 4),
                        help="1 baseline, 2 rule and detection, 3 blocking, 4 tuning")
    parser.add_argument("--tuning", action="store_true", help="Include optional false-positive comparison")
    parser.add_argument("--benign-only", action="store_true", help="Compatibility flag. All examples are inert.")
    args = parser.parse_args()
    wait = not args.no_pause and sys.stdin.isatty()
    steps = [args.step] if args.step else ([1, 2, 3, 4] if args.tuning else [1, 2, 3])
    samples = json.loads(EXAMPLES.read_text())
    if [record["id"] for record in samples] != ["normal", "html", "sql"]:
        parser.error("Expected one normal, one HTML and one SQL example")
    site = [(item["id"], PAGE, item["text"]) for item in samples]
    edges = []
    if 4 in steps:
        cases = load_cases(ROOT / "corpus/smoke_cases.json")
        edges = [(c["case_id"], c["endpoint"], None) for c in cases if c["label"] == "edge"
                 and c["method"] == "GET" and urlsplit(c["endpoint"]).path == "/search"]
        if len(edges) != 2:
            parser.error("Expected two normal edge queries")
    heading("00", "WAF architecture and installation")
    print("A WAF inspects HTTP requests before the website handles them.")
    print("Nginx passes HTTP data to libmodsecurity through its connector.")
    print("OWASP CRS supplies detection rules. Express serves the same static page.")
    print("Phases 1-5: request headers, request body, response headers, response body, logging.")
    print("SQL text and inert markup remain data. The site executes neither.\n")
    direct, waf = address("vulnerable-app", 3000), address("waf-gateway", 80)
    changed = False
    count = 0
    with requests.Session() as session:
        session.trust_env = False
        rule, original = preflight(session, direct, waf)

        def switch(mode, profile):
            nonlocal changed
            if gateway.active() != (mode, profile):
                changed = True
                gateway.apply(mode, profile)

        try:
            if 1 in steps:
                pause(wait)
                heading("01", "Direct baseline   /   What does the website return?")
                for name, _, text in site:
                    print(f"{LABELS[name]:<17} {text}")
                count += show(session, direct, site)
                print("An unchanged page and a matching response ID establish the baseline.")
            if 2 in steps:
                pause(wait)
                heading("02a", "Rule creation   /   Which requests match our rule?")
                switch("DetectionOnly", "c0_baseline")
                print(rule.strip())
                print("The path and header must both match. This rule logs without adding points.")
                count += show(session, waf, [site[0], ("marker", PAGE, site[0][2])], ("DetectionOnly", "c0"))
                pause(wait)
                heading("02b", "DetectionOnly   /   What do the two CRS families detect?")
                print("941xxx identifies XSS patterns. 942xxx identifies SQL injection patterns.")
                print("949110 records the inbound threshold event. A tilde marks an estimated score.")
                count += show(session, waf, site, ("DetectionOnly", "c0"))
            if 3 in steps:
                pause(wait)
                heading("03", "Enforcement   /   What changed for the same three requests?")
                switch("On", "c0_baseline")
                count += show(session, waf, site, ("Enabled", "c0"))
                print("The normal page loaded. Both pattern requests matched their own family and were blocked.")
                print("A 403 on its own would not establish which rule intervened.")
                if wait and 4 not in steps:
                    print("Optional browser check: open the gateway page and use its three buttons.")
                    pause(True)
            if 4 in steps:
                pause(wait)
                heading("04", "Optional   /   Two legitimate searches and scoped tuning")
                switch("On", "c0_baseline")
                count += show(session, waf, edges, ("Enabled", "c0"))
                switch("On", "c1_tuned")
                count += show(session, waf, edges + site, ("Enabled", "c1"))
                print("These two searches now pass. Both static-page patterns still trigger their families.")
        finally:
            if changed:
                print("Restoring the original gateway mode and profile ...", flush=True)
                gateway.apply(*original)
            else:
                gateway.verify(*original)
    print(f"[DONE] {count}/{count} observations verified. No database reset.")
    print("Scope: rule behavior on this page. No exploit execution or general protection rate was measured.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Presentation interrupted.")
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError, requests.RequestException) as exc:
        sys.exit(f"[FAIL] {exc}")
