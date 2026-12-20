"""Offline website evidence analysis. Never contact the site or persist raw HTTP data."""
import hashlib
import json
import math
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from telemetry.log_parser import parse_audit_record


def register(sub):
    cmd = sub.add_parser("site-report", help="Analyse website HAR or edge JSONL offline")
    source = cmd.add_mutually_exclusive_group(required=True)
    source.add_argument("--har", type=Path, help="Browser HAR capture")
    source.add_argument("--edge", type=Path, help="Access log as JSON Lines")
    cmd.add_argument("--host", required=True, help="Exact hostname in capture, no URL or path")
    cmd.add_argument("--environment", choices=["lab", "staging", "production"], required=True)
    cmd.add_argument("--client-timing", action="store_true", help="JSONL timing measured at client instead of proxy")
    cmd.add_argument("--waf", type=Path, help="ModSecurity audit JSON Lines or normalized audit")
    cmd.add_argument("--app", type=Path, help="Application access JSON Lines")


def request_id(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return None
    return str(parsed) if parsed.version == 4 else None


def from_har(entry):
    req, res = entry["request"], entry["response"]
    url = urlsplit(req["url"])
    if url.scheme not in ("http", "https"):
        return {}
    ids = {h["value"] for obj in (req, res) for h in obj.get("headers", [])
           if h["name"].lower() == "x-request-id"}
    return dict(host=url.hostname, status=res["status"], elapsed_ms=entry["time"],
                timestamp=entry["startedDateTime"], correlation_id=next(iter(ids)) if len(ids) == 1 else None)


def read_records(path, har, manifest, name):
    raw = path.read_bytes()
    manifest[name] = hashlib.sha256(raw).hexdigest()
    if har:
        entries = json.loads(raw)["log"]["entries"]
        if not isinstance(entries, list):
            raise ValueError("Invalid HAR")
        for entry in entries:
            yield from_har(entry)
    else:
        for line in raw.splitlines():
            if line.strip():
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise ValueError("Invalid JSONL record")
                yield obj


def index_log(path, kind, manifest, stats):
    index = {}
    if not path:
        return index
    for row in read_records(path, False, manifest, kind):
        stats[kind + "_input"] += 1
        if kind == "waf" and "transaction" in row:
            row = parse_audit_record(json.dumps(row)) or {}
        rid = request_id(row.get("correlation_id"))
        if not rid:
            stats[kind + "_invalid_id"] += 1
        elif rid in index:
            stats[kind + "_duplicate_rows"] += 1
            index[rid] = None
        else:
            index[rid] = row
    return index


def analyze(args):
    host = args.host.lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host):
        raise ValueError("Expected a hostname")
    manifest = {}
    counts = Counter()
    waf = index_log(args.waf, "waf", manifest, counts)
    app = index_log(args.app, "app", manifest, counts)
    rows = []
    times = []
    for line, data in enumerate(read_records(args.har or args.edge, bool(args.har), manifest,
                                             "har" if args.har else "edge"), 1):
        counts["input"] += 1
        if not data.get("host"):
            counts["missing_host"] += 1
            continue
        if data["host"].lower() != host:
            counts["outside_host"] += 1
            continue
        status = data.get("status")
        if type(status) is not int or not 100 <= status <= 599:
            counts["no_http_status"] += 1
            continue
        stamp = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
        if stamp.utcoffset() is None:
            raise ValueError("Timezone required")
        stamp = stamp.astimezone(timezone.utc).isoformat()
        times.append(stamp)
        ms = data.get("elapsed_ms")
        if type(ms) not in (int, float) or not math.isfinite(ms) or ms < 0:
            counts["missing_duration"] += 1
            ms = None
        rows.append(dict(record=line, utc=stamp, status=status, elapsed_ms=ms,
                         rid=request_id(data.get("correlation_id"))))
    if not rows:
        raise ValueError("No HTTP observations matched")
    ids = Counter(r["rid"] for r in rows if r["rid"])
    for row in rows:
        rid = row.pop("rid")
        row["id_hash"] = hashlib.sha256(rid.encode()).hexdigest() if rid else None
        row["app_receipt"] = None
        row["audit_action"] = None
        counts[f'http_{row["status"] // 100}xx'] += 1
        if row["status"] == 403:
            counts["http_403"] += 1
        if not rid or ids[rid] != 1:
            counts["ambiguous_id" if rid else "missing_id"] += 1
            continue
        counts["unique_ids"] += 1
        a = app.get(rid)
        if a:
            counts["app_receipts"] += 1
            row["app_receipt"] = True
            if a.get("status") is not None and a["status"] != row["status"]:
                counts["app_status_difference"] += 1
        w = waf.get(rid)
        if not w:
            continue
        if w.get("waf_http_code") != row["status"]:
            counts["audit_status_conflict"] += 1
            continue
        counts["matched_audits"] += 1
        if a:
            counts["matched_both"] += 1
        action = w.get("disruptive_action")
        if action == "block" and w.get("waf_engine_mode") == "Enabled":
            counts["audit_deny"] += 1
            row["audit_action"] = "block"
            if a:
                counts["deny_with_app_receipt"] += 1
        elif action == "allow":
            counts["audit_allow"] += 1
            row["audit_action"] = "allow"
        else:
            counts["audit_action_unknown"] += 1
    counts["http_responses"] = len(rows)
    durations = sorted(r["elapsed_ms"] for r in rows if r["elapsed_ms"] is not None)
    counts["timed"] = len(durations)
    def percentile(p):
        if not durations:
            return None
        k = (len(durations)-1)*p
        low = math.floor(k)
        return round(durations[low]+(durations[math.ceil(k)]-durations[low])*(k-low), 4)
    source = "browser HAR (resource timings, may include cache)" if args.har else (
        "client measurements" if getattr(args, "client_timing", False) else "edge access log")
    return dict(schema=1, evidence_level="M4_MONITORING", source=source, environment=args.environment,
                host=host, start=min(times), end=max(times),
                input_sha256=manifest, counts=dict(counts),
                p50_ms=percentile(.50), p95_ms=percentile(.95), p99_ms=percentile(.99),
                DR=None, BR=None, FPR=None, RPR=None, observations=rows)


def run(args):
    try:
        result = analyze(args)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        raise SystemExit("No report written. Check the input format, timestamps, host and file access.")
    folder = Path("runner/results/sites") / uuid.uuid4().hex
    folder.mkdir(mode=0o700, parents=True)
    c = Counter(result["counts"])
    lines = ["# Website observations", "", f'Host: {result["host"]} · {args.environment} (operator supplied)',
             f'UTC: {result["start"]} to {result["end"]}', "",
             "Source: " + result["source"],
             "", "| Observation | Count |", "|---|---:|"]
    for key in sorted(c):
        lines.append(f"| {key} | {c[key]} |")
    for metric in ("p50_ms", "p95_ms", "p99_ms"):
        lines.append(f'| {metric} | {result[metric] if result[metric] is not None else "N/A"} |')
    for source, key in (("waf", "matched_audits"), ("app", "app_receipts")):
        coverage = f'{c[key]}/{c["http_responses"]}' if source in result["input_sha256"] else "N/A"
        lines.append(f"| {source} coverage | {coverage} |")
    lines.extend(["", "DR, BR, FPR, RPR: N/A. No independently labeled corpus or verified backend outcomes.",
                  "A recorded WAF deny is an audit action. App receipt alone does not establish impact.",
                  "Missing records can reflect sampling. Duplicate IDs are excluded from joins.",
                  "Percentiles use linear interpolation over valid durations. Timings include error responses.",
                  "See evidence.json for source hashes and per-record observations."])
    (folder / "report.md").write_text("\n".join(lines)+"\n", encoding="utf-8")
    (folder / "evidence.json").write_text(json.dumps(result, indent=2, allow_nan=False)+"\n")
    (folder / "SHA256SUMS").write_text("".join(
        hashlib.sha256((folder / f).read_bytes()).hexdigest()+"  "+f+"\n"
        for f in ("report.md", "evidence.json")))
    print(folder)
