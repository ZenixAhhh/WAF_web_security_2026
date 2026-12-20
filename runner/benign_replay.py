"""
Local Benign HAR / JSONL Replay Engine for Pre-Release False-Positive QA.
Replays sanitized benign user interactions (Vietnamese prose, search filters,
technical Markdown/code comments, structured JSON) exclusively against a local
loopback WAF gateway (127.0.0.1 / localhost / ::1) to measure real-world CRS
false-positive rates (FPR_D, FPR_B) without synthetic bias.
"""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import time
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit
import uuid

import requests

try:
    from runner import manager
    from runner.targets.schema import ensure_local_target_url
except ImportError:
    import manager
    from targets.schema import ensure_local_target_url


SCRUBBED_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-csrf-token",
    "host",
    "content-length",
    "connection",
    "accept-encoding",
})

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "HEAD", "OPTIONS"})


def _percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * p
    low = math.floor(k)
    high = math.ceil(k)
    return round(sorted_vals[low] + (sorted_vals[high] - sorted_vals[low]) * (k - low), 3)


def extract_benign_requests(capture_path: Path, max_requests: int = 500) -> List[Dict[str, Any]]:
    """
    Parses a browser HAR or JSONL capture into sanitized relative HTTP requests.
    Original external hostnames and credential headers are stripped so replay
    never contacts external domains or leaks tokens.
    """
    raw = capture_path.read_bytes()
    text = raw.decode("utf-8")
    stripped = text.lstrip()

    items: List[Dict[str, Any]] = []
    if stripped.startswith("{") and '"log"' in stripped[:200]:
        har = json.loads(text)
        entries = har.get("log", {}).get("entries", [])
        if not isinstance(entries, list):
            raise ValueError("Invalid HAR structure: log.entries must be a list")
        for idx, entry in enumerate(entries, 1):
            if len(items) >= max_requests:
                break
            req = entry.get("request") or {}
            method = str(req.get("method", "GET")).upper()
            if method not in ALLOWED_METHODS:
                continue
            parsed = urlsplit(str(req.get("url", "/")))
            path_and_query = parsed.path or "/"
            if parsed.query:
                path_and_query = f"{path_and_query}?{parsed.query}"
            headers = {}
            for h in req.get("headers") or []:
                name = str(h.get("name", "")).strip()
                if name and name.lower() not in SCRUBBED_HEADERS and not name.startswith(":"):
                    headers[name] = str(h.get("value", ""))
            post_data = req.get("postData") or {}
            body = post_data.get("text", "") if isinstance(post_data, dict) else ""
            mime = post_data.get("mimeType") if isinstance(post_data, dict) else None
            if mime and "content-type" not in {k.lower() for k in headers}:
                headers["Content-Type"] = str(mime)
            items.append({
                "case_id": f"HAR-BENIGN-{idx:03d}",
                "method": method,
                "endpoint": path_and_query,
                "headers": headers,
                "body": body or "",
                "label": "benign",
            })
    else:
        for idx, line in enumerate(text.splitlines(), 1):
            if len(items) >= max_requests:
                break
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"Invalid JSONL object at line {idx}")
            method = str(row.get("method", "GET")).upper()
            if method not in ALLOWED_METHODS:
                continue
            endpoint = str(row.get("endpoint") or row.get("path") or "/")
            if not endpoint.startswith("/"):
                parsed = urlsplit(endpoint)
                endpoint = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            raw_headers = row.get("headers") or {}
            headers = {
                str(k): str(v)
                for k, v in raw_headers.items()
                if str(k).lower() not in SCRUBBED_HEADERS
            }
            items.append({
                "case_id": str(row.get("case_id") or f"JSONL-BENIGN-{idx:03d}"),
                "method": method,
                "endpoint": endpoint,
                "headers": headers,
                "body": str(row.get("body") or ""),
                "label": "benign",
            })

    if not items:
        raise ValueError("Capture contained no replayable HTTP requests")
    return items


def replay_benign_capture(
    capture_path: Path,
    gateway_url: str = "http://127.0.0.1:8080",
    host_header: str = "localhost",
    output_dir: Optional[Path] = None,
    max_requests: int = 500,
    audit_timeout: float = 0.5,
) -> Dict[str, Any]:
    """
    Replays sanitized benign requests against a strictly local WAF gateway and
    computes empirical Detection FPR (FPR_D) and Blocking FPR (FPR_B).
    """
    gateway_base = ensure_local_target_url(gateway_url)
    input_sha256 = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    requests_list = extract_benign_requests(capture_path, max_requests=max_requests)

    session = requests.Session()
    session.trust_env = False

    observations: List[Dict[str, Any]] = []
    rule_counter: Counter = Counter()
    latencies: List[float] = []
    audit_source = manager.resolve_audit_source()
    started_utc = datetime.now(timezone.utc).isoformat()

    for item in requests_list:
        cid = str(uuid.uuid4())
        headers = dict(item["headers"])
        headers["X-Request-ID"] = cid
        headers["Host"] = host_header

        t0 = time.perf_counter()
        status_code: Optional[int] = None
        elapsed_ms: Optional[float] = None
        err_msg: Optional[str] = None
        try:
            resp = session.request(
                method=item["method"],
                url=f"{gateway_base}{item['endpoint']}",
                headers=headers,
                data=item["body"].encode("utf-8") if item["body"] else None,
                timeout=5.0,
                allow_redirects=False,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
            status_code = resp.status_code
            latencies.append(elapsed_ms)
        except requests.RequestException as exc:
            err_msg = type(exc).__name__

        waf_ev = manager.find_waf_evidence(
            cid,
            timeout=audit_timeout,
            source=audit_source,
            client_status=status_code,
            is_benign=True,
        )
        matched_rules = waf_ev.get("matched_rule_ids") or []
        for rid in matched_rules:
            rule_counter[str(rid)] += 1

        detected = bool(waf_ev.get("detected"))
        confirmed_deny = bool(
            status_code == 403
            and waf_ev.get("found")
            and waf_ev.get("waf_engine_mode") == "Enabled"
            and waf_ev.get("disruptive_action") == "block"
            and waf_ev.get("waf_http_code") == 403
            and detected
        )
        unattributed_403 = bool(status_code == 403 and not confirmed_deny)

        observations.append({
            "case_id": item["case_id"],
            "correlation_id": cid,
            "method": item["method"],
            "endpoint": item["endpoint"],
            "client_status": status_code,
            "latency_ms": elapsed_ms,
            "waf_found": bool(waf_ev.get("found")),
            "waf_engine_mode": waf_ev.get("waf_engine_mode"),
            "waf_detected": detected,
            "confirmed_waf_block": confirmed_deny,
            "unattributed_403": unattributed_403,
            "anomaly_score": waf_ev.get("anomaly_score") or 0,
            "matched_rule_ids": matched_rules,
            "error": err_msg,
        })

    finished_utc = datetime.now(timezone.utc).isoformat()
    evaluable = [o for o in observations if o["client_status"] is not None and o["waf_found"]]
    fp_d = sum(1 for o in evaluable if o["waf_detected"])
    tn_d = sum(1 for o in evaluable if not o["waf_detected"])
    blocking_rows = [o for o in evaluable if o["waf_engine_mode"] == "Enabled" and not o["unattributed_403"]]
    fp_b = sum(1 for o in blocking_rows if o["confirmed_waf_block"])
    tn_b = sum(1 for o in blocking_rows if not o["confirmed_waf_block"])
    unattr_count = sum(1 for o in observations if o["unattributed_403"])

    lat_sorted = sorted(latencies)
    summary = {
        "schema": 1,
        "evidence_level": "M2_GRAYBOX_BENIGN_REPLAY",
        "gateway_url": gateway_base,
        "capture_file": capture_path.name,
        "input_sha256": input_sha256,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "total_replayed": len(observations),
        "evaluable_with_audit": len(evaluable),
        "fp_d": fp_d,
        "tn_d": tn_d,
        "detection_fpr_pct": round(fp_d / len(evaluable) * 100, 2) if evaluable else None,
        "fp_b": fp_b,
        "tn_b": tn_b,
        "blocking_fpr_pct": round(fp_b / len(blocking_rows) * 100, 2) if blocking_rows else None,
        "unattributed_403_count": unattr_count,
        "top_triggered_rules": dict(rule_counter.most_common(10)),
        "p50_ms": _percentile(lat_sorted, 0.50),
        "p95_ms": _percentile(lat_sorted, 0.95),
        "p99_ms": _percentile(lat_sorted, 0.99),
        "observations": observations,
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / "benign_replay.json"
        md_path = output_dir / "benign_replay.md"
        json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_path.write_text(_format_markdown_report(summary), encoding="utf-8")
        sums = "".join(
            f"{hashlib.sha256((output_dir / name).read_bytes()).hexdigest()}  {name}\n"
            for name in ("benign_replay.json", "benign_replay.md")
        )
        (output_dir / "SHA256SUMS").write_text(sums, encoding="utf-8")

    return summary


def _format_markdown_report(summary: Dict[str, Any]) -> str:
    rules_str = ", ".join(f"{k} ({v})" for k, v in summary["top_triggered_rules"].items()) or "None"
    lines = [
        "# Benign Traffic Replay False-Positive QA Report",
        "",
        f"- **Evidence Level**: `{summary['evidence_level']}`",
        f"- **Local Gateway**: `{summary['gateway_url']}`",
        f"- **Capture Source**: `{summary['capture_file']}` (`sha256:{summary['input_sha256'][:16]}...`)",
        f"- **UTC Window**: `{summary['started_utc']}` to `{summary['finished_utc']}`",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total Replayed Benign Requests | {summary['total_replayed']} |",
        f"| Audit-Correlated Evaluable Requests | {summary['evaluable_with_audit']} |",
        f"| Detection False Positives (`FP_D` / `TN_D`) | {summary['fp_d']} / {summary['tn_d']} |",
        f"| Detection FPR (`FPR_D`) | {summary['detection_fpr_pct'] if summary['detection_fpr_pct'] is not None else 'N/A'}% |",
        f"| Blocking False Positives (`FP_B` / `TN_B`) | {summary['fp_b']} / {summary['tn_b']} |",
        f"| Blocking FPR (`FPR_B`) | {summary['blocking_fpr_pct'] if summary['blocking_fpr_pct'] is not None else 'N/A'}% |",
        f"| Unattributed HTTP 403 (`I_UNATTRIBUTED`) | {summary['unattributed_403_count']} |",
        f"| Latency `p50` / `p95` / `p99` (ms) | {summary['p50_ms']} / {summary['p95_ms']} / {summary['p99_ms']} |",
        f"| Top Triggered CRS Rules | {rules_str} |",
        "",
    ]
    return "\n".join(lines)
