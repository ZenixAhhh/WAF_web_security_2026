#!/usr/bin/env python3
"""
Corpus Validator: Validates test case syntax, directory/label alignment,
endpoint execution contracts, paired contrast integrity, and optional live
endpoint verification against vulnerable-app.
Author: Tran Quoc Bao
"""

import argparse
import json
import os
import sys
import urllib.parse
import uuid

ALLOWED_ENDPOINTS = ["/login", "/search", "/file", "/fetch"]
ALLOWED_LABELS = ["malicious", "benign", "edge"]


def _load_mock_public_routes(repo_root: str) -> set:
    cfg_path = os.path.join(repo_root, "mock-internal", "endpoints.json")
    if not os.path.exists(cfg_path):
        return {"/public/avatar.png", "/public/logo.png", "/public/favicon.ico"}
    with open(cfg_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return set((data.get("public_routes") or {}).keys())


def validate_corpus(live: bool = False, base_url: str = "http://127.0.0.1:8001") -> bool:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    repo_root = os.path.dirname(base_dir)
    cases_dir = os.path.join(base_dir, "cases")
    downloads_dir = os.path.join(repo_root, "app", "public", "downloads")
    mock_public_routes = _load_mock_public_routes(repo_root)

    cases = []
    for root, _, files in os.walk(cases_dir):
        for file in sorted(files):
            if file.endswith(".json"):
                full_path = os.path.join(root, file)
                try:
                    with open(full_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        data["_file"] = full_path
                        data["_dir"] = os.path.basename(root)
                        cases.append(data)
                except Exception as e:
                    print(f"[!] Error reading file {full_path}: {e}")
                    return False

    errors = 0
    case_ids = set()

    for c in cases:
        cid = c.get("case_id")
        if not cid:
            print(f"[!] Missing case_id in {c['_file']}")
            errors += 1
            continue
        if cid in case_ids:
            print(f"[!] Duplicate case_id: {cid}")
            errors += 1
        case_ids.add(cid)

        label = c.get("label")
        if label not in ALLOWED_LABELS:
            print(f"[!] Invalid label '{label}' in {cid}")
            errors += 1

        storage_dir = c.get("_dir")
        if storage_dir != "holdout" and storage_dir != label:
            print(f"[!] {cid}: label '{label}' stored in mismatched directory 'cases/{storage_dir}/'")
            errors += 1

        endpoint = c.get("endpoint", "")
        parsed_ep = urllib.parse.urlparse(endpoint)
        base_ep = parsed_ep.path
        if base_ep not in ALLOWED_ENDPOINTS:
            print(f"[!] Invalid endpoint '{base_ep}' in {cid}")
            errors += 1

        headers = c.get("headers", {})
        if headers.get("X-Request-ID") != "{correlation_id}":
            print(f"[!] {cid}: Missing X-Request-ID header or incorrect placeholder")
            errors += 1
        if headers.get("Host") != "{host}":
            print(f"[!] {cid}: Missing Host header or incorrect placeholder")
            errors += 1

        method = str(c.get("method", "")).upper()
        if method == "POST":
            if headers.get("Content-Type") != "application/json":
                print(f"[!] {cid}: POST request must specify Content-Type: application/json")
                errors += 1
            try:
                body_obj = json.loads(c.get("body", "{}"))
                if not isinstance(body_obj, dict):
                    raise ValueError("JSON body must be an object")
            except Exception as exc:
                print(f"[!] {cid}: Body is not valid JSON object ({exc})")
                errors += 1
                body_obj = {}
        else:
            body_obj = {}

        # Endpoint-specific execution contract verification
        qs = urllib.parse.parse_qs(parsed_ep.query)
        if base_ep == "/login":
            if method != "POST" or not body_obj.get("username"):
                print(f"[!] {cid}: /login requires POST JSON with non-empty 'username'")
                errors += 1
        elif base_ep == "/search":
            if method != "GET" or "q" not in qs:
                print(f"[!] {cid}: /search requires GET with query parameter 'q'")
                errors += 1
        elif base_ep == "/file":
            if method != "GET" or not qs.get("filename"):
                print(f"[!] {cid}: /file requires GET with query parameter 'filename'")
                errors += 1
            elif label == "benign":
                fname = qs["filename"][0]
                if not os.path.exists(os.path.join(downloads_dir, fname)):
                    print(f"[!] {cid}: benign file '{fname}' missing from app/public/downloads/")
                    errors += 1
        elif base_ep == "/fetch":
            url_val = str(body_obj.get("url") or "")
            if method != "POST" or not url_val.startswith(("http://", "https://")):
                print(f"[!] {cid}: /fetch requires POST JSON with http(s) 'url'")
                errors += 1
            elif label == "benign":
                target_path = urllib.parse.urlparse(url_val).path
                if target_path not in mock_public_routes:
                    print(f"[!] {cid}: benign /fetch path '{target_path}' missing from mock-internal/endpoints.json")
                    errors += 1

    # Paired benign contrast check
    malicious_ids = [c["case_id"] for c in cases if c.get("label") == "malicious"]
    for mid in malicious_ids:
        paired_benign = f"{mid}-B1"
        if paired_benign not in case_ids:
            print(f"[!] Warning: Malicious probe {mid} lacks paired contrast case {paired_benign}")
            errors += 1

    if errors == 0:
        print(f"[OK] All {len(cases)} test cases passed static & contract validation checks!")
    else:
        print(f"[FAIL] Detected {errors} validation errors!")
        return False

    if live:
        return validate_live_endpoints(cases, base_url)
    return True


def validate_live_endpoints(cases: list, base_url: str) -> bool:
    import requests

    live_errors = 0
    sess = requests.Session()
    for c in cases:
        cid = c["case_id"]
        corr_id = str(uuid.uuid4())
        headers = {k: v.replace("{correlation_id}", corr_id).replace("{host}", "localhost") for k, v in c["headers"].items()}
        headers["X-Request-ID"] = corr_id
        headers["Host"] = "localhost"
        body = c.get("body") or None
        try:
            r = sess.request(
                method=c["method"],
                url=f"{base_url.rstrip('/')}{c['endpoint']}",
                headers=headers,
                data=body.encode("utf-8") if body else None,
                timeout=3.0,
                allow_redirects=False,
            )
            exp = c.get("expected_status")
            if c["label"] in ("benign", "edge"):
                allowed = exp if isinstance(exp, list) else ([exp] if exp is not None else list(range(200, 400)))
                if r.status_code not in allowed:
                    print(f"[!] LIVE FAIL {cid}: got HTTP {r.status_code}, expected {allowed}")
                    live_errors += 1
            else:
                if r.status_code != 200:
                    print(f"[!] LIVE FAIL {cid} (malicious Direct-to-App): got HTTP {r.status_code}, expected 200")
                    live_errors += 1
        except Exception as exc:
            print(f"[!] LIVE ERROR {cid}: {exc}")
            live_errors += 1

    try:
        reset_hdrs = {}
        token = os.getenv("RESET_AUTH_TOKEN", "").strip()
        if token:
            reset_hdrs["X-Reset-Token"] = token
        sess.post(f"{base_url.rstrip('/')}/health/reset", headers=reset_hdrs, timeout=3.0)
    except Exception:
        pass

    if live_errors == 0:
        print(f"[OK] Live endpoint contract validation passed for all {len(cases)} cases against {base_url}!")
        return True
    print(f"[FAIL] Detected {live_errors} live endpoint contract failures!")
    return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate WAFBench corpus syntax, contracts, and optional live execution.")
    parser.add_argument("--live", action="store_true", help="Replay corpus against a live vulnerable-app instance")
    parser.add_argument("--base-url", default="http://127.0.0.1:8001", help="Base URL of vulnerable-app for --live")
    args = parser.parse_args()
    success = validate_corpus(live=args.live, base_url=args.base_url)
    sys.exit(0 if success else 1)
