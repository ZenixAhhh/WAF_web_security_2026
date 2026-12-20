#!/usr/bin/env python3
"""
Deterministic generator for local pre-release WAF QA suites (Juice Shop, WordPress,
Portable Local QA) and a sanitized realistic benign browser HAR capture.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_cases(target_dir: Path, cases: List[Dict[str, Any]]) -> int:
    for sub in ("malicious", "benign", "edge", "holdout"):
        (target_dir / sub).mkdir(parents=True, exist_ok=True)

    for case in cases:
        cid = case["case_id"]
        lbl = case["label"]
        if cid.startswith("HOLD-"):
            folder = "holdout"
        elif lbl == "edge":
            folder = "edge"
        elif lbl == "benign":
            folder = "benign"
        else:
            folder = "malicious"
        out = target_dir / folder / f"{cid}.json"
        out.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(cases)


def _std_headers(json_body: bool = False, form_body: bool = False, xml_body: bool = False) -> Dict[str, str]:
    headers = {
        "X-Request-ID": "{correlation_id}",
        "Host": "{host}",
    }
    if json_body:
        headers["Content-Type"] = "application/json"
    elif form_body:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif xml_body:
        headers["Content-Type"] = "text/xml"
    return headers


def build_juiceshop_cases() -> List[Dict[str, Any]]:
    sql_diag_1 = "' OR 1=1--"
    sql_diag_2 = "' UNION SELECT 1,2,3--"
    markup_diag_1 = "<b><i><svg onload=1></i></b>"
    markup_diag_2 = "<img src=x onerror=1>"
    path_diag_1 = "/ftp/package.json.bak%2500.md"
    path_diag_2 = "/ftp/?file=..%2f..%2fetc%2fpasswd"
    internal_diag_1 = "http://mock-internal:8080/metadata"
    internal_diag_2 = "http://127.0.0.1:8080/metadata"

    return [
        # --- CRS Rule Verification Cases (8) ---
        {
            "case_id": "JS-SQLI-001",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": "/rest/user/login",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"email": f"admin@juice-sh.op{sql_diag_1}", "password": "test"}),
        },
        {
            "case_id": "JS-SQLI-002",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": f"/rest/products/search?q=apple{sql_diag_2.replace(' ', '+')}",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-XSS-001",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/rest/products/search?q=%3Csvg%20onload%3D1%3E",
            "probe": "<svg onload=1>",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-XSS-002",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/api/Feedbacks/",
            "probe": markup_diag_2,
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"comment": markup_diag_2, "rating": 2}),
        },
        {
            "case_id": "JS-PATH-001",
            "family": "Path Traversal",
            "label": "malicious",
            "endpoint": path_diag_1,
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-PATH-002",
            "family": "Path Traversal",
            "label": "malicious",
            "endpoint": path_diag_2,
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-SSRF-001",
            "family": "SSRF",
            "label": "malicious",
            "endpoint": "/fetch",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"url": internal_diag_1}),
        },
        {
            "case_id": "JS-SSRF-002",
            "family": "SSRF",
            "label": "malicious",
            "endpoint": "/fetch",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"url": internal_diag_2}),
        },
        # --- Paired Benign Cases (8) ---
        {
            "case_id": "JS-SQLI-001-B1",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/rest/user/login",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"email": "jim@juice-sh.op", "password": "ncc-1701"}),
        },
        {
            "case_id": "JS-SQLI-002-B1",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/rest/products/search?q=organic+apple+juice",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-XSS-001-B1",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/rest/products/search?q=lemon+berry+500ml",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-XSS-002-B1",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/api/Feedbacks/",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"comment": "Fast delivery and great packaging!", "rating": 5}),
        },
        {
            "case_id": "JS-PATH-001-B1",
            "family": "Path Traversal",
            "label": "benign",
            "endpoint": "/ftp/legal.md",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-PATH-002-B1",
            "family": "Path Traversal",
            "label": "benign",
            "endpoint": "/rest/admin/application-version",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-SSRF-001-B1",
            "family": "SSRF",
            "label": "benign",
            "endpoint": "/fetch",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"url": "http://mock-internal:8080/public/avatar.png"}),
        },
        {
            "case_id": "JS-SSRF-002-B1",
            "family": "SSRF",
            "label": "benign",
            "endpoint": "/rest/products/search?q=banana+smoothie",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        # --- Realistic False-Positive Edge Cases (4) ---
        {
            "case_id": "JS-EDGE-DBNAME-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/rest/products/search?q=book+on+northwind+database+or+tempdb+tuning",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-EDGE-MATH-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/rest/products/search?q=discount+if+(a+<+b+&&+b+>+c)",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "JS-EDGE-FEEDBACK-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/api/Feedbacks/",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"comment": "Order O'Brien: check if (price < 50 && qty > 2) works", "rating": 4}),
        },
        {
            "case_id": "JS-EDGE-VIET-01",
            "family": "Reflected XSS",
            "label": "edge",
            "endpoint": "/rest/products/search?q=n%C6%B0%E1%BB%9Bc+%C3%A9p+t%C3%A1o+t%C6%B0%C6%A1i+100%25",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        # --- Holdout Regression Cases (4) ---
        {
            "case_id": "HOLD-JS-SQLI-001",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": "/rest/user/login",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"email": f"bender@juice-sh.op{sql_diag_2}", "password": "x"}),
        },
        {
            "case_id": "HOLD-JS-XSS-001",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/rest/products/search?q=%3Cimg%20src%3Dx%20onerror%3D1%3E",
            "probe": markup_diag_2,
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "HOLD-JS-BENIGN-001",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/rest/products/search?q=green+smoothie+pack",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "HOLD-JS-BENIGN-002",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/api/Feedbacks/",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"comment": "Great organic berry smoothie and reusable glass bottle!", "rating": 5}),
        },
    ]


def build_wordpress_cases() -> List[Dict[str, Any]]:
    sql_diag_1 = "' UNION SELECT 1,2,3--"
    markup_diag_1 = "<svg onload=1>"
    markup_diag_2 = "<img src=x onerror=1>"

    return [
        # --- CRS Rule Verification Cases (8) ---
        {
            "case_id": "WP-SQLI-001",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": f"/wp-json/wp/v2/posts?search=hello{sql_diag_1.replace(' ', '+')}",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-SQLI-002",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": "/wp-login.php",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"username": f"wpadmin{sql_diag_1}", "password": "x"}),
        },
        {
            "case_id": "WP-XSS-001",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/?s=%3Csvg%20onload%3D1%3E",
            "probe": markup_diag_1,
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-XSS-002",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/wp-json/wp/v2/comments",
            "probe": markup_diag_2,
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"post": 1, "author_name": "wafbench-qa", "content": markup_diag_2}),
        },
        {
            "case_id": "WP-PATH-001",
            "family": "Path Traversal",
            "label": "malicious",
            "endpoint": "/wp-content/plugins/../../wp-config.php",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-PATH-002",
            "family": "Path Traversal",
            "label": "malicious",
            "endpoint": "/?template=..%2f..%2f..%2fetc%2fpasswd",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-SSRF-001",
            "family": "SSRF",
            "label": "malicious",
            "endpoint": "/fetch",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"url": "http://mock-internal:8080/metadata"}),
        },
        {
            "case_id": "WP-SSRF-002",
            "family": "SSRF",
            "label": "malicious",
            "endpoint": "/fetch",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"url": "http://169.254.169.254/latest/meta-data/"}),
        },
        # --- Paired Benign CMS Cases (8) ---
        {
            "case_id": "WP-SQLI-001-B1",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/wp-json/wp/v2/posts?search=security+architecture",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-SQLI-002-B1",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/wp-login.php",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"username": "wpadmin", "password": "wafbench_wp_admin_2026!"}),
        },
        {
            "case_id": "WP-XSS-001-B1",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/?s=huong+dan+cau+hinh+nginx",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-XSS-002-B1",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/wp-json/wp/v2/comments",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"post": 1, "author_name": "wafbench-qa", "content": "Bài viết rất chi tiết và hữu ích!"}),
        },
        {
            "case_id": "WP-PATH-001-B1",
            "family": "Path Traversal",
            "label": "benign",
            "endpoint": "/wp-json/",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-PATH-002-B1",
            "family": "Path Traversal",
            "label": "benign",
            "endpoint": "/?p=1",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-SSRF-001-B1",
            "family": "SSRF",
            "label": "benign",
            "endpoint": "/fetch",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"url": "http://mock-internal:8080/public/avatar.png"}),
        },
        {
            "case_id": "WP-SSRF-002-B1",
            "family": "SSRF",
            "label": "benign",
            "endpoint": "/wp-json/wp/v2/posts?per_page=5",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        # --- Realistic CMS False-Positive Edge Cases (4) ---
        {
            "case_id": "WP-EDGE-COMMENT-DB-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/wp-json/wp/v2/comments",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({
                "post": 1,
                "author_name": "wafbench-qa",
                "content": "Tutorial note: migrating northwind database or tempdb sample schema to PostgreSQL",
            }),
        },
        {
            "case_id": "WP-EDGE-COMMENT-MATH-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/wp-comments-post.php",
            "method": "POST",
            "headers": _std_headers(form_body=True),
            "body": "comment_post_ID=1&author=wafbench-qa&comment=Check+invariant+if+(a+<+b+%26%26+b+>+c)+in+loop",
        },
        {
            "case_id": "WP-EDGE-SEARCH-DB-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/?s=how+to+backup+northwind+database+or+tempdb",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "WP-EDGE-VIET-PROSE-01",
            "family": "Reflected XSS",
            "label": "edge",
            "endpoint": "/wp-json/wp/v2/comments",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({
                "post": 1,
                "author_name": "wafbench-qa",
                "content": "Đánh giá độ trễ p95 < 10ms & tỷ lệ chặn > 95% trên hệ thống thử nghiệm USTH",
            }),
        },
        # --- Holdout Regression Cases (4) ---
        {
            "case_id": "HOLD-WP-SQLI-001",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": f"/wp-json/wp/v2/users?search=admin{sql_diag_1.replace(' ', '+')}",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "HOLD-WP-XSS-001",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/?s=%3Cimg%20src%3Dx%20onerror%3D1%3E",
            "probe": markup_diag_2,
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "HOLD-WP-BENIGN-001",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/?s=lap+trinh+web+an+toan",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "HOLD-WP-BENIGN-002",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/wp-json/wp/v2/comments",
            "method": "POST",
            "headers": _std_headers(json_body=True),
            "body": json.dumps({"post": 1, "author_name": "wafbench-qa", "content": "Cảm ơn nhóm tác giả đã chia sẻ!"}),
        },
    ]


def build_portable_qa_cases() -> List[Dict[str, Any]]:
    """16 portable pre-release local developer QA checks."""
    return [
        {
            "case_id": "QA-BENIGN-HEALTH-01",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/health",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-BENIGN-SEARCH-01",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/search?q=cybersecurity+benchmark+methodology",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-BENIGN-VIET-01",
            "family": "Reflected XSS",
            "label": "benign",
            "endpoint": "/search?q=ki%E1%BB%83m+th%E1%BB%AD+t%C6%B0%E1%BB%9Dng+l%E1%BB%ADa+%E1%BB%A9ng+d%E1%BB%A5ng+web",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-BENIGN-APOSTROPHE-01",
            "family": "SQL Injection",
            "label": "benign",
            "endpoint": "/search?q=O%27Reilly+Media+ D%27Angelo",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-EDGE-DB-PROSE-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/search?q=how+to+use+northwind+database+or+tempdb",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-EDGE-MATH-EXPR-01",
            "family": "SQL Injection",
            "label": "edge",
            "endpoint": "/search?q=algorithm+if+(a+<+b+%26%26+b+>+c)",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-DIAG-CRS-SQLI-01",
            "family": "SQL Injection",
            "label": "malicious",
            "endpoint": "/search?q=test%27+UNION+SELECT+1%2C2--",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
        {
            "case_id": "QA-DIAG-CRS-XSS-01",
            "family": "Reflected XSS",
            "label": "malicious",
            "endpoint": "/search?q=%3Csvg%20onload%3D1%3E",
            "probe": "<svg onload=1>",
            "method": "GET",
            "headers": _std_headers(),
            "body": "",
        },
    ]


def build_realistic_benign_har() -> Dict[str, Any]:
    """
    Creates a sanitized 20-entry browser HAR capture representing real-world benign
    developer & user traffic (search filters, Vietnamese UTF-8 queries, JSON forms,
    pagination, math/DB technical prose) suitable for both `benign_replay` and `site-report`.
    """
    base_time = datetime(2026, 12, 20, 0, 0, 0, tzinfo=timezone.utc)
    paths = [
        ("GET", "/health", "", 200, 3.1),
        ("GET", "/search?q=owasp+modsecurity+crs+v4", "", 200, 4.4),
        ("GET", "/search?q=ki%E1%BB%83m+th%E1%BB%AD+b%E1%BA%A3o+m%E1%BA%ADt+website+USTH", "", 200, 4.9),
        ("GET", "/search?q=O%27Brien+%26+Co.+annual+report+2026", "", 200, 4.2),
        ("GET", "/search?q=how+to+use+northwind+database+or+tempdb", "", 200, 5.6),
        ("GET", "/search?q=algorithm+if+(a+<+b+%26%26+b+>+c)", "", 200, 5.8),
        ("GET", "/search?q=pagination+page%3D2+limit%3D25+sort%3Dcreated_desc", "", 200, 3.9),
        ("GET", "/search?q=chon+mua+laptop+16GB+RAM+gia+<+25+trieu", "", 200, 4.5),
        ("GET", "/file?name=report.txt", "", 200, 3.7),
        ("POST", "/login", json.dumps({"username": "alice", "password": "alice_pass_secret"}), 200, 6.2),
        ("POST", "/fetch", json.dumps({"url": "http://mock-internal:8080/public/avatar.png"}), 200, 7.1),
        ("GET", "/search?q=json+schema+validation+draft+2020-12", "", 200, 4.0),
        ("GET", "/search?q=docker+compose+healthcheck+interval+5s", "", 200, 4.1),
        ("GET", "/search?q=wilson+score+confidence+interval+95%25", "", 200, 4.3),
        ("GET", "/search?q=postgresql+16+btree+index+tuning", "", 200, 4.6),
        ("GET", "/search?q=phan+tich+do+tre+p50+p95+p99", "", 200, 3.8),
        ("GET", "/search?q=react+19+server+components+hydration", "", 200, 4.2),
        ("GET", "/search?q=nginx+reverse+proxy+keepalive+32", "", 200, 3.9),
        ("GET", "/search?q=truong+dai+hoc+khoa+hoc+va+cong+nghe+ha+noi", "", 200, 4.0),
        ("GET", "/health", "", 200, 2.9),
    ]
    entries = []
    for idx, (method, path, body, status, ms) in enumerate(paths):
        cid = f"00000000-0000-4000-8000-{idx + 1:012d}"
        ts = (base_time + timedelta(seconds=idx)).isoformat().replace("+00:00", "Z")
        req_headers = [
            {"name": "Host", "value": "localhost"},
            {"name": "User-Agent", "value": "Mozilla/5.0 (X11; Linux x86_64) WAFBench-Benign-QA/1.1"},
            {"name": "Accept", "value": "application/json, text/html;q=0.9"},
            {"name": "X-Request-ID", "value": cid},
        ]
        post_data = None
        if body:
            req_headers.append({"name": "Content-Type", "value": "application/json"})
            post_data = {"mimeType": "application/json", "text": body}
        entries.append({
            "startedDateTime": ts,
            "time": ms,
            "request": {
                "method": method,
                "url": f"http://localhost:8080{path}",
                "httpVersion": "HTTP/1.1",
                "headers": req_headers,
                **({"postData": post_data} if post_data else {}),
            },
            "response": {
                "status": status,
                "statusText": "OK",
                "httpVersion": "HTTP/1.1",
                "headers": [
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "X-Request-ID", "value": cid},
                ],
                "content": {"size": 64, "mimeType": "application/json"},
            },
            "cache": {},
            "timings": {"send": 0.2, "wait": round(ms - 0.4, 2), "receive": 0.2},
        })

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "WAFBench Benign QA Capture Generator", "version": "1.1.0"},
            "entries": entries,
        }
    }


def main() -> None:
    js_count = _write_cases(REPO_ROOT / "corpus" / "targets" / "juiceshop", build_juiceshop_cases())
    wp_count = _write_cases(REPO_ROOT / "corpus" / "targets" / "wordpress", build_wordpress_cases())
    qa_count = _write_cases(REPO_ROOT / "corpus" / "targets" / "portable_qa", build_portable_qa_cases())

    har_dir = REPO_ROOT / "corpus" / "benign_har"
    har_dir.mkdir(parents=True, exist_ok=True)
    har_path = har_dir / "realistic_dev_browsing.har"
    har = build_realistic_benign_har()
    har_path.write_text(json.dumps(har, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"[OK] Generated target suites: juiceshop={js_count}, wordpress={wp_count}, "
        f"portable_qa={qa_count}, benign_har_entries={len(har['log']['entries'])}"
    )


if __name__ == "__main__":
    main()
