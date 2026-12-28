"""Validate the complete run before invoking Compose or sending HTTP."""
import json
from pathlib import Path
from urllib.parse import urlsplit


def local_url(value: str) -> str:
    url = urlsplit(value)
    if (url.scheme != "http" or url.hostname not in {"127.0.0.1", "localhost", "::1"}
            or not url.port or url.username is not None or url.password is not None
            or url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("Use a loopback lab URL with an explicit port")
    return value.rstrip("/")


def load_cases(path: Path) -> list[dict]:
    cases = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list) or not cases:
        raise ValueError("Corpus must be a non-empty list")
    seen = set()
    for pos, case in enumerate(cases, 1):
        if not isinstance(case, dict) or not all(isinstance(case.get(key), str)
                for key in ("case_id", "label", "method", "endpoint", "body", "family")):
            raise ValueError(f"Invalid case #{pos}")
        cid = case["case_id"]
        headers = case.get("headers")
        if not cid.strip() or cid in seen:
            raise ValueError(f"Empty or repeated case ID at #{pos}")
        seen.add(cid)
        if (case["label"] not in ("benign", "malicious", "edge") or case["method"] not in ("GET", "POST")
                or not case["endpoint"].startswith("/") or case["endpoint"].startswith("//")
                or not isinstance(headers, dict) or any(not isinstance(v, str) or
                    k.lower() in ("x-request-id", "x-reset-token", "host") for k, v in headers.items())):
            raise ValueError(f"Invalid case fields for {cid}")
        if any(k.lower() == "content-type" and "application/json" in v.lower() for k, v in headers.items()):
            if not isinstance(json.loads(case["body"]), dict):
                raise ValueError(f"Expected a JSON object for {cid}")
    return cases
