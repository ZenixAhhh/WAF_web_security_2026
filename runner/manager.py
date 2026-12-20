#!/usr/bin/env python3
"""
Test Harness Request Manager: request replay, declarative gateway control,
and WAF evidence lookup via telemetry/event-db or local audit stream.
Author: Kieu Dang Vuong
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid

import requests

RUNNER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(RUNNER_DIR)
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from telemetry.env_loader import apply_dotenv_defaults
apply_dotenv_defaults()

from telemetry import db as telemetry_db
from telemetry.correlation import is_detected
from telemetry.log_parser import parse_audit_record
from runner.targets.schema import ensure_local_target_url

GATEWAY_CONTAINER = os.getenv("GATEWAY_CONTAINER", "wb-gateway")
APP_CONTAINER = os.getenv("APP_CONTAINER", "wb-app")
REMOTE_DOCKER_HOST = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
REMOTE_REPO_DIR = os.getenv("WAF_REMOTE_REPO_DIR", "WAF_USTH").strip()

# Host header sent to every target. Numeric IPs trigger CRS 920350.
HOST_HEADER = os.getenv("TARGET_HOST_HEADER", "localhost")
VOLATILE_HEADERS = {"x-request-id", "host"}
CANARY_ENDPOINT = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

_ACTIVE_GATEWAY_STATE = {
    "engine": os.getenv("WAF_RULE_ENGINE", "DetectionOnly"),
    "profile": os.getenv("WAF_PROFILE", "c0_baseline"),
    "backend_host": os.getenv("BACKEND_HOST", "vulnerable-app"),
    "backend_port": str(os.getenv("BACKEND_PORT", "3000")),
}


def reset_headers() -> dict:
    """Returns optional authorization headers for POST /health/reset."""
    token = os.getenv("RESET_AUTH_TOKEN", "").strip()
    return {"X-Reset-Token": token} if token else {}


def _run_docker_cmd(cmd: list, timeout: float = 20.0) -> subprocess.CompletedProcess:
    """Runs docker locally or via SSH if WAF_REMOTE_DOCKER_HOST is configured."""
    if shutil.which("docker"):
        try:
            return subprocess.run(cmd, cwd=REPO_DIR, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, stdout=b"", stderr=b"Docker command timed out")
        except OSError as exc:
            return subprocess.CompletedProcess(cmd, 127, stdout=b"", stderr=str(exc).encode())
    if REMOTE_DOCKER_HOST:
        remote_cmd = f"cd {shlex.quote(REMOTE_REPO_DIR)} && {shlex.join(cmd)}"
        ssh_cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", REMOTE_DOCKER_HOST, remote_cmd]
        return subprocess.run(ssh_cmd, capture_output=True, timeout=timeout)
    return subprocess.CompletedProcess(
        cmd,
        returncode=127,
        stdout=b"",
        stderr=b"docker not found in PATH and WAF_REMOTE_DOCKER_HOST is unset",
    )


def docker_exec(container: str, args: list, timeout: float = 10.0, user: str = None) -> tuple:
    """Runs a command inside a container without a TTY. Returns (returncode, stdout, stderr)."""
    cmd = ["docker", "exec"]
    if user:
        cmd += ["-u", user]
    cmd += [container] + args
    try:
        p = _run_docker_cmd(cmd, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except Exception as e:
        return -1, "", str(e)


def docker_logs(container: str, tail: int = 500, timeout: float = 10.0) -> str:
    try:
        p = _run_docker_cmd(["docker", "logs", "--tail", str(tail), container], timeout=timeout)
        return p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    except Exception:
        return ""


def request_fingerprint(case_data: dict) -> str:
    """SHA256 over method, endpoint, static headers and body: equal across states and repetitions."""
    headers = sorted(
        (k.lower(), v) for k, v in case_data.get("headers", {}).items() if k.lower() not in VOLATILE_HEADERS
    )
    parts = [case_data.get("method", "GET").upper(), case_data.get("endpoint", "")]
    parts += [f"{k}:{v}" for k, v in headers]
    parts.append(case_data.get("body", "") or "")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


class RequestManager:
    def __init__(self, timeout: float = 5.0):
        self.session = requests.Session()
        self.timeout = timeout

    def send_request(
        self,
        target_base_url: str,
        case_data: dict,
        correlation_id: str = None,
        host_header: str = None,
    ) -> dict:
        target_base_url = ensure_local_target_url(target_base_url)
        if not correlation_id:
            correlation_id = str(uuid.uuid4())

        endpoint = case_data.get("endpoint", "")
        method = case_data.get("method", "GET").upper()
        raw_body = case_data.get("body", "")
        effective_host = host_header or HOST_HEADER

        headers = {}
        for k, v in case_data.get("headers", {}).items():
            headers[k] = v.replace("{correlation_id}", correlation_id).replace("{host}", effective_host)
        headers["X-Request-ID"] = correlation_id
        headers["Host"] = effective_host

        self.session.cookies.clear()

        request_sha256 = request_fingerprint(case_data)
        try:
            t0 = time.perf_counter()
            resp = self.session.request(
                method=method,
                url=f"{target_base_url}{endpoint}",
                headers=headers,
                data=raw_body.encode("utf-8") if raw_body else None,
                timeout=self.timeout,
                allow_redirects=False,
            )
            latency_ms = (time.perf_counter() - t0) * 1000
            return {
                "success": True,
                "correlation_id": correlation_id,
                "request_sha256": request_sha256,
                "status_code": resp.status_code,
                "headers": resp.headers,
                "text": resp.text,
                "latency_ms": latency_ms,
                "error": None,
            }
        except Exception as e:
            return {
                "success": False,
                "correlation_id": correlation_id,
                "request_sha256": request_sha256,
                "status_code": None,
                "headers": {},
                "text": "",
                "latency_ms": None,
                "error": str(e),
            }


# ---------------------------------------------------------------------------
# Declarative WAF Gateway mode & profile control
# ---------------------------------------------------------------------------

def _run_local_reload() -> tuple:
    reload_cmd = os.getenv("WAF_LOCAL_RELOAD_CMD")
    if not reload_cmd:
        return False, "WAF_LOCAL_RELOAD_CMD not set"
    p = subprocess.run(shlex.split(reload_cmd), capture_output=True, text=True, timeout=10.0)
    return p.returncode == 0, (p.stderr or p.stdout).strip()


def _normalize_engine(engine: str) -> str:
    engine_map = {
        "detectiononly": "DetectionOnly",
        "blocking": "On",
        "on": "On",
        "off": "Off",
    }
    return engine_map.get(str(engine).strip().lower(), engine)


_PROFILE_EXCLUSION_FILES = {
    "c0_baseline": "exclusions_c0.conf",
    "c1_tuned": "exclusions_c1.conf",
    "juiceshop_c1": "exclusions_juiceshop_c1.conf",
    "wordpress_c1": "exclusions_wordpress_c1.conf",
}


def configure_gateway(
    engine: str = None,
    profile: str = None,
    backend_host: str = None,
    backend_port: int = None,
) -> tuple:
    """
    Declaratively configures waf-gateway engine (DetectionOnly | On), profile
    (c0_baseline | c1_tuned | juiceshop_c1 | wordpress_c1), and upstream backend
    by recreating the container with environment variables or updating local Nginx config paths.
    """
    if engine is not None:
        _ACTIVE_GATEWAY_STATE["engine"] = _normalize_engine(engine)
    if profile is not None:
        _ACTIVE_GATEWAY_STATE["profile"] = profile
    if backend_host is not None:
        _ACTIVE_GATEWAY_STATE["backend_host"] = str(backend_host)
    if backend_port is not None:
        _ACTIVE_GATEWAY_STATE["backend_port"] = str(backend_port)

    target_engine = _ACTIVE_GATEWAY_STATE["engine"]
    target_profile = _ACTIVE_GATEWAY_STATE["profile"]
    target_backend_host = _ACTIVE_GATEWAY_STATE["backend_host"]
    target_backend_port = _ACTIVE_GATEWAY_STATE["backend_port"]

    local_main = os.getenv("WAF_LOCAL_MAIN_CONF")
    local_excl = os.getenv("WAF_LOCAL_EXCLUSIONS_CONF")
    if (local_main and os.path.exists(local_main)) or local_excl:
        if local_main and os.path.exists(local_main) and engine is not None:
            with open(local_main, "r", encoding="utf-8") as fp:
                content = fp.read()
            updated = re.sub(r"^SecRuleEngine\s+\S+", f"SecRuleEngine {target_engine}", content, flags=re.MULTILINE)
            with open(local_main, "w", encoding="utf-8") as fp:
                fp.write(updated)

        if local_excl and profile is not None:
            src_name = _PROFILE_EXCLUSION_FILES.get(target_profile, "exclusions_c0.conf")
            src_path = os.path.join(REPO_DIR, "gateway", "modsec", "rules", src_name)
            excl_content = ""
            if os.path.exists(src_path):
                with open(src_path, "r", encoding="utf-8") as fp:
                    excl_content = fp.read()
            os.makedirs(os.path.dirname(local_excl), exist_ok=True)
            with open(local_excl, "w", encoding="utf-8") as fp:
                fp.write(excl_content.rstrip() + "\n")

        ok, msg = _run_local_reload()
        return ok, "" if ok else msg

    cmd = [
        "env",
        f"WAF_RULE_ENGINE={target_engine}",
        f"WAF_PROFILE={target_profile}",
        f"BACKEND_HOST={target_backend_host}",
        f"BACKEND_PORT={target_backend_port}",
        "docker",
        "compose",
        "up",
        "-d",
        "--force-recreate",
        "--no-deps",
        "waf-gateway",
    ]
    try:
        p = _run_docker_cmd(cmd, timeout=30.0)
        if p.returncode != 0:
            err = (p.stderr or p.stdout).decode("utf-8", "replace").strip()
            return False, err or f"docker compose exited {p.returncode}"
        return True, f"Gateway recreated (engine={target_engine}, profile={target_profile})"
    except Exception as e:
        return False, str(e)


def set_waf_mode(engine: str) -> tuple:
    """Sets SecRuleEngine (DetectionOnly | On) declaratively."""
    return configure_gateway(engine=engine)


def wait_gateway_ready(gateway_url: str, timeout: float = 10.0, health_path: str = "/health") -> bool:
    ensure_local_target_url(gateway_url)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{gateway_url}{health_path}", headers={"Host": HOST_HEADER}, timeout=2.0)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def mode_canary(gateway_url: str, state: str) -> tuple:
    """
    Sends a known XSS request through the gateway.
    DetectionOnly: must pass (200) and be detected in audit telemetry. Blocking: must get 403.
    """
    cid = str(uuid.uuid4())
    try:
        r = requests.get(
            f"{gateway_url}{CANARY_ENDPOINT}",
            headers={"X-Request-ID": cid, "Host": HOST_HEADER},
            timeout=5.0,
        )
        status = r.status_code
    except Exception as e:
        return False, f"canary request failed: {e}"

    expected = 403 if state == "Blocking" else 200
    if status != expected:
        return False, f"canary got HTTP {status}, expected {expected}"

    ev = find_waf_evidence(cid, timeout=1.5, client_status=status, state=state)
    if not ev["detected"]:
        return False, f"canary not detected in audit telemetry (source: {ev['source']})"
    return True, f"canary HTTP {status}, rules {','.join(ev['matched_rule_ids'])}"


# ---------------------------------------------------------------------------
# WAF evidence & App receipt correlation (Single Source of Truth)
# ---------------------------------------------------------------------------

_LOCAL_AUDIT_CACHE: dict = {}
_LOCAL_AUDIT_OFFSET: int = 0
_LOCAL_AUDIT_INODE = None

_LOCAL_APP_CACHE: set = set()
_LOCAL_APP_OFFSET: int = 0
_LOCAL_APP_INODE = None


def _refresh_local_audit_cache(path: str) -> None:
    global _LOCAL_AUDIT_CACHE, _LOCAL_AUDIT_OFFSET, _LOCAL_AUDIT_INODE
    if not os.path.exists(path):
        return
    st = os.stat(path)
    if _LOCAL_AUDIT_INODE != st.st_ino or st.st_size < _LOCAL_AUDIT_OFFSET:
        _LOCAL_AUDIT_CACHE.clear()
        _LOCAL_AUDIT_OFFSET = 0
        _LOCAL_AUDIT_INODE = st.st_ino
    with open(path, "r", encoding="utf-8", errors="replace") as fp:
        fp.seek(_LOCAL_AUDIT_OFFSET)
        while True:
            pos = fp.tell()
            line = fp.readline()
            if not line:
                break
            if not line.endswith("\n"):
                fp.seek(pos)
                break
            _LOCAL_AUDIT_OFFSET = fp.tell()
            parsed = parse_audit_record(line)
            if parsed and parsed.get("correlation_id"):
                _LOCAL_AUDIT_CACHE[parsed["correlation_id"]] = parsed


def _refresh_local_app_cache(path: str) -> None:
    global _LOCAL_APP_CACHE, _LOCAL_APP_OFFSET, _LOCAL_APP_INODE
    if not os.path.exists(path):
        return
    st = os.stat(path)
    if _LOCAL_APP_INODE != st.st_ino or st.st_size < _LOCAL_APP_OFFSET:
        _LOCAL_APP_CACHE.clear()
        _LOCAL_APP_OFFSET = 0
        _LOCAL_APP_INODE = st.st_ino
    with open(path, "r", encoding="utf-8", errors="replace") as fp:
        fp.seek(_LOCAL_APP_OFFSET)
        while True:
            pos = fp.tell()
            line = fp.readline()
            if not line:
                break
            if not line.endswith("\n"):
                fp.seek(pos)
                break
            _LOCAL_APP_OFFSET = fp.tell()
            s = line.strip()
            if s.startswith("{"):
                try:
                    cid = json.loads(s).get("correlation_id")
                    if cid:
                        _LOCAL_APP_CACHE.add(cid)
                except ValueError:
                    pass


def resolve_audit_source() -> str:
    local_audit = os.getenv("WAF_LOCAL_AUDIT_FILE")
    if local_audit and os.path.exists(local_audit):
        return "local_file"
    return "event_db"


def find_waf_evidence(
    correlation_id: str,
    timeout: float = 0.5,
    source: str = None,
    client_status: int = None,
    is_benign: bool = False,
    state: str = None,
    inbound_threshold: int = None,
    outbound_threshold: int = None,
) -> dict:
    """
    Looks up the ModSecurity audit record for a correlation ID via event-db
    (populated by telemetry/worker.py) or local audit file stream.
    Every WAF request is inspected uniformly without bypassing audit logs.
    """
    source = source or resolve_audit_source()
    if source == "local_file":
        adaptive_timeout = 0.05 if (is_benign and client_status == 200) else min(timeout, 0.25)
        sleep_step = 0.015
    else:
        adaptive_timeout = 0.12 if (is_benign and client_status == 200) else timeout
        sleep_step = 0.03

    deadline = time.time() + adaptive_timeout
    parsed = None
    local_audit = os.getenv("WAF_LOCAL_AUDIT_FILE")

    while True:
        if source == "local_file" and local_audit:
            _refresh_local_audit_cache(local_audit)
            parsed = _LOCAL_AUDIT_CACHE.get(correlation_id)
        else:
            parsed = telemetry_db.fetch_waf_audit_event(correlation_id)

        if parsed or time.time() >= deadline:
            break
        time.sleep(sleep_step)

    if not parsed:
        return {
            "found": False,
            "detected": False,
            "matched_rule_ids": [],
            "anomaly_score": None,
            "waf_http_code": None,
            "waf_engine_mode": None,
            "disruptive_action": "none",
            "source": source,
        }

    rule_ids = [str(r) for r in (parsed.get("matched_rule_ids") or [])]
    detected = is_detected(
        parsed,
        inbound_threshold=inbound_threshold,
        outbound_threshold=outbound_threshold,
    )
    return {
        "found": True,
        "correlation_id": parsed.get("correlation_id"),
        "waf_txn_id": parsed.get("waf_txn_id"),
        "raw_log_ref": parsed.get("raw_log_ref"),
        "interrupt_phase": parsed.get("interrupt_phase"),
        "detected": detected,
        "matched_rule_ids": rule_ids,
        "anomaly_score": parsed.get("inbound_score"),
        "outbound_score": parsed.get("outbound_score"),
        "waf_http_code": parsed.get("waf_http_code"),
        "waf_engine_mode": parsed.get("waf_engine_mode"),
        "disruptive_action": parsed.get("disruptive_action"),
        "root_rule_id": parsed.get("root_rule_id"),
        "root_rule_name": parsed.get("root_rule_name"),
        "waf_matched_variable": parsed.get("waf_matched_variable"),
        "waf_payload_snippet": parsed.get("waf_payload_snippet"),
        "source": source,
    }


def seen_by_app(correlation_id: str, timeout: float = 0.4, client_res: dict = None) -> bool:
    """
    Verifies whether the target vulnerable-app processed this correlation_id,
    using app-signed response headers, app access logs in event-db, local log file,
    or container stdout logs (never by inferring from HTTP 200 status).
    """
    if client_res:
        hdrs = {str(k).lower(): str(v) for k, v in (client_res.get("headers") or {}).items()}
        if hdrs.get("x-wafbench-app") == "vulnerable-app" and hdrs.get("x-request-id") == correlation_id:
            return True

    local_app_log = os.getenv("WAF_LOCAL_APP_LOG_FILE")
    deadline = time.time() + timeout
    while True:
        if local_app_log and os.path.exists(local_app_log):
            _refresh_local_app_cache(local_app_log)
            if correlation_id in _LOCAL_APP_CACHE:
                return True
        elif telemetry_db.has_app_access_event(correlation_id):
            return True
        else:
            lines = docker_logs(APP_CONTAINER, tail=300, timeout=2.0).splitlines()
            for line in lines:
                if correlation_id in line and line.lstrip().startswith("{"):
                    try:
                        if json.loads(line).get("correlation_id") == correlation_id:
                            return True
                    except ValueError:
                        pass
        if time.time() >= deadline:
            return False
        time.sleep(0.05)
