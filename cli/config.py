"""Shared configuration, path bootstrapping, and corpus loading for WAFBench CLI."""

import json
import os
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple

import requests

CLI_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(CLI_PKG_DIR)
RUNNER_DIR = os.path.join(REPO_ROOT, "runner")

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if RUNNER_DIR not in sys.path:
    sys.path.insert(0, RUNNER_DIR)

from telemetry.env_loader import apply_dotenv_defaults

apply_dotenv_defaults()

import manager

DIRECT_URL = os.getenv("DIRECT_APP_URL", f"http://127.0.0.1:{os.getenv('DIRECT_APP_PORT', '8001')}")
GATEWAY_URL = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
CASES_DIR = os.path.join(REPO_ROOT, "corpus", "cases")
STATES = ["Direct-to-App", "DetectionOnly", "Blocking"]
ENGINE_MAP = {"DetectionOnly": "DetectionOnly", "Blocking": "On"}
FIXTURE_EXPECTED = {"users": 3, "articles": 3, "sessions": 0}


def query_system_state() -> Tuple[Dict[str, bool], Dict[str, str]]:
    """Gathers container readiness and ModSecurity engine configuration."""
    services = [
        "wb-gateway",
        "wb-app",
        "wb-app-db",
        "wb-mock",
        "wb-telemetry",
        "wb-event-db",
        "wb-dashboard",
    ]
    stack_status = {s: False for s in services}
    docker_visible = False
    try:
        p = manager._run_docker_cmd(["docker", "ps", "--format", "{{.Names}}"], timeout=4.0)
        if p.returncode == 0:
            docker_visible = True
            running = set(p.stdout.decode().splitlines())
            for s in services:
                stack_status[s] = s in running
        else:
            try:
                rg = requests.get(f"{GATEWAY_URL}/health", timeout=1.0)
                stack_status["wb-gateway"] = rg.status_code == 200
            except Exception:
                pass
            try:
                ra = requests.get(f"{DIRECT_URL}/health", timeout=1.0)
                stack_status["wb-app"] = ra.status_code == 200
            except Exception:
                pass
    except Exception:
        pass

    mode = "Unverified"
    try:
        rc, out, _ = manager.docker_exec(
            "wb-gateway",
            ["grep", "-i", "SecRuleEngine", "/tmp/wafbench-modsec/main.conf"],
            timeout=3.0,
        )
        if rc == 0 and out.strip():
            tokens = out.strip().split()
            if len(tokens) >= 2:
                mode = tokens[1]
    except Exception:
        pass

    remote_host = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
    transport = (
        "Local Docker"
        if shutil.which("docker")
        else (f"SSH Tunnel ({remote_host})" if remote_host else "Local Direct")
    )

    policy_meta = {
        "mode": mode,
        "docker_visible": docker_visible,
        "revision": "C1" if "c1" in os.getenv("WAF_PROFILE", "c0_baseline").lower() else "C0",
        "paranoia_level": os.getenv("CRS_PARANOIA_LEVEL", "1"),
        "inbound_threshold": os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"),
        "transport": transport,
    }
    return stack_status, policy_meta


def load_cases(category: Optional[str] = None) -> List[Dict[str, Any]]:
    """Loads all corpus cases or filters by attack family."""
    cases = []
    if not os.path.exists(CASES_DIR):
        return []
    for root, _, files in os.walk(CASES_DIR):
        for f in files:
            if f.endswith(".json"):
                path = os.path.join(root, f)
                try:
                    with open(path, "r", encoding="utf-8") as fp:
                        data = json.load(fp)
                        if category and category.lower() not in data.get("family", "").lower():
                            continue
                        cases.append(data)
                except Exception:
                    pass
    return sorted(cases, key=lambda x: x.get("case_id", ""))


def get_case_by_id(case_id: str) -> Optional[Dict[str, Any]]:
    for c in load_cases():
        if c.get("case_id", "").lower() == case_id.lower():
            return c
    return None
