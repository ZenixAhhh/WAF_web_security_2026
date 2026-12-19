"""System health, fixture reset, and WAF gateway state switching commands."""

import time
import os
import uuid
from typing import Tuple

import requests
from rich.prompt import Prompt
from rich.table import Table

import manager
from cli.config import DIRECT_URL, ENGINE_MAP, FIXTURE_EXPECTED, GATEWAY_URL, query_system_state
from cli.formatters import console
from oracle.sqli_oracle import get_fixture_counts
from oracle.xss_lfi_ssrf_oracle import get_mock_logs
from telemetry import db as telemetry_db
from tui.theme import BADGE_FAIL, BADGE_OK, DEFAULT_BOX


def check_app_health(base_url: str) -> Tuple[bool, str]:
    try:
        r = requests.get(f"{base_url}/health", headers={"X-Request-ID": str(uuid.uuid4())}, timeout=3.0, allow_redirects=False)
        if r.status_code != 200:
            return False, f"HTTP {r.status_code}"
        if r.json().get("db") != "CONNECTED":
            return False, "Database not connected"
        return True, "Online"
    except Exception as e:
        return False, str(e)


def trigger_reset(direct_url: str) -> Tuple[bool, float, str]:
    start = time.perf_counter()
    try:
        r = requests.post(f"{direct_url}/health/reset", headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())}, timeout=5.0, allow_redirects=False)
        duration_s = time.perf_counter() - start
        if r.status_code != 200:
            return False, duration_s, f"Reset returned HTTP {r.status_code}"
        if r.json().get("success") is not True or duration_s > 5:
            return False, duration_s, "Reset not acknowledged within five seconds"
        return True, duration_s, ""
    except Exception as e:
        duration_s = time.perf_counter() - start
        return False, duration_s, str(e)


def verify_fixture() -> Tuple[bool, str]:
    try:
        counts = get_fixture_counts()
        if counts != FIXTURE_EXPECTED:
            return False, f"Fixture mismatch: {counts} != {FIXTURE_EXPECTED}"
        return True, f"users={counts['users']}, articles={counts['articles']}, sessions={counts['sessions']}"
    except Exception as e:
        return False, f"Fixture check failed: {e}"


def prepare_state(state: str) -> Tuple[bool, str]:
    """Switches the WAF engine for a state and confirms with the canary request."""
    if state == "Direct-to-App":
        return True, "Direct baseline (WAF bypassed)"
    engine_val = ENGINE_MAP.get(state, "DetectionOnly")
    ok, err = manager.set_waf_mode(engine_val)
    if not ok:
        return False, f"Mode switch failed: {err}"
    if not manager.wait_gateway_ready(GATEWAY_URL):
        return False, "Gateway not ready after reload"
    deadline = time.time() + 10.0
    while True:
        c_ok, c_reason = manager.mode_canary(GATEWAY_URL, state)
        if c_ok or time.time() >= deadline:
            return c_ok, c_reason
        time.sleep(0.5)


def run_preflight_health_check() -> bool:
    """[1] Pre-Flight & Container Health Check (UC-01)."""
    console.print()
    console.print("[bold]UC-01: Running Pre-Flight & Container Readiness Verification...[/bold]")

    stack_status, policy_meta = query_system_state()
    table = Table(title="Container Health & Environment Readiness Table", box=DEFAULT_BOX, expand=True)
    table.add_column("Service Name", style="bold white", no_wrap=True)
    table.add_column("Target / Port", style="yellow")
    table.add_column("Status", no_wrap=True)
    table.add_column("Readiness Details", style="white")

    # This command must never reset fixtures. No socket access means unknown, not stopped.
    checks = []

    def add(name, port, ok, detail):
        checks.append(ok)
        badge = "[yellow]UNKNOWN[/yellow]" if ok is None else (BADGE_OK if ok else BADGE_FAIL)
        table.add_row(name, port, badge, detail)

    g_ok, g_detail = check_app_health(GATEWAY_URL)
    add("wb-gateway", GATEWAY_URL, g_ok, f"{policy_meta.get('mode')} · {g_detail}")
    add("wb-app", DIRECT_URL, *check_app_health(DIRECT_URL))
    can_inspect = policy_meta.get("docker_visible", False)
    if can_inspect:
        add("wb-app-db", "Internal", *verify_fixture())
        try:
            logs = get_mock_logs()
            add("wb-mock", "Internal", True, f"Log entries: {len(logs)}")
        except Exception:
            add("wb-mock", "Internal", False, "Could not verify mock")
    else:
        add("wb-app-db", "Internal", None, "App health includes DB connectivity. Fixture unreadable.")
        add("wb-mock", "Internal", None, "Docker access required for verification")
    try:
        rows = telemetry_db._execute("SELECT count(*) AS cnt FROM normalized_events;", fetch=True)
        add("wb-event-db", "Loopback", True, f"Normalized events: {rows[0]['cnt']}")
    except Exception:
        add("wb-event-db", "Loopback", False, "Database unavailable")
    worker = stack_status.get("wb-telemetry") if can_inspect else None
    add("wb-telemetry", "Internal", worker, "See scripts/verify_lab.py for end-to-end ingestion")
    url = "http://127.0.0.1:" + os.getenv("DASHBOARD_PORT", "8501")
    try:
        ui_ok = requests.get(url + "/_stcore/health", timeout=3, allow_redirects=False).status_code == 200
    except requests.RequestException:
        ui_ok = False
    add("wb-dashboard", url, ui_ok, "Streamlit readiness")
    console.print(table)
    ready = all(checks)
    console.print("All checks passed." if ready else "Readiness incomplete. No fixture changes made.")
    return ready


def run_switch_waf_state() -> None:
    """[3] Switch WAF Operating State (DetectionOnly <-> Blocking) & Canary Verify (UC-03)."""
    _, policy_meta = query_system_state()
    current_mode = policy_meta.get("mode", "DetectionOnly")

    console.print()
    console.print("[bold]UC-03: Switch WAF Operating State & Canary Verify[/bold]")
    console.print(f"Current Active Mode: [bold yellow][{current_mode}][/bold yellow]")
    console.print("\nSelect target operating state:")
    console.print("  [bold cyan][1][/bold cyan] DetectionOnly (:8080) [dim][Log rule matches, pass all traffic][/dim]")
    console.print("  [bold cyan][2][/bold cyan] Blocking (:8080)      [dim][Enforce HTTP 403 on anomaly threshold][/dim]")
    console.print("  [bold cyan][C][/bold cyan] Cancel switch\n")

    pick = Prompt.ask("Enter selection", choices=["1", "2", "C", "c"], default="1")
    if pick.lower() == "c":
        console.print("[dim]Mode switch canceled.[/dim]")
        return

    target_state = "DetectionOnly" if pick == "1" else "Blocking"
    with console.status(f"[bold cyan]Switching WAF mode to {target_state} and executing canary verification..."):
        ok, reason = prepare_state(target_state)

    if ok:
        console.print(f"[bold green][OK][/bold green] WAF Engine set to [bold yellow][{target_state} :8080][/bold yellow] ({reason})")
    else:
        console.print(f"[bold red][FAIL][/bold red] Mode switch failed: {reason}")
