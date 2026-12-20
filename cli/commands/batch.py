"""Headless 3-state batch execution and concurrent burst simulator commands."""

import concurrent.futures
import os
import random
import sys
import subprocess
from pathlib import Path
import time
import uuid
from typing import Any, Dict, List, Optional

from rich.prompt import Prompt
from rich.table import Table

import manager
from cli.commands.system import prepare_state
from cli.config import DIRECT_URL, GATEWAY_URL, RUNNER_DIR, load_cases
from cli.formatters import console
from tui.theme import DEFAULT_BOX


def run_three_state_batch_interactive() -> None:
    """[5] Execute Full 3-State Empirical Batch (3 Repetitions per Case) (Table 5.3)."""
    console.print()
    console.print("[bold]UC-05: Execute Full 3-State Empirical Evaluation Batch[/bold]")
    reps_str = Prompt.ask("Repetitions per test case", default="3")
    try:
        reps = int(reps_str)
    except ValueError:
        reps = 3

    run_headless_batch(revision="C0", export_path=None, reps=reps)


def run_headless_batch(
    revision: str = "C0",
    export_path: Optional[str] = None,
    reps: int = 3,
    cases_filter: Optional[List[str]] = None,
    states_filter: Optional[List[str]] = None,
    target: str = "lab_express",
) -> int:
    """Delegate to the single runner so evidence and exclusion rules cannot diverge."""
    if reps < 1 or revision.upper() not in {"C0", "C1"}:
        return 2
    profile = "c1_tuned" if revision.upper() == "C1" else "c0_baseline"
    prefix = "run_" + uuid.uuid4().hex
    destination = Path(export_path) if export_path else None
    if destination and destination.exists():
        console.print("Refusing to overwrite existing results.")
        return 2
    command = [sys.executable, os.path.join(RUNNER_DIR, "test.py"),
               "--target", target, "--profile", profile, "--reps", str(reps), "--output-prefix", prefix]
    for case_id in cases_filter or []:
        command.extend(["--case", case_id])
    for state in states_filter or []:
        command.extend(["--state", state])
    result = subprocess.run(command, check=False)
    source = Path(RUNNER_DIR) / "results" / (prefix + ".csv")
    if destination and source.exists():
        destination.parent.mkdir(exist_ok=True, parents=True)
        with destination.open("xb") as fp:
            fp.write(source.read_bytes())
    return result.returncode


def run_concurrent_burst(
    concurrency: int = 10,
    total_requests: int = 50,
    family: Optional[str] = None,
    target_state: str = "Blocking",
) -> int:
    """
    Simulates concurrent attack waves against WAF or Direct App using a ThreadPoolExecutor.
    """
    cases = load_cases()
    if family:
        cases = [c for c in cases if c.get("family", "").lower() == family.lower()]
    malicious_cases = [c for c in cases if c.get("label") == "malicious"] or cases

    if not malicious_cases:
        console.print("[bold red][FAIL][/bold red] No attack test cases available for burst.")
        return 1

    is_waf = target_state != "Direct-to-App"
    target_url = GATEWAY_URL if is_waf else DIRECT_URL
    if is_waf:
        prepare_state(target_state)

    console.print()
    console.print("[bold cyan]================================================================================[/bold cyan]")
    console.print("[bold white]WAFBENCH CONCURRENT ATTACK BURST SIMULATOR[/bold white]")
    console.print(f"[cyan]Target:[/] [bold]{target_url}[/] ([bold yellow]{target_state}[/])  |  [cyan]Attack Cases Pool:[/] {len(malicious_cases)}")
    console.print(f"[cyan]Concurrency Wave:[/] [bold magenta]{concurrency} parallel workers[/]  |  [cyan]Total Probes:[/] [bold]{total_requests}[/]")
    console.print("[bold cyan]================================================================================[/bold cyan]\n")

    req_mgr = manager.RequestManager()
    results: List[Dict[str, Any]] = []
    t_start = time.time()

    def _worker_task(idx: int) -> Dict[str, Any]:
        case = random.choice(malicious_cases)
        cid = case.get("case_id", "BURST")
        corr_id = str(uuid.uuid4())
        res = req_mgr.send_request(target_url, case, corr_id)
        return {
            "req_index": idx,
            "case_id": cid,
            "status_code": res.get("status_code", 0),
            "latency_ms": res.get("latency_ms", 0.0),
            "correlation_id": corr_id,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(_worker_task, i + 1) for i in range(total_requests)]
        for f in concurrent.futures.as_completed(futures):
            try:
                results.append(f.result())
            except Exception as exc:
                results.append({"status_code": 0, "latency_ms": 0.0, "error": str(exc)})

    t_total = time.time() - t_start
    rps = round(total_requests / t_total, 1) if t_total > 0 else 0.0

    c_403 = sum(1 for r in results if r.get("status_code") == 403)
    c_200 = sum(1 for r in results if r.get("status_code") == 200)
    c_other = sum(1 for r in results if r.get("status_code") not in (200, 403))
    latencies = [r["latency_ms"] for r in results if (r.get("latency_ms") or 0) > 0]
    avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    min_lat = round(min(latencies), 1) if latencies else 0.0
    max_lat = round(max(latencies), 1) if latencies else 0.0

    table = Table(title="Concurrent Attack Burst Evaluation Summary", box=DEFAULT_BOX)
    table.add_column("Metric / Indicator", style="bold cyan")
    table.add_column("Empirical Value", style="bold white")
    table.add_column("Operational Context", style="dim white")

    table.add_row("Total Dispatched Requests", str(total_requests), "Parallel burst wave volume")
    table.add_row("Concurrency Level", f"{concurrency} parallel workers", "Simultaneous active connections")
    table.add_row("Total Burst Duration", f"{round(t_total, 3)} seconds", "Total wall-clock duration")
    table.add_row("Throughput (RPS)", f"{rps} req/sec", "Empirical attack flood velocity")

    rate_403 = round((c_403 / total_requests) * 100, 1) if total_requests else 0
    rate_200 = round((c_200 / total_requests) * 100, 1) if total_requests else 0
    table.add_row(
        "HTTP 403 observed",
        f"[bold red]{c_403} ({rate_403}%)[/bold red]",
        "No backend verdict" if is_waf else "N/A (Bypassed Gateway)",
    )
    table.add_row(
        "HTTP 200 observed",
        f"[bold green]{c_200} ({rate_200}%)[/bold green]",
        "No inference about detection",
    )
    if c_other > 0:
        table.add_row("Errors / Dropped (5xx / Timeout)", f"[yellow]{c_other}[/yellow]", "Backend errors or connection resets")

    table.add_row("Latency (Min / Avg / Max)", f"{min_lat}ms / {avg_lat}ms / {max_lat}ms", "Round-trip gateway response time")

    console.print()
    console.print(table)
    console.print()
    return 0
