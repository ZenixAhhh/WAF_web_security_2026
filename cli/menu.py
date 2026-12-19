"""Interactive Mode 1 academic menu loop."""

import sys

from rich.prompt import Prompt

from cli.commands.batch import run_three_state_batch_interactive
from cli.commands.inspect import inspect_correlated_evidence_and_export
from cli.commands.probe import execute_probe_walkthrough, run_corpus_explorer_and_validator
from cli.commands.system import run_preflight_health_check, run_switch_waf_state
from cli.config import get_case_by_id, load_cases, query_system_state
from cli.formatters import console
from tui.app import WAFBenchTUI
from tui.renderables import build_lab_header


def interactive_menu() -> None:
    """Main interactive menu loop adhering to Section 4 Mode 1 specification."""
    while True:
        console.clear()
        stack_status, policy_meta = query_system_state()
        console.print(build_lab_header(stack_status, policy_meta))
        console.print()

        console.print("[bold white]Academic Operational Navigation Menu:[/bold white]\n")
        console.print("  [bold cyan][1][/bold cyan] Pre-Flight & Container Health Check (UC-01)")
        console.print("  [bold cyan][2][/bold cyan] Corpus Explorer & Paired Contrast Validator (UC-02)")
        console.print("  [bold cyan][3][/bold cyan] Switch WAF Operating State (DetectionOnly <-> Blocking) & Canary Verify (UC-03)")
        console.print("  [bold cyan][4][/bold cyan] Live Single-Probe 3-Tier Walkthrough (UC-04 / UC-05)")
        console.print("  [bold cyan][5][/bold cyan] Execute Full 3-State Empirical Batch (3 Repetitions per Case) (Table 5.3)")
        console.print("  [bold cyan][6][/bold cyan] Inspect Correlated Evidence & Export CSV Report (UC-06)")
        console.print("  [bold cyan][7][/bold cyan] Launch Full-Screen Interactive TUI Console (Textual Mode)")
        console.print("  [bold red][Q][/bold red] Quit Laboratory CLI\n")

        try:
            choice = Prompt.ask("[bold yellow]Enter selection[/bold yellow]", choices=["1", "2", "3", "4", "5", "6", "7", "Q", "q"], default="1")
        except (EOFError, KeyboardInterrupt):
            console.print("\n[bold cyan]Exiting WAFBench Laboratory CLI. Goodbye![/bold cyan]\n")
            sys.exit(0)

        if choice == "1":
            run_preflight_health_check()
            Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
        elif choice == "2":
            run_corpus_explorer_and_validator()
            Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
        elif choice == "3":
            run_switch_waf_state()
            Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
        elif choice == "4":
            cases = load_cases()
            console.print("\n[bold]Select an Attack Family or Case to test:[/bold]")
            quick_picks = [
                ("1", "SQLI-001", "SQL Injection Login Bypass (Malicious)"),
                ("2", "SQLI-001-B1", "Legitimate Login (Benign contrast)"),
                ("3", "XSS-001", "Reflected Script Tag (Malicious)"),
                ("4", "XSS-001-B1", "Normal Search Query (Benign contrast)"),
                ("5", "PATH-001", "Path Traversal /etc/passwd (Malicious)"),
                ("6", "SSRF-001", "Internal /metadata access (Malicious)"),
                ("7", "CUSTOM", "Choose any case from corpus items"),
            ]
            for num, cid, desc in quick_picks:
                console.print(f"  [cyan][{num}][/cyan] [bold]{cid:<12}[/bold] - {desc}")

            p_pick = Prompt.ask("\nSelect probe", choices=[q[0] for q in quick_picks], default="1")
            if p_pick == "7":
                all_ids = [c["case_id"] for c in cases]
                chosen_id = Prompt.ask("Enter Case ID", choices=all_ids, default=all_ids[0])
                case = get_case_by_id(chosen_id)
            else:
                chosen_id = [q[1] for q in quick_picks if q[0] == p_pick][0]
                case = get_case_by_id(chosen_id)

            if not case:
                console.print(f"[bold red]Unknown Case ID:[/] {chosen_id}")
                continue

            console.print("\n[bold]Select Evaluation State:[/bold]")
            console.print("  [cyan][1][/cyan] State 1: Direct-to-App (:8001) [dim][App baseline, no WAF][/dim]")
            console.print("  [cyan][2][/cyan] State 2: DetectionOnly (:8080) [dim][CRS active, no disruption][/dim]")
            console.print("  [cyan][3][/cyan] State 3: Blocking (:8080)      [dim][CRS active, 403 block][/dim]")
            s_pick = Prompt.ask("Select State", choices=["1", "2", "3"], default="3")
            state_map = {"1": "Direct-to-App", "2": "DetectionOnly", "3": "Blocking"}

            execute_probe_walkthrough(case, state_map[s_pick])
            Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
        elif choice == "5":
            run_three_state_batch_interactive()
            Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
        elif choice == "6":
            inspect_correlated_evidence_and_export()
            Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
        elif choice == "7":
            app = WAFBenchTUI()
            app.run()
        elif choice.upper() == "Q":
            console.print("\n[bold cyan]Exiting WAFBench Laboratory CLI. Goodbye![/bold cyan]\n")
            sys.exit(0)
