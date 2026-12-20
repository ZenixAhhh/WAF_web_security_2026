"""
WAFBench Full-Screen Interactive Terminal User Interface (Textual Mode).

Adheres strictly to document/wafbench_agent_tui_guide.md (Sections 2.1, 4.3)
and AGENTS.md rules:
- Academic ANSI theme, zero emojis, zero pictographs.
- Zero placeholders: domain-grounded fallbacks only.
- Raw payloads escaped with rich.markup.escape (zero HTML leaks).
- Clean OpenSSH headless execution support.
"""

import argparse
import asyncio
import os
import shutil
import sys
from datetime import datetime
from typing import Dict

# Ensure repository root and runner directory are in sys.path
APP_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(APP_DIR)
RUNNER_DIR = os.path.join(REPO_ROOT, "runner")

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if RUNNER_DIR not in sys.path:
    sys.path.insert(0, RUNNER_DIR)

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import ContentSwitcher, Footer, Label, Static

import manager
from tui.renderables import build_lab_header
from tui.sanitizers import safe_str
from tui.theme import WAFBENCH_THEME
from tui.views.canary import CanaryResetView
from tui.views.exclusions import RuleExclusionView
from tui.views.local_qa import LocalQAAblationView
from tui.views.matrix import OverviewMatrixView
from tui.views.studio import PostingStudioView

VIEW_NAMES = {
    "view1": "View 1: Posting Studio",
    "view2": "View 2: Three-State Execution Matrix",
    "view3": "View 3: Live Canary & Fast Reset Gate (UC-01 & UC-03)",
    "view4": "View 4: C0 Baseline vs C1 Rule Exclusions (Table 4.4)",
    "view5": "View 5: Local Pre-Release QA, Benign HAR Replay & 4-Tier Ablation",
}


class WAFBenchTUI(App[None]):
    """
    WAFBench Full-Screen Academic Interactive Console.
    Inspired by Darren Burns' posting (https://github.com/darrenburns/posting),
    featuring a modern, keyboard-centric terminal HTTP client layout:
    - Left Sidebar: Collections & Requests tree (32 cases) with search filter
    - Upper Workspace: URL bar with Method badge, target selector, and [Send Probe]
    - Lower Workspace: Posting response status bar + 3-Tier evidence tabs
    - Keybindings [1-4] to switch between Studio, Matrix, Canary, and Exclusions
    """

    TITLE = "WAFBench Console"
    SUB_TITLE = "Posting-Inspired Terminal HTTP Client (ModSec v3 / CRS v4.0.0)"
    CSS_PATH = "posting.tcss"
    COMMAND_PALETTE_BINDING = "f12"
    COMMAND_PALETTE_DISPLAY = "Setting"

    BINDINGS = [
        Binding("1", "switch_view('view1')", "[1] Posting Studio", priority=True),
        Binding("2", "switch_view('view2')", "[2] 3-State Matrix", priority=True),
        Binding("3", "switch_view('view3')", "[3] Canary & Reset", priority=True),
        Binding("4", "switch_view('view4')", "[4] C0 vs C1 Exclusions", priority=True),
        Binding("5", "switch_view('view5')", "[5] Local QA & Ablation", priority=True),
        Binding("b", "trigger_burst", "[B] Burst Wave", priority=True),
        Binding("e", "trigger_export", "[E] Export CSV", priority=True),
        Binding("f1", "switch_view('view1')", show=False, priority=True),
        Binding("f2", "switch_view('view2')", show=False, priority=True),
        Binding("f3", "switch_view('view3')", show=False, priority=True),
        Binding("f4", "switch_view('view4')", show=False, priority=True),
        Binding("f5", "switch_view('view5')", show=False, priority=True),
        Binding("r", "refresh_status", "[R] Refresh", priority=True),
        Binding("q", "clean_quit", "[Q] Quit", priority=True),
        Binding("f12", "command_palette", "Setting", show=False, priority=True),
        Binding("ctrl+p", "command_palette", "palette", show=False),
    ]


    def __init__(self, initial_view: str = "view1", ascii_only: bool = False, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.initial_view = initial_view
        self.ascii_only = ascii_only
        self.stack_status: Dict[str, bool] = {
            "wb-gateway": False,
            "wb-app": False,
            "wb-app-db": False,
            "wb-mock": False,
            "wb-telemetry": False,
            "wb-event-db": False,
            "wb-dashboard": False,
        }
        remote_host = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
        transport_label = (
            "Local Docker"
            if shutil.which("docker")
            else (f"Remote SSH ({remote_host})" if remote_host else "Local Direct")
        )
        self.policy_meta: Dict[str, str] = {
            "mode": "DetectionOnly",
            "revision": "C0",
            "paranoia_level": os.getenv("CRS_PARANOIA_LEVEL", "1"),
            "inbound_threshold": os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"),
            "transport": transport_label,
        }

    def on_mount(self) -> None:
        """App initialization hook."""
        self.console.push_theme(WAFBENCH_THEME)
        self.refresh_telemetry_status()

    def compose(self) -> ComposeResult:
        """Constructs layout: Header -> Content Container -> Status Bar -> Footer."""
        yield Static(
            build_lab_header(self.stack_status, self.policy_meta),
            id="lab-header-widget",
        )

        with Container(id="content-container"):
            with ContentSwitcher(initial=self.initial_view, id="view-switcher"):
                yield PostingStudioView(id="view1")
                yield OverviewMatrixView(id="view2")
                yield CanaryResetView(id="view3")
                yield RuleExclusionView(id="view4")
                yield LocalQAAblationView(id="view5")

        yield Static(self._format_status_bar(self.initial_view), id="status-bar-widget")
        with Vertical(id="bottom-bar-container"):
            yield Footer()
            with Horizontal(id="subfooter-row"):
                yield Label("v1.0.0_CLI", id="footer-version-label")
                yield Label("© USTH Cybersecurity", id="footer-copyright-label")

    def _format_status_bar(self, active_view_id: str, extra_msg: str = "") -> str:
        view_title = VIEW_NAMES.get(active_view_id, active_view_id)
        msg_suffix = f"  |  [yellow]{safe_str(extra_msg)}[/yellow]" if extra_msg else ""
        return (
            f"[bold cyan]ACTIVE VIEW:[/] [bold white]{view_title}[/]  |  "
            f"[dim]Keys: [1-5] Switch Views | [R] Refresh | [Q] Quit[/dim]{msg_suffix}"
        )

    def action_switch_view(self, view_id: str) -> None:
        """Switches active view inside ContentSwitcher."""
        try:
            switcher = self.query_one("#view-switcher", ContentSwitcher)
            switcher.current = view_id
            self.set_focus(None)
            status_bar = self.query_one("#status-bar-widget", Static)
            status_bar.update(self._format_status_bar(view_id))
        except Exception:
            pass

    def action_clean_quit(self) -> None:
        """Exits cleanly back to terminal."""
        self.exit()

    def action_trigger_burst(self) -> None:
        """Triggers concurrent burst attack wave inside PostingStudioView."""
        try:
            studio = self.query_one(PostingStudioView)
            studio.action_run_burst()
        except Exception:
            pass

    def action_trigger_export(self) -> None:
        """Triggers 3-state execution matrix export to CSV."""
        try:
            studio = self.query_one(PostingStudioView)
            studio.export_csv_results()
        except Exception:
            pass

    def action_refresh_status(self) -> None:
        """Triggers manual telemetry and container refresh."""
        now_str = datetime.now().strftime("%H:%M:%S")
        self.refresh_telemetry_status()

        # Update active view
        try:
            switcher = self.query_one("#view-switcher", ContentSwitcher)
            cur = switcher.current
            if cur:
                active_widget = self.query_one(f"#{cur}")
                if hasattr(active_widget, "refresh_data"):
                    active_widget.refresh_data()
            status_bar = self.query_one("#status-bar-widget", Static)
            status_bar.update(self._format_status_bar(cur or "view1", f"Telemetry refreshed at {now_str}"))
        except Exception:
            pass

    def refresh_telemetry_status(self) -> None:
        """Queries Docker or live loopback HTTP/PostgreSQL health status for the 7 microservices."""
        services = ["wb-gateway", "wb-app", "wb-app-db", "wb-mock", "wb-telemetry", "wb-event-db", "wb-dashboard"]
        docker_ok = False
        try:
            p = manager._run_docker_cmd(["docker", "ps", "--format", "{{.Names}}"], timeout=3.0)
            if p.returncode == 0:
                docker_ok = True
                running_names = set(p.stdout.decode().splitlines())
                for svc in services:
                    self.stack_status[svc] = svc in running_names
        except Exception:
            docker_ok = False

        if not docker_ok:
            import requests
            from telemetry import db as telemetry_db

            for svc in services:
                self.stack_status[svc] = False
            try:
                gw = requests.get("http://127.0.0.1:8080/health", timeout=0.6, allow_redirects=False)
                self.stack_status["wb-gateway"] = gw.status_code == 200
            except Exception:
                pass
            try:
                ap = requests.get("http://127.0.0.1:8001/health", timeout=0.6, allow_redirects=False)
                if ap.status_code == 200:
                    self.stack_status["wb-app"] = True
                    self.stack_status["wb-app-db"] = ap.json().get("db") == "CONNECTED"
                    self.stack_status["wb-mock"] = True
            except Exception:
                pass
            try:
                rows = telemetry_db._execute("SELECT count(*) AS cnt FROM waf_audit_events;", fetch=True)
                if rows is not None:
                    self.stack_status["wb-event-db"] = True
                    self.stack_status["wb-telemetry"] = True
            except Exception:
                pass
            try:
                ui = requests.get("http://127.0.0.1:8501/_stcore/health", timeout=0.6, allow_redirects=False)
                self.stack_status["wb-dashboard"] = ui.status_code == 200
            except Exception:
                pass

        # Query ModSecurity engine mode
        try:
            rc, out, _ = manager.docker_exec("wb-gateway", ["grep", "-i", "SecRuleEngine", "/tmp/wafbench-modsec/main.conf"])
            if rc == 0:
                if "on" in out.lower() and "detectiononly" not in out.lower():
                    self.policy_meta["mode"] = "Blocking"
                else:
                    self.policy_meta["mode"] = "DetectionOnly"
        except Exception:
            pass

        # Update lab header renderable
        try:
            header_widget = self.query_one("#lab-header-widget", Static)
            header_widget.update(build_lab_header(self.stack_status, self.policy_meta))
        except Exception:
            pass


def query_system_state() -> tuple[Dict[str, bool], Dict[str, str]]:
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
    stack_status = {svc: False for svc in services}
    remote_host = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
    transport_label = (
        "Local Docker"
        if shutil.which("docker")
        else (f"Remote SSH ({remote_host})" if remote_host else "Local Direct")
    )
    policy_meta = {
        "mode": "DetectionOnly",
        "revision": "C0",
        "anomaly_threshold": os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"),
        "transport": transport_label,
    }
    try:
        p = manager._run_docker_cmd(["docker", "ps", "--format", "{{.Names}}"])
        running = set(p.stdout.decode().splitlines()) if p.returncode == 0 else set()
        for svc in services:
            stack_status[svc] = svc in running
    except Exception:
        pass

    try:
        rc, out, _ = manager.docker_exec("wb-gateway", ["grep", "-i", "SecRuleEngine", "/tmp/wafbench-modsec/main.conf"])
        if rc == 0:
            if "on" in out.lower() and "detectiononly" not in out.lower():
                policy_meta["mode"] = "Blocking"
            else:
                policy_meta["mode"] = "DetectionOnly"
    except Exception:
        pass

    return stack_status, policy_meta



def main() -> None:
    """CLI entrypoint for standalone textual application execution."""
    parser = argparse.ArgumentParser(
        prog="python3 -m tui.app",
        description="WAFBench Full-Screen Interactive Terminal UI (Textual Mode)\n"
                    "Academic 4-View Console adhering strictly to AGENTS.md rules.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--view",
        dest="initial_view",
        choices=["1", "2", "3", "4", "5"],
        default="1",
        help="Initial view index to display (1=Studio, 2=Matrix, 3=Canary, 4=Exclusions, 5=LocalQA). Default: 1.",
    )
    parser.add_argument(
        "--ascii",
        dest="ascii_only",
        action="store_true",
        help="Force pure ASCII borders for limited SSH terminals.",
    )
    parser.add_argument(
        "--test-run",
        action="store_true",
        help="Run self-test headless verification and exit cleanly with code 0.",
    )

    args = parser.parse_args()

    view_map = {
        "1": "view1",
        "2": "view2",
        "3": "view3",
        "4": "view4",
        "5": "view5",
    }
    target_view = view_map.get(args.initial_view, "view1")

    if args.test_run:
        # Headless automated verification
        async def _verify() -> None:
            app = WAFBenchTUI(initial_view=target_view, ascii_only=args.ascii_only)
            async with app.run_test() as pilot:
                print("[OK] Textual application composed and mounted successfully.")
                await pilot.press("1")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view1"
                await pilot.press("2")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view2"
                await pilot.press("3")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view3"
                await pilot.press("4")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view4"
                await pilot.press("5")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view5"
                print("[OK] Keybindings 1, 2, 3, 4, 5 verified cleanly.")
                await pilot.press("r")
                await pilot.pause()
                print("[OK] Keybinding 'r' (Refresh) executed cleanly.")
                await pilot.press("q")
                await pilot.pause()
                print("[OK] Keybinding 'q' (Quit) executed cleanly.")

        asyncio.run(_verify())
        sys.exit(0)

    # Launch live interactive full-screen app
    app = WAFBenchTUI(initial_view=target_view, ascii_only=args.ascii_only)
    app.run()


if __name__ == "__main__":
    main()
