"""CLI subcommands for local multi-target QA, benign HAR replay, and 4-tier ablation."""

from pathlib import Path
from typing import Optional
import uuid

import pandas as pd
from rich.table import Table

from cli.formatters import console
from runner.ablation import export_ablation_bundle
from runner.benign_replay import replay_benign_capture
from runner.targets.schema import builtin_targets, load_target_profile
from tui.theme import DEFAULT_BOX


REPO_ROOT = Path(__file__).resolve().parents[2]


def register(subparsers) -> None:
    subparsers.add_parser(
        "targets",
        help="List local pre-release WAF QA target profiles and corpus counts",
    )

    replay_p = subparsers.add_parser(
        "benign-replay",
        help="Replay sanitized benign HAR/JSONL against local wb-gateway to measure FPR",
    )
    replay_p.add_argument(
        "--capture",
        type=Path,
        default=REPO_ROOT / "corpus" / "benign_har" / "realistic_dev_browsing.har",
        help="Path to sanitized HAR or JSONL benign capture",
    )
    replay_p.add_argument(
        "--gateway",
        type=str,
        default="http://127.0.0.1:8080",
        help="Local loopback WAF gateway URL (127.0.0.1 / localhost only)",
    )
    replay_p.add_argument(
        "--host",
        type=str,
        default="localhost",
        help="Host header transmitted to local gateway",
    )
    replay_p.add_argument(
        "--max-requests",
        type=int,
        default=200,
        help="Maximum benign requests to replay",
    )

    ablation_p = subparsers.add_parser(
        "ablation",
        help="Compute 4-tier methodology ablation (HTTP-403 vs Calibrated vs Gray-box vs 3-Tier)",
    )
    ablation_p.add_argument(
        "--csv",
        type=Path,
        required=True,
        help="Benchmark transaction CSV produced by runner/test.py",
    )
    ablation_p.add_argument(
        "--target",
        type=str,
        default="lab_express",
        help="Target profile ID for report metadata",
    )
    ablation_p.add_argument(
        "--gotestwaf-json",
        type=Path,
        default=None,
        help="Optional local GoTestWAF JSON summary file for external reference",
    )


def _count_json_cases(folder: Path) -> int:
    if not folder.exists():
        return 0
    return sum(1 for _ in folder.rglob("*.json"))


def run_targets_list() -> int:
    table = Table(title="Local Pre-Release WAF QA Target Profiles (Loopback Only)", box=DEFAULT_BOX, expand=True)
    table.add_column("Target ID", style="bold cyan", no_wrap=True)
    table.add_column("Evidence Mode", style="bold yellow", no_wrap=True)
    table.add_column("Direct URL", style="green")
    table.add_column("Gateway URL", style="white")
    table.add_column("C1 Profile", style="magenta")
    table.add_column("Cases", justify="right", style="bold white")
    table.add_column("Description", style="dim white")

    for tid, prof in builtin_targets().items():
        cnt = _count_json_cases(prof.resolved_corpus_path())
        table.add_row(
            tid,
            prof.evidence_mode,
            prof.direct_url or "N/A",
            prof.gateway_url,
            prof.c1_profile,
            str(cnt),
            prof.description,
        )
    console.print()
    console.print(table)
    console.print()
    return 0


def run_benign_replay_cmd(args) -> int:
    out_dir = REPO_ROOT / "runner" / "results" / "benign_replay" / uuid.uuid4().hex
    summary = replay_benign_capture(
        capture_path=args.capture,
        gateway_url=args.gateway,
        host_header=args.host,
        output_dir=out_dir,
        max_requests=args.max_requests,
    )
    table = Table(title="Benign HAR Replay False-Positive QA Summary", box=DEFAULT_BOX)
    table.add_column("Indicator", style="bold cyan")
    table.add_column("Measured Value", style="bold white")
    table.add_row("Evidence Tier", summary["evidence_level"])
    table.add_row("Capture File", f"{summary['capture_file']} ({summary['input_sha256'][:12]}...)")
    table.add_row("Total Replayed / Audit Matched", f"{summary['total_replayed']} / {summary['evaluable_with_audit']}")
    fpr_d = f"{summary['detection_fpr_pct']}%" if summary["detection_fpr_pct"] is not None else "N/A"
    fpr_b = f"{summary['blocking_fpr_pct']}%" if summary["blocking_fpr_pct"] is not None else "N/A"
    table.add_row("Detection FPR (FP_D / TN_D)", f"{fpr_d} ({summary['fp_d']} / {summary['tn_d']})")
    table.add_row("Blocking FPR (FP_B / TN_B)", f"{fpr_b} ({summary['fp_b']} / {summary['tn_b']})")
    table.add_row("Unattributed HTTP 403", str(summary["unattributed_403_count"]))
    table.add_row("Latency p50 / p95 / p99 (ms)", f"{summary['p50_ms']} / {summary['p95_ms']} / {summary['p99_ms']}")
    rules = ", ".join(f"{k}:{v}" for k, v in summary["top_triggered_rules"].items()) or "None"
    table.add_row("Top Triggered CRS Rules", rules)
    table.add_row("Evidence Bundle (SHA256SUMS)", str(out_dir.relative_to(REPO_ROOT)))
    console.print()
    console.print(table)
    console.print()
    return 0


def run_ablation_cmd(args) -> int:
    profile = load_target_profile(args.target)
    df = pd.read_csv(args.csv)
    records = df.where(pd.notnull(df), None).to_dict(orient="records")
    out_dir = REPO_ROOT / "runner" / "results" / "ablation" / uuid.uuid4().hex
    gtw_path: Optional[Path] = args.gotestwaf_json
    bundle = export_ablation_bundle(
        records=records,
        output_dir=out_dir,
        target_id=profile.target_id,
        gotestwaf_json=gtw_path,
    )

    table = Table(
        title=f"4-Tier Methodology Ablation ({profile.target_id})",
        box=DEFAULT_BOX,
        expand=True,
    )
    table.add_column("Evidence Tier", style="bold cyan", no_wrap=True)
    table.add_column("Methodology", style="white")
    table.add_column("Evaluable", justify="right")
    table.add_column("DR (%)", justify="right")
    table.add_column("BR / OBR (%)", justify="right", style="bold yellow")
    table.add_column("FPR_B (%)", justify="right")
    table.add_column("Excluded", justify="right")
    table.add_column("FN_B_STAR", justify="right")
    table.add_column("Inflation vs M3", justify="right", style="bold magenta")

    for row in bundle["ablation_rows"]:
        dr_s = f"{row['detection_rate_pct']:.2f}%" if row["detection_rate_pct"] is not None else "N/A"
        br_s = f"{row['blocking_or_obr_pct']:.2f}%" if row["blocking_or_obr_pct"] is not None else "N/A"
        fpr_s = f"{row['fpr_blocking_pct']:.2f}%" if row["fpr_blocking_pct"] is not None else "N/A"
        inf_s = f"{row['br_inflation_vs_m3_pct']:+.2f}%" if row["br_inflation_vs_m3_pct"] is not None else "N/A"
        table.add_row(
            row["evidence_tier"],
            row["methodology"],
            str(row["evaluable_blocking"]),
            dr_s,
            br_s,
            fpr_s,
            str(row["unattributed_or_unresolved"]),
            str(row["fn_b_star_caught"]),
            inf_s,
        )

    console.print()
    console.print(table)
    console.print(f"[dim]Saved ablation bundle + SHA256SUMS to {out_dir.relative_to(REPO_ROOT)}[/dim]\n")
    return 0
