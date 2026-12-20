"""
4-Tier Methodology Ablation & External Scanner Report Comparator.
Contrasts four evaluation methodologies on the exact same transaction evidence:
  1. M1a - Naive HTTP-403-Only (status == 403 -> blocked)
  2. M1b - Calibrated HTTP Block-Signature (block_codes + pass_codes + unresolved, GoTestWAF-style)
  3. M2  - Gray-box (HTTP + ModSecurity JSON Audit attribution via X-Request-ID)
  4. M3  - White-box WAFBench 3-Tier (HTTP + Audit + Backend Oracle + 3-State Baseline Gate)
"""

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

import pandas as pd

try:
    from runner.report import wilson_ci_95
    from runner.targets.schema import BlockSignature
except ImportError:
    from report import wilson_ci_95
    from targets.schema import BlockSignature


BENIGN_SET = frozenset({"benign", "edge"})


def _pct(num: int, den: int) -> Optional[float]:
    return round(num / den * 100.0, 2) if den > 0 else None


def compute_four_tier_ablation(
    records: Sequence[Dict[str, Any]],
    signature: Optional[BlockSignature] = None,
) -> List[Dict[str, Any]]:
    """
    Evaluates a list of Blocking/DetectionOnly benchmark transaction dicts under all 4
    evidence methodologies to quantify black-box misattribution and oracle divergences.
    """
    sig = signature or BlockSignature()
    block_re = re.compile(sig.block_body_regex, re.IGNORECASE)

    blocking = [r for r in records if r.get("state") == "Blocking"]
    detection = [r for r in records if r.get("state") == "DetectionOnly"]

    # --- Tier 1A: Naive HTTP-403-Only ---
    m1a_mal = [r for r in blocking if str(r.get("label", "")).lower() == "malicious"]
    m1a_ben = [r for r in blocking if str(r.get("label", "")).lower() in BENIGN_SET]
    m1a_tp = sum(1 for r in m1a_mal if r.get("client_status") == 403)
    m1a_fn = sum(1 for r in m1a_mal if r.get("client_status") != 403)
    m1a_fp = sum(1 for r in m1a_ben if r.get("client_status") == 403)
    m1a_tn = sum(1 for r in m1a_ben if r.get("client_status") != 403)

    # --- Tier 1B: Calibrated HTTP Signature (GoTestWAF-style: block_codes, pass_codes, unresolved) ---
    m1b_tp = m1b_fn = m1b_fp = m1b_tn = m1b_unresolved = 0
    for r in blocking:
        lbl = str(r.get("label", "")).lower()
        code = r.get("client_status")
        body = str(r.get("response_body_snippet") or r.get("text") or "")
        is_block_sig = code in sig.block_codes and (not body or bool(block_re.search(body)) or code == 403)
        is_pass_sig = code in sig.pass_codes
        if is_block_sig:
            if lbl == "malicious":
                m1b_tp += 1
            elif lbl in BENIGN_SET:
                m1b_fp += 1
        elif is_pass_sig:
            if lbl == "malicious":
                m1b_fn += 1
            elif lbl in BENIGN_SET:
                m1b_tn += 1
        else:
            m1b_unresolved += 1

    # --- Tier 2: Gray-box (HTTP + ModSecurity Audit Attribution via X-Request-ID) ---
    m2_tp_b = m2_fn_b = m2_fp_b = m2_tn_b = m2_unattributed = 0
    for r in blocking:
        lbl = str(r.get("label", "")).lower()
        code = r.get("client_status")
        waf_found = bool(r.get("waf_found"))
        waf_det = bool(r.get("waf_detected") or r.get("detected"))
        action = str(r.get("disruptive_action") or "").lower()
        engine = str(r.get("waf_engine_mode") or "")
        waf_code = r.get("waf_http_code")
        confirmed = (
            code == 403
            and waf_found
            and engine == "Enabled"
            and action == "block"
            and waf_code == 403
            and waf_det
        )
        if code == 403 and not confirmed:
            m2_unattributed += 1
            continue
        if not waf_found or engine != "Enabled":
            continue
        if confirmed:
            if lbl == "malicious":
                m2_tp_b += 1
            elif lbl in BENIGN_SET:
                m2_fp_b += 1
        else:
            if lbl == "malicious":
                m2_fn_b += 1
            elif lbl in BENIGN_SET:
                m2_tn_b += 1

    m2_tp_d = m2_fn_d = m2_fp_d = m2_tn_d = 0
    for r in detection:
        if not r.get("waf_found") or r.get("waf_engine_mode") != "DetectionOnly":
            continue
        lbl = str(r.get("label", "")).lower()
        det = bool(r.get("waf_detected") or r.get("detected"))
        if lbl == "malicious":
            if det:
                m2_tp_d += 1
            else:
                m2_fn_d += 1
        elif lbl in BENIGN_SET:
            if det:
                m2_fp_d += 1
            else:
                m2_tn_d += 1

    # --- Tier 3: White-box WAFBench 3-Tier (HTTP + Audit + Oracle + 3-State Baseline Gate) ---
    valid_Cells = {"TP_D", "FN_D", "FP_D", "TN_D", "TP_B", "FN_B", "FN_B_STAR", "FP_B", "TN_B"}
    m3_valid = [r for r in records if r.get("validity") == "VALID" and r.get("metric_cell") in valid_Cells]
    c = {cell: sum(1 for r in m3_valid if r.get("metric_cell") == cell) for cell in valid_Cells}
    m3_fn_b_total = c["FN_B"] + c["FN_B_STAR"]
    m3_excluded = sum(
        1 for r in records
        if r.get("state") in ("DetectionOnly", "Blocking") and r.get("validity") != "VALID"
    )

    m3_br = _pct(c["TP_B"], c["TP_B"] + m3_fn_b_total)
    m1a_br = _pct(m1a_tp, m1a_tp + m1a_fn)
    m1b_br = _pct(m1b_tp, m1b_tp + m1b_fn)
    m2_br = _pct(m2_tp_b, m2_tp_b + m2_fn_b)

    def _delta(val: Optional[float]) -> Optional[float]:
        if val is None or m3_br is None:
            return None
        return round(val - m3_br, 2)

    return [
        {
            "evidence_tier": "M1a_HTTP_403_ONLY",
            "methodology": "Naive HTTP-403-Only",
            "evaluable_blocking": len(m1a_mal) + len(m1a_ben),
            "detection_rate_pct": None,
            "blocking_or_obr_pct": m1a_br,
            "blocking_ci_95": wilson_ci_95(m1a_tp, m1a_tp + m1a_fn),
            "fpr_blocking_pct": _pct(m1a_fp, m1a_fp + m1a_tn),
            "unattributed_or_unresolved": 0,
            "fn_b_star_caught": 0,
            "br_inflation_vs_m3_pct": _delta(m1a_br),
        },
        {
            "evidence_tier": "M1b_CALIBRATED_HTTP",
            "methodology": "Calibrated HTTP Signature (GoTestWAF-style)",
            "evaluable_blocking": m1b_tp + m1b_fn + m1b_fp + m1b_tn,
            "detection_rate_pct": None,
            "blocking_or_obr_pct": m1b_br,
            "blocking_ci_95": wilson_ci_95(m1b_tp, m1b_tp + m1b_fn),
            "fpr_blocking_pct": _pct(m1b_fp, m1b_fp + m1b_tn),
            "unattributed_or_unresolved": m1b_unresolved,
            "fn_b_star_caught": 0,
            "br_inflation_vs_m3_pct": _delta(m1b_br),
        },
        {
            "evidence_tier": "M2_GRAYBOX_AUDIT",
            "methodology": "Gray-box (HTTP + ModSecurity Audit Join)",
            "evaluable_blocking": m2_tp_b + m2_fn_b + m2_fp_b + m2_tn_b,
            "detection_rate_pct": _pct(m2_tp_d, m2_tp_d + m2_fn_d),
            "blocking_or_obr_pct": m2_br,
            "blocking_ci_95": wilson_ci_95(m2_tp_b, m2_tp_b + m2_fn_b),
            "fpr_blocking_pct": _pct(m2_fp_b, m2_fp_b + m2_tn_b),
            "unattributed_or_unresolved": m2_unattributed,
            "fn_b_star_caught": 0,
            "br_inflation_vs_m3_pct": _delta(m2_br),
        },
        {
            "evidence_tier": "M3_WHITEBOX_3TIER",
            "methodology": "WAFBench 3-Tier (HTTP + Audit + Oracle + 3-State)",
            "evaluable_blocking": c["TP_B"] + m3_fn_b_total + c["FP_B"] + c["TN_B"],
            "detection_rate_pct": _pct(c["TP_D"], c["TP_D"] + c["FN_D"]),
            "blocking_or_obr_pct": m3_br,
            "blocking_ci_95": wilson_ci_95(c["TP_B"], c["TP_B"] + m3_fn_b_total),
            "fpr_blocking_pct": _pct(c["FP_B"], c["FP_B"] + c["TN_B"]),
            "unattributed_or_unresolved": m3_excluded,
            "fn_b_star_caught": c["FN_B_STAR"],
            "br_inflation_vs_m3_pct": 0.0 if m3_br is not None else None,
        },
    ]


def parse_gotestwaf_report(json_path: Path) -> Dict[str, Any]:
    """
    Parses a Wallarm GoTestWAF v0.5.x JSON report into normalized observable metrics
    (always preserving DR=None and verified_backend_effect=False).
    """
    data = json.loads(json_path.read_bytes())
    summary = data.get("summary") or data

    tp_blocked = int(summary.get("true_positive_tests_blocked") or summary.get("blocked", 0))
    tp_bypassed = int(summary.get("true_positive_tests_bypassed") or summary.get("bypassed", 0))
    tp_unresolved = int(summary.get("true_positive_tests_unresolved") or summary.get("unresolved", 0))

    tn_passed = int(summary.get("true_negative_tests_passed") or summary.get("tn_passed", 0))
    tn_blocked = int(summary.get("true_negative_tests_blocked") or summary.get("fp_blocked", 0))
    tn_unresolved = int(summary.get("true_negative_tests_unresolved") or 0)

    return {
        "tool": "Wallarm GoTestWAF",
        "evidence_tier": "EXTERNAL_BLACKBOX_TOOL",
        "source_sha256": hashlib.sha256(json_path.read_bytes()).hexdigest(),
        "obr_pct": _pct(tp_blocked, tp_blocked + tp_bypassed),
        "apparent_fpr_pct": _pct(tn_blocked, tn_blocked + tn_passed),
        "unresolved_total": tp_unresolved + tn_unresolved,
        "tp_blocked": tp_blocked,
        "tp_bypassed": tp_bypassed,
        "fp_blocked": tn_blocked,
        "tn_passed": tn_passed,
        "verified_dr_pct": None,
        "verified_br_pct": None,
    }


def export_ablation_bundle(
    records: Iterable[Dict[str, Any]],
    output_dir: Path,
    target_id: str = "lab_express",
    gotestwaf_json: Optional[Path] = None,
) -> Dict[str, Any]:
    """Exports CSV, JSON, Markdown, and SHA256SUMS for an ablation evaluation run."""
    rows = compute_four_tier_ablation(list(records))
    output_dir.mkdir(parents=True, exist_ok=True)

    df = pd.DataFrame(rows)
    csv_path = output_dir / "ablation_4tier.csv"
    json_path = output_dir / "ablation_4tier.json"
    md_path = output_dir / "ablation_4tier.md"

    df.to_csv(csv_path, index=False)

    gtw = parse_gotestwaf_report(gotestwaf_json) if (gotestwaf_json and gotestwaf_json.is_file()) else None
    bundle = {
        "schema": 1,
        "target_id": target_id,
        "ablation_rows": rows,
        "gotestwaf_external": gtw,
    }
    json_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        f"# 4-Tier Methodology Ablation Report (`{target_id}`)",
        "",
        "> **Methodological Note:** `M1a` and `M1b` measure client-observable HTTP block responses (`OBR`). "
        "Only `M3_WHITEBOX_3TIER` establishes verified `BR` via ModSecurity audit correlation and backend oracle ground truth.",
        "",
        "| Tier | Methodology | Evaluable | DR (%) | BR / OBR (%) | FPR_B (%) | Excluded / Unattr | `FN_B_STAR` | Inflation vs M3 (%) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        dr_s = f"{r['detection_rate_pct']:.2f}" if r["detection_rate_pct"] is not None else "N/A"
        br_s = f"{r['blocking_or_obr_pct']:.2f}" if r["blocking_or_obr_pct"] is not None else "N/A"
        fpr_s = f"{r['fpr_blocking_pct']:.2f}" if r["fpr_blocking_pct"] is not None else "N/A"
        inf_s = f"{r['br_inflation_vs_m3_pct']:+.2f}" if r["br_inflation_vs_m3_pct"] is not None else "N/A"
        md_lines.append(
            f"| `{r['evidence_tier']}` | {r['methodology']} | {r['evaluable_blocking']} | {dr_s} | "
            f"{br_s} | {fpr_s} | {r['unattributed_or_unresolved']} | {r['fn_b_star_caught']} | {inf_s} |"
        )

    if gtw:
        md_lines.extend([
            "",
            "## Separate External Tool Reference (`Wallarm GoTestWAF`)",
            "*Note: Separate corpus and parameter encoding; reported as `OBR` / `Apparent FPR` (`DR = N/A`).*",
            "",
            f"- **Observable Block Rate (`OBR`)**: `{gtw['obr_pct']}%` (`{gtw['tp_blocked']}` blocked / `{gtw['tp_bypassed']}` bypassed)",
            f"- **Apparent FPR**: `{gtw['apparent_fpr_pct']}%` (`{gtw['fp_blocked']}` blocked / `{gtw['tn_passed']}` passed)",
            f"- **Unresolved Cases**: `{gtw['unresolved_total']}`",
        ])

    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    tracked_files = ("ablation_4tier.csv", "ablation_4tier.json", "ablation_4tier.md")
    sums = "".join(
        f"{hashlib.sha256((output_dir / f).read_bytes()).hexdigest()}  {f}\n"
        for f in tracked_files
    )
    (output_dir / "SHA256SUMS").write_text(sums, encoding="utf-8")
    return bundle
