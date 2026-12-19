#!/usr/bin/env python3
"""
Sync Runner Benchmark Results to Event-DB (PostgreSQL)
Uses standardized psycopg2 connection via telemetry.db, processes multi-batch
DataFrames per batch_id, correlates against waf_audit_events, and persists
batch KPIs in evaluation_metrics.
Author: Kieu Dang Vuong
"""

import json
import os
import sys

import pandas as pd

RUNNER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(RUNNER_DIR)
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from telemetry.env_loader import apply_dotenv_defaults
apply_dotenv_defaults()

from telemetry import db as telemetry_db
from telemetry.log_parser import is_valid_detection_rule

try:
    from report import calculate_metrics, save_metrics_to_db
except ImportError:
    from runner.report import calculate_metrics, save_metrics_to_db


def _to_verdict(validity: str, metric_cell: str) -> str:
    if validity.startswith("E_"):
        return "INVALID"
    if validity.startswith("I_"):
        return "INCONCLUSIVE"
    if metric_cell in ("FN_D", "FN_B", "FN_B_STAR", "FP_D", "FP_B"):
        return "FAIL"
    return "PASS" if validity == "VALID" and metric_cell in {"BASELINE", "TP_D", "TP_B", "TN_D", "TN_B"} else "INCONCLUSIVE"


def _parse_rules(val) -> list:
    if pd.isna(val) or val is None or str(val).strip() == "":
        return []
    out = []
    for part in str(val).split(","):
        p = part.strip()
        if not p:
            continue
        out.append(int(p) if p.isdigit() else p)
    return out


def _resolve_batch_config_revision(batch_df: pd.DataFrame, default_rev: str) -> str:
    if "profile" in batch_df.columns:
        profiles = [str(p).lower() for p in batch_df["profile"].dropna().unique()]
        if any("c1" in p for p in profiles):
            return "C1"
        if any("c0" in p for p in profiles):
            return "C0"
    return default_rev


def _compute_batch_rpr(records: list, fallback_rpr=None):
    hold_rows = [
        r for r in records
        if str(r.get("case_id", "")).startswith("HOLD-")
        and r.get("state") != "Direct-to-App"
        and r.get("validity") == "VALID"
    ]
    if not hold_rows:
        return fallback_rpr
    hold_pass = sum(1 for r in hold_rows if r.get("metric_cell") in ("TP_D", "TN_D", "TP_B", "TN_B"))
    return round(hold_pass / len(hold_rows) * 100.0, 2)


def _prepare_row_tuple(r: pd.Series) -> tuple:
    state = str(r.get("state", ""))
    validity = str(r.get("validity")) if not pd.isna(r.get("validity")) else "E_INPUT"
    raw_cell = r.get("metric_cell")
    metric_cell = None if pd.isna(raw_cell) or str(raw_cell).strip() == "" else str(raw_cell).strip()
    if validity != "VALID":
        metric_cell = None
    elif metric_cell is None:
        metric_cell = "BASELINE" if state == "Direct-to-App" and validity == "VALID" else "PENDING_TELEMETRY"

    client_status = None if pd.isna(r.get("client_status")) else int(r.get("client_status"))
    latency_val = None if pd.isna(r.get("latency_ms")) else round(float(r.get("latency_ms")), 2)
    backend_effect = {"true": True, "false": False}.get(str(r.get("backend_effect")).lower())
    waf_detected = bool(r.get("waf_detected") is True or str(r.get("waf_detected")).lower() == "true")
    rules = _parse_rules(r.get("matched_rule_ids"))
    root_rule_id = next((int(x) for x in rules if is_valid_detection_rule(x)), None)
    if root_rule_id is None and rules and str(rules[0]).isdigit():
        root_rule_id = int(rules[0])
    score_raw = r.get("anomaly_score")
    inbound_score = 0 if pd.isna(score_raw) else int(float(score_raw))
    disruptive_action = str(r.get("disruptive_action"))
    if disruptive_action not in {"allow", "block"}:
        disruptive_action = "none"
    app_received = {"true": True, "false": False}.get(str(r.get("app_received")).lower())
    verdict = _to_verdict(validity, metric_cell)
    batch_id_val = str(r.get("batch_id") or "manual_batch")
    run_id_val = str(r.get("run_id") or batch_id_val)

    return (
        run_id_val,
        batch_id_val,
        str(r.get("case_id")),
        str(r.get("family")),
        str(r.get("label")),
        state,
        int(r.get("repetition", 1)),
        str(r.get("correlation_id")),
        None if pd.isna(r.get("method")) else str(r.get("method")),
        None if pd.isna(r.get("endpoint")) else str(r.get("endpoint")),
        client_status,
        latency_val,
        None if pd.isna(r.get("request_sha256")) else str(r.get("request_sha256")),
        json.dumps(rules),
        root_rule_id,
        inbound_score,
        disruptive_action,
        waf_detected,
        app_received,
        backend_effect,
        None if pd.isna(r.get("oracle_observation")) else str(r.get("oracle_observation")),
        validity,
        None if pd.isna(r.get("invalid_reason")) else str(r.get("invalid_reason")),
        verdict,
        metric_cell,
    )


_UPSERT_SQL = """
INSERT INTO normalized_events (
    run_id, batch_id, case_id, family_id, label, state, repetition, correlation_id,
    method, endpoint, client_status, latency_ms, request_sha256,
    matched_rule_ids, root_rule_id, inbound_score, disruptive_action, detected,
    app_received, backend_effect, oracle_observation, validity, invalid_reason, verdict, metric_cell
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s,
    %s, %s, %s, %s, %s,
    %s::jsonb, %s, %s, %s, %s,
    %s, %s, %s, %s, %s, %s, %s
)
ON CONFLICT (correlation_id) DO UPDATE SET
    run_id = EXCLUDED.run_id,
    batch_id = EXCLUDED.batch_id,
    case_id = EXCLUDED.case_id,
    family_id = EXCLUDED.family_id,
    label = EXCLUDED.label,
    state = EXCLUDED.state,
    repetition = EXCLUDED.repetition,
    method = COALESCE(EXCLUDED.method, normalized_events.method),
    endpoint = COALESCE(EXCLUDED.endpoint, normalized_events.endpoint),
    client_status = EXCLUDED.client_status,
    latency_ms = EXCLUDED.latency_ms,
    request_sha256 = EXCLUDED.request_sha256,
    matched_rule_ids = CASE
        WHEN jsonb_array_length(normalized_events.matched_rule_ids) > 0 THEN normalized_events.matched_rule_ids
        ELSE EXCLUDED.matched_rule_ids
    END,
    root_rule_id = COALESCE(normalized_events.root_rule_id, EXCLUDED.root_rule_id),
    inbound_score = GREATEST(COALESCE(normalized_events.inbound_score, 0), COALESCE(EXCLUDED.inbound_score, 0)),
    disruptive_action = CASE
        WHEN normalized_events.waf_txn_id IS NOT NULL THEN normalized_events.disruptive_action
        ELSE EXCLUDED.disruptive_action
    END,
    detected = (normalized_events.detected OR EXCLUDED.detected),
    app_received = COALESCE(EXCLUDED.app_received, normalized_events.app_received),
    backend_effect = EXCLUDED.backend_effect,
    oracle_observation = EXCLUDED.oracle_observation,
    validity = EXCLUDED.validity,
    invalid_reason = EXCLUDED.invalid_reason,
    verdict = EXCLUDED.verdict,
    metric_cell = EXCLUDED.metric_cell;
"""

_CORRELATE_BATCH_SQL = """
UPDATE normalized_events ne
SET
    waf_txn_id = COALESCE(ne.waf_txn_id, wae.waf_txn_id),
    root_rule_id = COALESCE(ne.root_rule_id, NULLIF(wae.parsed->>'root_rule_id', '')::int),
    root_rule_name = COALESCE(ne.root_rule_name, NULLIF(wae.parsed->>'root_rule_name', '')),
    waf_matched_variable = COALESCE(ne.waf_matched_variable, NULLIF(wae.parsed->>'waf_matched_variable', '')),
    waf_payload_snippet = COALESCE(ne.waf_payload_snippet, NULLIF(wae.parsed->>'waf_payload_snippet', '')),
    raw_log_ref = COALESCE(ne.raw_log_ref, NULLIF(wae.parsed->>'raw_log_ref', '')),
    waf_engine_mode = COALESCE(ne.waf_engine_mode, NULLIF(wae.parsed->>'waf_engine_mode', '')),
    interrupt_phase = COALESCE(ne.interrupt_phase, NULLIF(wae.parsed->>'interrupt_phase', '')::int),
    runner_validity = ne.validity,
    runner_invalid_reason = ne.invalid_reason,
    waf_http_code = (wae.parsed->>'waf_http_code')::int,
    correlated_at = CURRENT_TIMESTAMP
FROM waf_audit_events wae
WHERE ne.correlation_id = wae.correlation_id
  AND ne.batch_id = %s;
"""


def sync_csv_to_event_db(csv_file: str, config_revision: str = "C0", regression_pass_rate=None) -> bool:
    if not os.path.exists(csv_file):
        print(f"[!] CSV file not found: {csv_file}")
        return False

    df = pd.read_csv(csv_file)
    if df.empty:
        print("[!] CSV file is empty.")
        return False

    if "correlation_id" not in df or df["correlation_id"].isna().any() or df["correlation_id"].duplicated().any():
        print("Missing or duplicated request IDs")
        return False
    if "metric_cell" in df and df["metric_cell"].isin(["TP_B", "FP_B", "FN_B_STAR"]).any():
        block = df[df["metric_cell"].isin(["TP_B", "FP_B", "FN_B_STAR"])]
        if not {"disruptive_action", "waf_engine_mode", "waf_http_code", "raw_log_ref"}.issubset(block.columns) or not (
            block["disruptive_action"].eq("block") & block["waf_engine_mode"].eq("Enabled")
            & block["waf_http_code"].eq(403) & block["client_status"].eq(403) & block["raw_log_ref"].notna()
            & block["backend_effect"].eq(block["metric_cell"].eq("FN_B_STAR"))
        ).all():
            print("Unverified block in CSV. Historical files are for offline review only.")
            return False

    if "batch_id" not in df.columns:
        df["batch_id"] = "manual_batch"
    else:
        df["batch_id"] = df["batch_id"].fillna("manual_batch").astype(str)

    try:
        from psycopg2.extras import execute_batch

        telemetry_db.ensure_schema()
        conn = telemetry_db.get_connection()
        total_synced = 0
        batch_summaries = []

        try:
            with conn.cursor() as cur:
                for batch_id, batch_df in df.groupby("batch_id", sort=False):
                    rows_data = [_prepare_row_tuple(r) for _, r in batch_df.iterrows()]
                    execute_batch(cur, _UPSERT_SQL, rows_data, page_size=200)
                    cur.execute(_CORRELATE_BATCH_SQL, (str(batch_id),))
                    total_synced += len(rows_data)
                    batch_summaries.append((str(batch_id), batch_df))
            conn.commit()
        finally:
            conn.close()

        for batch_id, batch_df in batch_summaries:
            records = batch_df.to_dict(orient="records")
            metrics = calculate_metrics(records)
            rev = _resolve_batch_config_revision(batch_df, config_revision)
            rpr = _compute_batch_rpr(records, regression_pass_rate)
            save_metrics_to_db(
                metrics,
                batch_id=batch_id,
                config_revision=rev,
                regression_pass_rate=rpr,
            )

        print(f"[+] Synchronized {total_synced} test records across {len(batch_summaries)} batch(es) to event-db.")
        return True
    except Exception as err:
        print(f"[-] Error: Failed to sync to event-db: {err}")
        return False


if __name__ == "__main__":
    target_csv = sys.argv[1] if len(sys.argv) > 1 else None
    if not target_csv:
        results_dir = os.path.join(RUNNER_DIR, "results")
        csv_files = [os.path.join(results_dir, f) for f in os.listdir(results_dir) if f.endswith(".csv")]
        if not csv_files:
            print("[!] No CSV results found.")
            sys.exit(1)
        target_csv = max(csv_files, key=os.path.getmtime)

    print(f"[*] Syncing {target_csv} to event-db...")
    ok = sync_csv_to_event_db(target_csv)
    sys.exit(0 if ok else 1)
