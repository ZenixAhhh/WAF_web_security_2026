#!/usr/bin/env python3
"""
Sync Runner Benchmark Results to Event-DB (PostgreSQL)
Supports direct psycopg2 connection (when EVENT_DB_HOST is set or reachable)
and docker exec fallback. Preserves real metric_cell, WAF rules, and scores.
Author: Kieu Dang Vuong
"""

import json
import os
import subprocess
import sys

import pandas as pd

try:
    from report import calculate_metrics, save_metrics_to_db
except ImportError:
    from runner.report import calculate_metrics, save_metrics_to_db


def _to_verdict(validity: str, metric_cell: str) -> str:
    if validity.startswith("E_"):
        return "INVALID"
    if validity.startswith("I_"):
        return "INCONCLUSIVE"
    if metric_cell in ("FN_D", "FN_B", "FP_D", "FP_B"):
        return "FAIL"
    return "PASS"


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


def sync_csv_to_event_db(csv_file: str, config_revision: str = "C0", regression_pass_rate=None) -> bool:
    if not os.path.exists(csv_file):
        print(f"[!] CSV file not found: {csv_file}")
        return False

    df = pd.read_csv(csv_file)
    if df.empty:
        print("[!] CSV file is empty.")
        return False

    rows_data = []
    for _, r in df.iterrows():
        state = str(r.get("state", ""))
        validity = str(r.get("validity", "VALID") if not pd.isna(r.get("validity")) else "VALID")
        raw_cell = r.get("metric_cell")
        metric_cell = None if pd.isna(raw_cell) or str(raw_cell).strip() == "" else str(raw_cell).strip()
        if metric_cell is None:
            metric_cell = "BASELINE" if state == "Direct-to-App" and validity == "VALID" else "PENDING_TELEMETRY"

        client_status = None if pd.isna(r.get("client_status")) else int(r.get("client_status"))
        latency_val = None if pd.isna(r.get("latency_ms")) else round(float(r.get("latency_ms")), 2)
        backend_effect = bool(r.get("backend_effect") is True or str(r.get("backend_effect")).lower() == "true")
        waf_detected = bool(r.get("waf_detected") is True or str(r.get("waf_detected")).lower() == "true")
        rules = _parse_rules(r.get("matched_rule_ids"))
        root_rule_id = next((int(x) for x in rules if str(x).isdigit() and str(x) not in ("949110", "959100")), None)
        if root_rule_id is None and rules and str(rules[0]).isdigit():
            root_rule_id = int(rules[0])
        score_raw = r.get("anomaly_score")
        inbound_score = 0 if pd.isna(score_raw) else int(float(score_raw))
        disruptive_action = "block" if (state == "Blocking" and client_status == 403 and waf_detected) else ("allow" if state != "Direct-to-App" else "none")
        app_received = None if state == "Direct-to-App" else (False if disruptive_action == "block" else True)
        verdict = _to_verdict(validity, metric_cell)
        run_id_val = str(r.get("run_id") or r.get("batch_id"))

        rows_data.append((
            run_id_val,
            str(r.get("batch_id")),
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
        ))

    upsert_sql = """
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

    # 1. Try direct psycopg2 connection first
    try:
        import psycopg2
        from psycopg2.extras import execute_batch

        conn = psycopg2.connect(
            host=os.getenv("EVENT_DB_HOST", "localhost"),
            port=int(os.getenv("EVENT_DB_PORT", "5432")),
            dbname=os.getenv("EVENT_DB_NAME", "wafbench_events"),
            user=os.getenv("EVENT_DB_USER", "telemetry_user"),
            password=os.getenv("EVENT_DB_PASSWORD", "telemetry_secret_pass"),
            connect_timeout=3,
        )
        try:
            with conn.cursor() as cur:
                execute_batch(cur, upsert_sql, rows_data, page_size=200)
                cur.execute(
                    """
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
                        correlated_at = COALESCE(ne.correlated_at, CURRENT_TIMESTAMP)
                    FROM waf_audit_events wae
                    WHERE ne.correlation_id = wae.correlation_id
                      AND ne.batch_id = %s;
                    """,
                    (str(df.iloc[0].get("batch_id")),),
                )
            conn.commit()
        finally:
            conn.close()

        records = df.to_dict(orient="records")
        metrics = calculate_metrics(records)
        batch_id = str(records[0].get("batch_id") or "manual_batch")
        if config_revision == "C0" and str(records[0].get("profile", "")).lower() == "c1_tuned":
            config_revision = "C1"
        save_metrics_to_db(
            metrics,
            batch_id=batch_id,
            config_revision=config_revision,
            regression_pass_rate=regression_pass_rate,
        )
        print(f"[+] Synchronized {len(rows_data)} test records directly to event-db.")
        return True
    except Exception as direct_err:
        # 2. Fallback to docker exec wb-event-db
        def esc(val):
            if val is None:
                return "NULL"
            if isinstance(val, bool):
                return "true" if val else "false"
            if isinstance(val, (int, float)):
                return str(val)
            return "'" + str(val).replace("'", "''") + "'"

        sql_values = []
        for t in rows_data:
            sql_values.append(
                f"({esc(t[0])}, {esc(t[1])}, {esc(t[2])}, {esc(t[3])}, {esc(t[4])}, {esc(t[5])}, "
                f"{t[6]}, {esc(t[7])}, {esc(t[8])}, {esc(t[9])}, {esc(t[10])}, {esc(t[11])}, {esc(t[12])}, "
                f"{esc(t[13])}::jsonb, {esc(t[14])}, {esc(t[15])}, {esc(t[16])}, {esc(t[17])}, "
                f"{esc(t[18])}, {esc(t[19])}, {esc(t[20])}, {esc(t[21])}, {esc(t[22])}, {esc(t[23])}, {esc(t[24])})"
            )

        sql = f"""
        INSERT INTO normalized_events (
            run_id, batch_id, case_id, family_id, label, state, repetition, correlation_id,
            method, endpoint, client_status, latency_ms, request_sha256,
            matched_rule_ids, root_rule_id, inbound_score, disruptive_action, detected,
            app_received, backend_effect, oracle_observation, validity, invalid_reason, verdict, metric_cell
        ) VALUES {','.join(sql_values)}
        ON CONFLICT (correlation_id) DO UPDATE SET
            run_id = EXCLUDED.run_id,
            batch_id = EXCLUDED.batch_id,
            case_id = EXCLUDED.case_id,
            family_id = EXCLUDED.family_id,
            label = EXCLUDED.label,
            state = EXCLUDED.state,
            repetition = EXCLUDED.repetition,
            client_status = EXCLUDED.client_status,
            latency_ms = EXCLUDED.latency_ms,
            request_sha256 = EXCLUDED.request_sha256,
            backend_effect = EXCLUDED.backend_effect,
            oracle_observation = EXCLUDED.oracle_observation,
            validity = EXCLUDED.validity,
            invalid_reason = EXCLUDED.invalid_reason,
            verdict = EXCLUDED.verdict,
            metric_cell = EXCLUDED.metric_cell;
        """
        try:
            subprocess.run(
                ["docker", "exec", "-i", "wb-event-db", "psql", "-U", "telemetry_user", "-d", "wafbench_events", "-v", "ON_ERROR_STOP=1"],
                input=sql.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            print(f"[+] Synchronized {len(rows_data)} test records via docker exec to event-db.")
            return True
        except Exception as e:
            print(f"[-] Warning: Failed to sync to event-db (direct: {direct_err}; docker: {e})")
            return False


if __name__ == "__main__":
    target_csv = sys.argv[1] if len(sys.argv) > 1 else None
    if not target_csv:
        results_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
        csv_files = [os.path.join(results_dir, f) for f in os.listdir(results_dir) if f.endswith(".csv")]
        if not csv_files:
            print("[!] No CSV results found.")
            sys.exit(1)
        target_csv = max(csv_files, key=os.path.getmtime)

    print(f"[*] Syncing {target_csv} to event-db...")
    sync_csv_to_event_db(target_csv)
