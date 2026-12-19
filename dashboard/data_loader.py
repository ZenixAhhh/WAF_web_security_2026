#!/usr/bin/env python3
"""
Shared PostgreSQL Event-DB Loader & Metadata Resolver for WAFBench Streamlit Dashboard.
Eliminates hardcoded 500-row limits and hardcoded CRS metadata badges.
"""

import json
import os
import sys
import time
from typing import Any, Dict, Optional, Tuple

import pandas as pd

DASHBOARD_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(DASHBOARD_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

try:
    from telemetry.env_loader import apply_dotenv_defaults
    apply_dotenv_defaults()
except ImportError:
    pass


def get_event_db_params() -> Dict[str, Any]:
    default_host = "event-db" if os.path.exists("/.dockerenv") else "localhost"
    return {
        "host": os.getenv("EVENT_DB_HOST", default_host),
        "port": int(os.getenv("EVENT_DB_PORT", "5432")),
        "dbname": os.getenv("EVENT_DB_NAME", "wafbench_events"),
        "user": os.getenv("EVENT_DB_USER", "telemetry_user"),
        "password": os.getenv("EVENT_DB_PASSWORD", "telemetry_secret_pass"),
        "connect_timeout": 2,
    }


def _connect_db():
    import psycopg2
    from psycopg2.extras import RealDictCursor

    params = get_event_db_params()
    return psycopg2.connect(cursor_factory=RealDictCursor, **params)


def resolve_policy_metadata(metrics_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """Resolves active CRS version, paranoia level, and score thresholds dynamically."""
    cfg = metrics_cfg or {}
    return {
        "config_revision": str(cfg.get("config_revision") or os.getenv("WAF_PROFILE", "C0 Baseline")),
        "paranoia_level": str(cfg.get("paranoia_level") or os.getenv("CRS_PARANOIA_LEVEL", "1")),
        "inbound_threshold": str(cfg.get("inbound_threshold") or os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5")),
        "outbound_threshold": str(cfg.get("outbound_threshold") or os.getenv("CRS_OUTBOUND_ANOMALY_THRESHOLD", "4")),
        "crs_version": str(cfg.get("crs_version") or os.getenv("CRS_VERSION", "unknown")),
    }


def load_dashboard_data(
    batch_id: Optional[str] = None,
    ascending: bool = False,
) -> Tuple[pd.DataFrame, bool, Optional[Dict[str, Any]]]:
    """
    Loads normalized_events (without artificial LIMIT 500 truncation) and the
    corresponding evaluation_metrics metadata from PostgreSQL event-db.
    Sample fallback requires explicit WAFBENCH_DEMO=1 and an unfiltered view.
    """
    metrics_row = None
    try:
        conn = _connect_db()
        try:
            if not batch_id:
                with conn.cursor() as cur:
                    cur.execute("SELECT batch_id FROM normalized_events ORDER BY id DESC LIMIT 1")
                    latest = cur.fetchone()
                    if latest:
                        batch_id = latest["batch_id"]
            order_dir = "ASC" if ascending else "DESC"
            if batch_id:
                query = f"SELECT * FROM normalized_events WHERE batch_id = %s ORDER BY id {order_dir};"
                with conn.cursor() as cur:
                    cur.execute(query, (batch_id,))
                    df = pd.DataFrame.from_records([dict(row) for row in cur.fetchall()])
            else:
                query = f"SELECT * FROM normalized_events ORDER BY id {order_dir};"
                df = pd.DataFrame()

            with conn.cursor() as cur:
                if batch_id:
                    cur.execute("SELECT * FROM evaluation_metrics WHERE batch_id = %s LIMIT 1;", (batch_id,))
                else:
                    cur.execute("SELECT * FROM evaluation_metrics ORDER BY id DESC LIMIT 1;")
                row = cur.fetchone()
                if row:
                    metrics_row = dict(row)
        finally:
            conn.close()

        if df is not None and not df.empty:
            return df, False, metrics_row
    except Exception:
        pass

    if os.getenv("WAFBENCH_DEMO") != "1" or batch_id:
        return pd.DataFrame(), False, None
    sample_file = os.path.join(DASHBOARD_DIR, "sample_events.json")
    if os.path.exists(sample_file):
        with open(sample_file, "r", encoding="utf-8") as f:
            records = json.load(f)
        return pd.DataFrame(records), True, None

    return pd.DataFrame(), True, None


def fetch_live_demo_telemetry(correlation_id: str, timeout_s: float = 1.2) -> Dict[str, Any]:
    """
    Polls PostgreSQL event-db (waf_audit_events and normalized_events) for the
    real ModSecurity telemetry matching X-Request-ID.
    Returns an explicit status dictionary without fabricating rule IDs or scores.
    """
    if not correlation_id:
        return {"found": False, "db_online": False, "error": "Missing correlation_id"}

    deadline = time.time() + timeout_s
    last_err = None
    while True:
        try:
            conn = _connect_db()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT waf_txn_id, parsed FROM waf_audit_events WHERE correlation_id = %s LIMIT 1;",
                        (correlation_id,),
                    )
                    wae = cur.fetchone()
                    cur.execute(
                        """
                        SELECT waf_txn_id, matched_rule_ids, root_rule_id, root_rule_name,
                               inbound_score, outbound_score, disruptive_action,
                               waf_engine_mode, waf_http_code, waf_matched_variable,
                               waf_payload_snippet
                        FROM normalized_events
                        WHERE correlation_id = %s
                        LIMIT 1;
                        """,
                        (correlation_id,),
                    )
                    ne = cur.fetchone()
            finally:
                conn.close()

            if wae:
                parsed = wae.get("parsed")
                if isinstance(parsed, str):
                    parsed = json.loads(parsed)
                parsed = parsed or {}
                return {
                    "found": True,
                    "db_online": True,
                    "source": "waf_audit_events",
                    "waf_txn_id": parsed.get("waf_txn_id") or wae.get("waf_txn_id"),
                    "matched_rule_ids": parsed.get("matched_rule_ids") or [],
                    "root_rule_id": parsed.get("root_rule_id"),
                    "root_rule_name": parsed.get("root_rule_name"),
                    "inbound_score": parsed.get("inbound_score", 0),
                    "outbound_score": parsed.get("outbound_score", 0),
                    "disruptive_action": parsed.get("disruptive_action") or "none",
                    "waf_engine_mode": parsed.get("waf_engine_mode"),
                    "waf_http_code": parsed.get("waf_http_code"),
                    "waf_matched_variable": parsed.get("waf_matched_variable"),
                    "waf_payload_snippet": parsed.get("waf_payload_snippet"),
                }

            if ne:
                return {
                    "found": bool(ne.get("waf_txn_id") or ne.get("matched_rule_ids")),
                    "db_online": True,
                    "source": "normalized_events",
                    **dict(ne),
                }

            if time.time() >= deadline:
                return {"found": False, "db_online": True, "source": "event-db"}
        except Exception as exc:
            last_err = str(exc)
            if time.time() >= deadline:
                return {"found": False, "db_online": False, "error": last_err}
        time.sleep(0.1)


def latest_health():
    """Read already observed requests without sending traffic or modifying benchmark tables."""
    conn = _connect_db()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT a.received_at AS recorded_at, a.correlation_id, a.status AS app_status,
                       a.duration_ms AS app_ms, w.parsed->>'waf_engine_mode' AS engine,
                       w.parsed->>'waf_http_code' AS gateway_status,
                       w.parsed->>'disruptive_action' AS audit_action
                FROM app_access_events a JOIN waf_audit_events w USING (correlation_id)
                WHERE a.path = '/health' AND a.method = 'GET' AND w.parsed->>'uri' = '/health'
                ORDER BY a.received_at DESC LIMIT 20
            """)
            return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()
