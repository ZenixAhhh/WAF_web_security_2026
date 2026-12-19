#!/usr/bin/env python3
"""
WAFBench Telemetry Database Connector & Schema Manager (PostgreSQL 16)
"""

import os
import sys
import json
from typing import Optional, Dict, Any, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from env_loader import apply_dotenv_defaults
    apply_dotenv_defaults()
except ImportError:
    pass

#handle psycopg2 availability (ex: host terminal vs Docker container)
try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    PSYCOPG2_AVAILABLE = True
except ImportError:
    psycopg2 = None
    RealDictCursor = None
    PSYCOPG2_AVAILABLE = False


def get_db_config() -> dict:
    """Returns database connection parameters from environment variables."""
    return {
        "host": os.getenv("EVENT_DB_HOST", "localhost"),
        "port": int(os.getenv("EVENT_DB_PORT", "5432")),
        "dbname": os.getenv("EVENT_DB_NAME", "wafbench_events"),
        "user": os.getenv("EVENT_DB_USER", "telemetry_user"),
        "password": os.getenv("EVENT_DB_PASSWORD", "telemetry_secret_pass"),
    }


def get_connection():
    """Establishes a connection to PostgreSQL event-db with RealDictCursor."""
    if not PSYCOPG2_AVAILABLE:
        raise RuntimeError(
            "psycopg2 is not installed. Run 'py -m pip install psycopg2-binary' "
            "or run inside the Docker container."
        )
    cfg = get_db_config()
    return psycopg2.connect(
        host=cfg["host"],
        port=cfg["port"],
        dbname=cfg["dbname"],
        user=cfg["user"],
        password=cfg["password"],
        connect_timeout=3,
        cursor_factory=RealDictCursor,
    )


def test_connection() -> bool:
    """Tests if event-db is reachable."""
    if not PSYCOPG2_AVAILABLE:
        return False
    try:
        conn = get_connection()
        conn.close()
        return True
    except Exception:
        return False


def init_db(schema_path: Optional[str] = None) -> bool:
    """Executes schema.sql to initialize or reset tables in event-db."""
    if schema_path is None:
        schema_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")

    if not os.path.exists(schema_path):
        print(f"[!] Schema file not found at: {schema_path}")
        return False

    with open(schema_path, "r", encoding="utf-8") as f:
        sql_content = f.read()

    try:
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute(sql_content)
        conn.commit()
        conn.close()
        print(f"[+] Successfully initialized database schema from {schema_path}")
        return True
    except Exception as e:
        print(f"[!] Failed to initialize database: {e}")
        return False


def upsert_client_event(record: Dict[str, Any]) -> bool:
    """
    Inserts a client probe record or updates existing entry on correlation_id conflict.
    Enables safe ordering regardless of whether client or WAF audit log arrives first.
    """
    sql = """
    INSERT INTO normalized_events (
        correlation_id, run_id, batch_id, case_id, family_id, label, state, repetition,
        client_ip, method, endpoint, client_status, request_sha256, response_body_snippet,
        validity, invalid_reason
    ) VALUES (
        %(correlation_id)s, %(run_id)s, %(batch_id)s, %(case_id)s, %(family_id)s, %(label)s, %(state)s, %(repetition)s,
        %(client_ip)s, %(method)s, %(endpoint)s, %(client_status)s, %(request_sha256)s, %(response_body_snippet)s,
        %(validity)s, %(invalid_reason)s
    )
    ON CONFLICT (correlation_id) DO UPDATE SET
        run_id = EXCLUDED.run_id,
        batch_id = EXCLUDED.batch_id,
        case_id = EXCLUDED.case_id,
        family_id = EXCLUDED.family_id,
        label = EXCLUDED.label,
        state = EXCLUDED.state,
        repetition = EXCLUDED.repetition,
        client_ip = COALESCE(EXCLUDED.client_ip, normalized_events.client_ip),
        method = COALESCE(EXCLUDED.method, normalized_events.method),
        endpoint = COALESCE(EXCLUDED.endpoint, normalized_events.endpoint),
        client_status = COALESCE(EXCLUDED.client_status, normalized_events.client_status),
        request_sha256 = COALESCE(EXCLUDED.request_sha256, normalized_events.request_sha256),
        response_body_snippet = COALESCE(EXCLUDED.response_body_snippet, normalized_events.response_body_snippet),
        validity = COALESCE(EXCLUDED.validity, normalized_events.validity),
        invalid_reason = COALESCE(EXCLUDED.invalid_reason, normalized_events.invalid_reason);
    """
    try:
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute(sql, record)
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[!] Error in upsert_client_event: {e}")
        return False


WAF_FIELDS = (
    "waf_txn_id", "matched_rule_ids", "root_rule_id", "root_rule_name", "inbound_score",
    "outbound_score", "disruptive_action", "interrupt_phase", "waf_engine_mode", "waf_http_code",
    "waf_payload_snippet", "waf_matched_variable", "raw_log_ref",
)


def _execute(sql: str, params=None, fetch: bool = False):
    """Runs one statement in its own transaction. Returns rows when fetch, else the row count."""
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            result = [dict(r) for r in cur.fetchall()] if fetch else cur.rowcount
        conn.commit()
        return result
    finally:
        conn.close()


# Idempotent DDL for an event-db created from an older schema.sql.
# schema.sql only runs on a fresh volume (docker-entrypoint-initdb.d), so the worker applies this at start.
MIGRATIONS = """
ALTER TABLE normalized_events ALTER COLUMN backend_effect DROP DEFAULT;
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS latency_ms DOUBLE PRECISION;
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS outbound_score INT DEFAULT 0;
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS waf_engine_mode VARCHAR(32);
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS waf_http_code INT;
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS correlated_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS runner_validity VARCHAR(32);
ALTER TABLE normalized_events ADD COLUMN IF NOT EXISTS runner_invalid_reason TEXT;
ALTER TABLE normalized_events ALTER COLUMN metric_cell SET DEFAULT 'PENDING_TELEMETRY';
ALTER TABLE normalized_events ALTER COLUMN app_received SET DEFAULT NULL;
ALTER TABLE evaluation_metrics ADD COLUMN IF NOT EXISTS paranoia_level INT NOT NULL DEFAULT 1;
ALTER TABLE evaluation_metrics ADD COLUMN IF NOT EXISTS inbound_threshold INT NOT NULL DEFAULT 5;
ALTER TABLE evaluation_metrics ADD COLUMN IF NOT EXISTS outbound_threshold INT NOT NULL DEFAULT 4;
ALTER TABLE evaluation_metrics ADD COLUMN IF NOT EXISTS crs_version VARCHAR(32) NOT NULL DEFAULT 'unknown';
CREATE TABLE IF NOT EXISTS waf_audit_events (
    correlation_id VARCHAR(64) PRIMARY KEY,
    waf_txn_id VARCHAR(64),
    parsed JSONB NOT NULL,
    received_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS app_access_events (
    correlation_id VARCHAR(64) PRIMARY KEY,
    status INT,
    method VARCHAR(16),
    path TEXT,
    duration_ms DOUBLE PRECISION,
    received_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS ingest_offsets (
    log_path TEXT PRIMARY KEY,
    inode BIGINT,
    file_offset BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_events_pending ON normalized_events(created_at) WHERE correlated_at IS NULL;
"""


def ensure_schema() -> bool:
    """Brings an existing event-db up to the columns and tables the Correlation Engine needs."""
    try:
        _execute(MIGRATIONS)
        return True
    except Exception as e:
        print(f"[!] Schema migration failed: {e}")
        return False


def update_waf_telemetry(correlation_id: str, waf_data: Dict[str, Any]) -> bool:
    """
    Copies the parsed WAF telemetry onto the runner's row.
    Returns False when no row with this correlation_id exists yet (the record stays staged).
    """
    sql = """
    UPDATE normalized_events
    SET waf_txn_id = %(waf_txn_id)s,
        matched_rule_ids = %(matched_rule_ids)s,
        root_rule_id = %(root_rule_id)s,
        root_rule_name = %(root_rule_name)s,
        inbound_score = %(inbound_score)s,
        outbound_score = %(outbound_score)s,
        disruptive_action = %(disruptive_action)s,
        interrupt_phase = %(interrupt_phase)s,
        waf_engine_mode = %(waf_engine_mode)s,
        waf_http_code = %(waf_http_code)s,
        waf_payload_snippet = %(waf_payload_snippet)s,
        waf_matched_variable = %(waf_matched_variable)s,
        raw_log_ref = %(raw_log_ref)s
    WHERE correlation_id = %(correlation_id)s;
    """
    data = {k: waf_data.get(k) for k in WAF_FIELDS}
    data["correlation_id"] = correlation_id
    data["matched_rule_ids"] = json.dumps(data["matched_rule_ids"] or [])
    data["inbound_score"] = data["inbound_score"] or 0
    data["outbound_score"] = data["outbound_score"] or 0

    try:
        return _execute(sql, data) > 0
    except Exception as e:
        print(f"[!] Error updating WAF telemetry: {e}")
        return False


def update_verdict(correlation_id: str, verdict_data: Dict[str, Any]) -> bool:
    """
    Writes the Classification Function result and marks the row as correlated.
    The first write keeps the runner's own validity (right-hand sides read the old row),
    so a later re-correlation can tell runner codes from codes this engine assigned.
    """
    sql = """
    UPDATE normalized_events
    SET runner_validity = CASE WHEN correlated_at IS NULL THEN validity ELSE runner_validity END,
        runner_invalid_reason = CASE WHEN correlated_at IS NULL THEN invalid_reason ELSE runner_invalid_reason END,
        detected = %(detected)s,
        backend_effect = %(backend_effect)s,
        validity = %(validity)s,
        invalid_reason = %(invalid_reason)s,
        verdict = %(verdict)s,
        metric_cell = %(metric_cell)s,
        correlated_at = CURRENT_TIMESTAMP
    WHERE correlation_id = %(correlation_id)s;
    """
    data = {k: verdict_data.get(k) for k in
            ("detected", "backend_effect", "validity", "invalid_reason", "verdict", "metric_cell")}
    data["correlation_id"] = correlation_id
    try:
        return _execute(sql, data) > 0
    except Exception as e:
        print(f"[!] Error updating verdict: {e}")
        return False


# ---------------------------------------------------------------------------
# Stage 2 staging and Stage 3 join
# ---------------------------------------------------------------------------

def stage_waf_audit(parsed: Dict[str, Any]) -> bool:
    """Stores a parsed audit record keyed by correlation_id (last record wins)."""
    sql = """
    INSERT INTO waf_audit_events (correlation_id, waf_txn_id, parsed)
    VALUES (%(correlation_id)s, %(waf_txn_id)s, %(parsed)s)
    ON CONFLICT (correlation_id) DO UPDATE SET
        waf_txn_id = EXCLUDED.waf_txn_id,
        parsed = EXCLUDED.parsed,
        received_at = CURRENT_TIMESTAMP;
    """
    try:
        _execute(sql, {
            "correlation_id": parsed["correlation_id"],
            "waf_txn_id": parsed.get("waf_txn_id"),
            "parsed": json.dumps(parsed),
        })
        return True
    except Exception as e:
        print(f"[!] Error staging WAF audit record: {e}")
        return False


def stage_app_access(entry: Dict[str, Any]) -> bool:
    """Stages a parsed application access log entry keyed by correlation_id."""
    corr_id = (entry.get("correlation_id") or "").strip()
    if not corr_id:
        return False
    sql = """
    INSERT INTO app_access_events (correlation_id, status, method, path, duration_ms)
    VALUES (%(correlation_id)s, %(status)s, %(method)s, %(path)s, %(duration_ms)s)
    ON CONFLICT (correlation_id) DO UPDATE SET
        status = EXCLUDED.status,
        method = EXCLUDED.method,
        path = EXCLUDED.path,
        duration_ms = EXCLUDED.duration_ms,
        received_at = CURRENT_TIMESTAMP;
    """
    try:
        _execute(sql, {
            "correlation_id": corr_id,
            "status": entry.get("status"),
            "method": entry.get("method"),
            "path": entry.get("path"),
            "duration_ms": entry.get("duration_ms"),
        })
        return True
    except Exception as e:
        print(f"[!] Error staging app access record: {e}")
        return False


def update_app_telemetry(correlation_id: str, entry: Dict[str, Any]) -> bool:
    """Marks normalized_events.app_received=TRUE when the backend access log confirms receipt."""
    sql = """
    UPDATE normalized_events
    SET app_received = TRUE,
        app_log_ref = COALESCE(app_log_ref, %(app_log_ref)s)
    WHERE correlation_id = %(correlation_id)s;
    """
    try:
        return _execute(sql, {
            "correlation_id": correlation_id,
            "app_log_ref": entry.get("timestamp") or correlation_id,
        }) > 0
    except Exception:
        return False


def fetch_waf_audit_event(correlation_id: str) -> Optional[Dict[str, Any]]:
    """Indexed lookup of a staged ModSecurity audit record in event-db."""
    if not correlation_id:
        return None
    try:
        rows = _execute(
            "SELECT parsed FROM waf_audit_events WHERE correlation_id = %s LIMIT 1;",
            (correlation_id,),
            fetch=True,
        )
        if rows:
            parsed = rows[0].get("parsed")
            if isinstance(parsed, str):
                return json.loads(parsed)
            return parsed
    except Exception:
        return None
    return None


def has_app_access_event(correlation_id: str) -> bool:
    """Indexed check verifying whether the target app logged this correlation_id."""
    if not correlation_id:
        return False
    try:
        rows = _execute(
            """
            SELECT 1 FROM app_access_events WHERE correlation_id = %s
            UNION ALL
            SELECT 1 FROM normalized_events WHERE correlation_id = %s AND app_received IS TRUE
            LIMIT 1;
            """,
            (correlation_id, correlation_id),
            fetch=True,
        )
        return bool(rows)
    except Exception:
        return False


_JOINED_SELECT = """
SELECT e.*, w.parsed AS waf_parsed, w.received_at AS waf_received_at,
       EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - e.created_at)) AS age_s
FROM normalized_events e
LEFT JOIN waf_audit_events w ON w.correlation_id = e.correlation_id
"""


def fetch_joined_event(correlation_id: str) -> Optional[Dict[str, Any]]:
    """One runner row joined with its staged WAF record (waf_parsed is None when absent)."""
    rows = _execute(_JOINED_SELECT + " WHERE e.correlation_id = %s;", (correlation_id,), fetch=True)
    return rows[0] if rows else None


def fetch_ready_events(timeout_s: float, limit: int = 500) -> List[Dict[str, Any]]:
    """
    Pending rows (correlated_at IS NULL) that can be classified now:
    either their WAF record has arrived, or the correlation timeout has passed without one.
    """
    sql = _JOINED_SELECT + """
    WHERE e.correlated_at IS NULL
      AND (w.correlation_id IS NOT NULL
           OR e.created_at <= CURRENT_TIMESTAMP - make_interval(secs => %s))
    ORDER BY e.id
    LIMIT %s;
    """
    return _execute(sql, (float(timeout_s), int(limit)), fetch=True)


def fetch_batch_events(batch_id: str) -> List[Dict[str, Any]]:
    return _execute(_JOINED_SELECT + " WHERE e.batch_id = %s ORDER BY e.id;", (batch_id,), fetch=True)


def get_offset(log_path: str) -> Optional[Dict[str, Any]]:
    rows = _execute("SELECT inode, file_offset FROM ingest_offsets WHERE log_path = %s;", (log_path,), fetch=True)
    return rows[0] if rows else None


def save_offset(log_path: str, inode: int, file_offset: int) -> bool:
    sql = """
    INSERT INTO ingest_offsets (log_path, inode, file_offset)
    VALUES (%s, %s, %s)
    ON CONFLICT (log_path) DO UPDATE SET
        inode = EXCLUDED.inode,
        file_offset = EXCLUDED.file_offset,
        updated_at = CURRENT_TIMESTAMP;
    """
    try:
        _execute(sql, (log_path, inode, file_offset))
        return True
    except Exception as e:
        print(f"[!] Error saving ingest offset: {e}")
        return False


def save_batch_metrics(metrics: Dict[str, Any]) -> bool:
    """Upserts one evaluation_metrics row (Table 4.6) per batch."""
    payload = dict(metrics)
    payload.setdefault("paranoia_level", int(os.getenv("CRS_PARANOIA_LEVEL", "1")))
    payload.setdefault("inbound_threshold", int(os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5")))
    payload.setdefault("outbound_threshold", int(os.getenv("CRS_OUTBOUND_ANOMALY_THRESHOLD", "4")))
    payload.setdefault("crs_version", os.getenv("CRS_VERSION", "unknown"))
    sql = """
    INSERT INTO evaluation_metrics (
        batch_id, config_revision, paranoia_level, inbound_threshold, outbound_threshold, crs_version,
        total_attempted, total_evaluable, total_invalid, total_inconclusive,
        detection_rate, blocking_rate, detection_fpr, blocking_fpr, regression_pass_rate
    ) VALUES (
        %(batch_id)s, %(config_revision)s, %(paranoia_level)s, %(inbound_threshold)s, %(outbound_threshold)s, %(crs_version)s,
        %(total_attempted)s, %(total_evaluable)s, %(total_invalid)s,
        %(total_inconclusive)s, %(detection_rate)s, %(blocking_rate)s, %(detection_fpr)s, %(blocking_fpr)s,
        %(regression_pass_rate)s
    )
    ON CONFLICT (batch_id) DO UPDATE SET
        config_revision = EXCLUDED.config_revision,
        paranoia_level = EXCLUDED.paranoia_level,
        inbound_threshold = EXCLUDED.inbound_threshold,
        outbound_threshold = EXCLUDED.outbound_threshold,
        crs_version = EXCLUDED.crs_version,
        total_attempted = EXCLUDED.total_attempted,
        total_evaluable = EXCLUDED.total_evaluable,
        total_invalid = EXCLUDED.total_invalid,
        total_inconclusive = EXCLUDED.total_inconclusive,
        detection_rate = EXCLUDED.detection_rate,
        blocking_rate = EXCLUDED.blocking_rate,
        detection_fpr = EXCLUDED.detection_fpr,
        blocking_fpr = EXCLUDED.blocking_fpr,
        regression_pass_rate = EXCLUDED.regression_pass_rate,
        created_at = CURRENT_TIMESTAMP;
    """
    try:
        _execute(sql, payload)
        return True
    except Exception as e:
        print(f"[!] Error saving batch metrics: {e}")
        return False


def get_recent_events(limit: int = 20) -> List[Dict[str, Any]]:
    """Retrieves the most recent normalized events."""
    sql = "SELECT * FROM normalized_events ORDER BY id DESC LIMIT %s;"
    try:
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute(sql, (limit,))
            rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[!] Error fetching events: {e}")
        return []


def print_schema_overview():
    """Prints the schema structure and field definitions to stdout."""
    print("=" * 78)
    print("           WAFBench PostgreSQL 16 Event-DB Schema Overview")
    print("=" * 78)
    print("\n[TABLE 1] normalized_events (Table 4.3 - 3-Tier Correlated Telemetry)")
    print("-" * 78)
    fields = [
        ("correlation_id", "VARCHAR(64) UNIQUE", "Injected X-Request-ID (1:1 universal join key)"),
        ("run_id", "VARCHAR(64)", "Execution run ID"),
        ("case_id", "VARCHAR(64)", "Test case ID (e.g. SQLI-001)"),
        ("family_id", "VARCHAR(64)", "Threat class (SQLi, XSS, Path_Trav, SSRF)"),
        ("label", "VARCHAR(32)", "Ground truth label (malicious / benign / edge)"),
        ("state", "VARCHAR(32)", "Mode (Direct-to-App / DetectionOnly / Blocking)"),
        ("client_status", "INT", "HTTP status code seen by client"),
        ("waf_txn_id", "VARCHAR(64)", "ModSecurity transaction ID"),
        ("matched_rule_ids", "JSONB", "Array of triggered CRS rule IDs"),
        ("root_rule_id", "INT", "Primary offending rule ID (e.g. 942100)"),
        ("inbound_score", "INT", "Cumulative inbound anomaly score"),
        ("disruptive_action", "VARCHAR(64)", "WAF action ('block', 'allow', 'none')"),
        ("waf_payload_snippet","TEXT", "Offending payload substring"),
        ("waf_matched_variable","TEXT", "Matched variable (e.g. ARGS:username)"),
        ("app_received", "BOOLEAN", "Did request reach target application?"),
        ("backend_effect", "BOOLEAN", "Application Oracle confirmed compromise"),
        ("verdict", "VARCHAR(32)", "PASS / FAIL / INVALID / INCONCLUSIVE"),
        ("metric_cell", "VARCHAR(32)", "TP_D, FN_D, TP_B, FN_B, FP_D, TN_D, etc."),
    ]
    for col, col_type, desc in fields:
        print(f"  * {col:<22} | {col_type:<18} | {desc}")

    print("\n[TABLE 2] evaluation_metrics (Table 4.6 - Aggregated Benchmark KPIs)")
    print("-" * 78)
    metrics = [
        ("batch_id", "VARCHAR(64) UNIQUE", "Batch run identifier"),
        ("config_revision", "VARCHAR(64)", "WAF configuration baseline (C0 / C1)"),
        ("total_attempted", "INT", "Total probes dispatched"),
        ("total_evaluable", "INT", "Probes passing baseline & validity gates"),
        ("detection_rate", "NUMERIC(5,2)", "DR = TP_D / (TP_D + FN_D) * 100%"),
        ("blocking_rate", "NUMERIC(5,2)", "BR = TP_B / (TP_B + FN_B) * 100%"),
        ("detection_fpr", "NUMERIC(5,2)", "FP_D / (FP_D + TN_D) * 100%"),
        ("blocking_fpr", "NUMERIC(5,2)", "FP_B / (FP_B + TN_B) * 100%"),
        ("regression_pass_rate","NUMERIC(5,2)", "Pass_C1 / Total_C0 * 100%"),
    ]
    for col, col_type, desc in metrics:
        print(f"  * {col:<22} | {col_type:<18} | {desc}")
    print("=" * 78)


def run_local_terminal_demo():
    """
    Demonstrates the 3-tier database workflow in action right in the terminal
    using Python's built-in SQLite engine (zero external dependencies required).
    """
    import sqlite3
    print("\n" + "=" * 78)
    print("       WAFBench 3-Tier Database In-Action Demonstration (Terminal)")
    print("=" * 78)
    print("[*] Initializing in-memory relational event store conforming to Table 4.3...")
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE normalized_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        correlation_id TEXT UNIQUE NOT NULL,
        run_id TEXT NOT NULL,
        batch_id TEXT,
        case_id TEXT NOT NULL,
        family_id TEXT NOT NULL,
        label TEXT NOT NULL,
        state TEXT NOT NULL,
        repetition INTEGER DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        client_ip TEXT,
        method TEXT,
        endpoint TEXT,
        client_status INTEGER,
        request_sha256 TEXT,
        response_body_snippet TEXT,
        waf_txn_id TEXT,
        matched_rule_ids TEXT,
        root_rule_id INTEGER,
        root_rule_name TEXT,
        inbound_score INTEGER DEFAULT 0,
        disruptive_action TEXT,
        interrupt_phase INTEGER,
        waf_payload_snippet TEXT,
        waf_matched_variable TEXT,
        raw_log_ref TEXT,
        app_received BOOLEAN DEFAULT 0,
        app_log_ref TEXT,
        oracle_observation TEXT,
        detected BOOLEAN DEFAULT 0,
        backend_effect BOOLEAN DEFAULT 0,
        validity TEXT DEFAULT 'VALID',
        invalid_reason TEXT,
        verdict TEXT,
        metric_cell TEXT
    );
    """)

    sample_corr_id = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
    print("\n[Step 1: Client Probe Ingestion via X-Request-ID]")
    print(f" -> Probe: SQLI-001 (POST /login) | Correlation ID: {sample_corr_id}")
    cur.execute("""
    INSERT INTO normalized_events (
        correlation_id, run_id, batch_id, case_id, family_id, label, state, repetition,
        client_ip, method, endpoint, client_status, request_sha256, validity
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        sample_corr_id, "run_demo_01", "batch_20261102", "SQLI-001", "SQL Injection",
        "malicious", "Blocking", 1, "127.0.0.1", "POST", "/login", 403,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "VALID"
    ))

    print("\n[Step 2: WAF Telemetry Update (ModSecurity ECS-lite Ingestion)]")
    print(" -> Matched CRS Rule: 942100 | Score: 10 | Disruptive Action: block (Phase 2)")
    cur.execute("""
    UPDATE normalized_events
    SET waf_txn_id = ?,
        matched_rule_ids = ?,
        root_rule_id = ?,
        root_rule_name = ?,
        inbound_score = ?,
        disruptive_action = ?,
        interrupt_phase = ?,
        waf_payload_snippet = ?,
        waf_matched_variable = ?,
        raw_log_ref = ?
    WHERE correlation_id = ?;
    """, (
        "172753392512.928174", json.dumps([942100, 949110]), 942100,
        "SQLi libinjection operator", 10, "block", 2, "admin' --",
        "ARGS:username", "sha256:7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
        sample_corr_id
    ))

    print("\n[Step 3: Backend Application Oracle & Cross-Tier Correlation]")
    print(" -> Backend Effect: False (Query never touched DB) | Verdict: PASS (Cell: TP_B)")
    cur.execute("""
    UPDATE normalized_events
    SET app_received = ?,
        backend_effect = ?,
        oracle_observation = ?,
        detected = ?,
        verdict = ?,
        metric_cell = ?
    WHERE correlation_id = ?;
    """, (
        0, 0, "No unauthorized session created; request intercepted at gateway",
        1, "PASS", "TP_B", sample_corr_id
    ))
    conn.commit()

    print("\n[Step 4: Querying Correlated Forensic Record from Database]")
    print("-" * 78)
    cur.execute("SELECT * FROM normalized_events WHERE correlation_id = ?;", (sample_corr_id,))
    row = dict(cur.fetchone())
    for k, v in row.items():
        if v is not None and v != "":
            print(f"  {k:<24}: {v}")
    print("-" * 78)
    print("[+] Database schema, indices, and 3-tier workflow verified successfully!")
    print("=" * 78)
    conn.close()


if __name__ == "__main__":
    cfg = get_db_config()
    print("=" * 78)
    print("             WAFBench Telemetry Database Manager (db.py)")
    print("=" * 78)
    print(f" Target Host     : {cfg['host']}:{cfg['port']}")
    print(f" Database Name   : {cfg['dbname']}")
    print(f" Database User   : {cfg['user']}")
    print(f" psycopg2 Driver : {'Installed' if PSYCOPG2_AVAILABLE else 'Not Installed (Host)'}")
    print("-" * 78)

    # CLI argument handling
    if "--schema" in sys.argv or "--print-schema" in sys.argv:
        print_schema_overview()
        sys.exit(0)

    if "--demo" in sys.argv:
        run_local_terminal_demo()
        sys.exit(0)

    # Test connection
    if PSYCOPG2_AVAILABLE:
        try:
            conn = get_connection()
            print("[+] Connection Status: ONLINE (Successfully connected to event-db)")
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT table_name FROM information_schema.tables
                    WHERE table_schema = 'public';
                """)
                tables = [r["table_name"] for r in cur.fetchall()]
            print(f"[+] Existing Tables  : {tables if tables else 'None (Empty Database)'}")

            if "--init" in sys.argv:
                init_db()
            elif "normalized_events" in tables:
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) AS count FROM normalized_events;")
                    cnt = cur.fetchone()["count"]
                print(f"[+] Total Events Recorded: {cnt}")

            conn.close()
        except Exception as e:
            print(f"[-] Connection Status: OFFLINE ({e})")
            print("[*] (Make sure Docker event-db is running via 'docker compose up -d event-db')")
    else:
        print("[-] psycopg2 is not installed in the current Python environment.")
        print("    Install locally via: py -m pip install psycopg2-binary")
        print("    (Note: Inside Docker containers, psycopg2 is pre-installed)")

    print("\n[Tip] View schema specifications anytime with: py telemetry/db.py --schema")
    print("=" * 78)
