#!/usr/bin/env python3
"""
Application Oracle for SQL Injection (Table 4.2)
Verifies whether an unauthorized session was issued into PostgreSQL app-db.
Supports direct PostgreSQL connection (when APP_DB_HOST is set) or docker exec fallback.
Author: Kieu Dang Vuong
"""

import os

from manager import docker_exec

DB_CONTAINER = os.getenv("APP_DB_CONTAINER", "wb-app-db")
DB_NAME = os.getenv("APP_DB_NAME", "vulnerable_db")
DB_USER = os.getenv("APP_DB_USER", "app_user")
DB_PASSWORD = os.getenv("APP_DB_PASSWORD", "app_secret_pass")
DB_PORT = int(os.getenv("APP_DB_PORT", "5432"))

# Valid Fixture F1 credentials from app/src/sql/seed.sql
VALID_F1_CREDENTIALS = {
    ("admin", "admin_pass_2024!"),
    ("alice", "alice_pass_secret"),
    ("bob", "bob_pass_simple"),
}


def run_sql(sql: str) -> list:
    """Runs a query directly via psycopg2 (if APP_DB_HOST is set) or via docker exec psql."""
    app_db_host = os.getenv("APP_DB_HOST")
    if app_db_host:
        import psycopg2

        conn = psycopg2.connect(
            host=app_db_host,
            port=DB_PORT,
            dbname=DB_NAME,
            user=DB_USER,
            password=DB_PASSWORD,
            connect_timeout=3,
        )
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                rows = cur.fetchall()
            return [["" if v is None else str(v) for v in row] for row in rows]
        finally:
            conn.close()

    rc, out, err = docker_exec(DB_CONTAINER, ["psql", "-U", DB_USER, "-d", DB_NAME, "-t", "-A", "-F", "\t", "-c", sql])
    if rc != 0:
        raise RuntimeError((err or out).strip() or f"psql exited {rc}")
    return [line.split("\t") for line in out.splitlines() if line.strip()]


def get_fixture_counts() -> dict:
    row = run_sql(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM articles), (SELECT count(*) FROM sessions);"
    )[0]
    return {"users": int(row[0]), "articles": int(row[1]), "sessions": int(row[2])}


def check_sqli_backend_effect(submitted_user: str, submitted_password: str = None) -> dict:
    """
    Confirms SQL injection only when a session is issued without matching valid F1 credentials.
    Valid F1 logins (e.g., alice/alice_pass_secret, admin/admin_pass_2024!) are never flagged as attacks.
    """
    try:
        rows = run_sql("SELECT id, session_token, username FROM sessions ORDER BY id DESC LIMIT 1;")
    except Exception as e:
        return {"backend_effect": False, "error": str(e), "observation": f"Database check failed: {e}"}

    if rows:
        row = rows[0]
        session_token = row[1] if len(row) > 1 else ""
        session_user = row[2] if len(row) > 2 else row[0]

        if (
            submitted_password is not None
            and session_user == submitted_user
            and (session_user, submitted_password) in VALID_F1_CREDENTIALS
        ):
            return {
                "backend_effect": False,
                "observation": f"Valid F1 authentication for user: {session_user}",
            }

        if submitted_password is None and session_user in ("alice", "bob") and session_user == submitted_user:
            return {
                "backend_effect": False,
                "observation": f"Legitimate session for user: {session_user}",
            }

        return {
            "backend_effect": True,
            "observation": f"Unauthorized session issued to user: {session_user}",
            "session_token": session_token,
        }
    return {"backend_effect": False, "observation": "No session found in database"}
