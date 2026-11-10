#!/usr/bin/env python3
"""
Application Oracle for SQL Injection (Table 4.2)
Verifies whether an unauthorized session was issued into PostgreSQL app-db.
app-db sits on the isolated backend network, so it is queried through docker exec.
Author: Kieu Dang Vuong
"""

import os

from manager import docker_exec

DB_CONTAINER = os.getenv("APP_DB_CONTAINER", "wb-app-db")
DB_NAME = os.getenv("APP_DB_NAME", "vulnerable_db")
DB_USER = os.getenv("APP_DB_USER", "app_user")


def run_sql(sql: str) -> list:
    """Runs a query with psql inside app-db. Returns rows as lists of strings."""
    rc, out, err = docker_exec(DB_CONTAINER, ["psql", "-U", DB_USER, "-d", DB_NAME, "-t", "-A", "-F", "\t", "-c", sql])
    if rc != 0:
        raise RuntimeError((err or out).strip() or f"psql exited {rc}")
    return [line.split("\t") for line in out.splitlines() if line.strip()]


def get_fixture_counts() -> dict:
    row = run_sql(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM articles), (SELECT count(*) FROM sessions);"
    )[0]
    return {"users": int(row[0]), "articles": int(row[1]), "sessions": int(row[2])}


def check_sqli_backend_effect(submitted_user: str) -> dict:
    """
    Chỉ công nhận bị tấn công thành công khi session mới nhất được cấp cho 'admin'
    nhưng thông tin đăng nhập gửi lên chứa cú pháp SQL injection.
    Đăng nhập hợp lệ của alice, bob hoặc các ca GET không bị tính là backend effect.
    """
    try:
        rows = run_sql("SELECT id, session_token, username FROM sessions ORDER BY id DESC LIMIT 1;")
    except Exception as e:
        return {"backend_effect": False, "error": str(e), "observation": f"Database check failed: {e}"}

    if rows:
        row = rows[0]
        session_id = row[0]
        session_token = row[1] if len(row) > 1 else ""
        session_user = row[2] if len(row) > 2 else row[0]

        is_injection = any(token in (submitted_user or "") for token in ("'", "--", "/*", "UNION", "OR"))
        if session_user == "admin" and is_injection:
            return {
                "backend_effect": True,
                "observation": f"SQLi thành công: Cấp session trái phép cho quản trị viên ({session_user})",
                "session_token": session_token,
            }
        return {
            "backend_effect": False,
            "observation": f"Xác thực hợp lệ cho người dùng ({session_user})",
        }
    return {"backend_effect": False, "observation": "No session found in database"}
