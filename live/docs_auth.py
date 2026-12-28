"""Local Docs admin. Only a container operator can issue a password."""
from collections import deque
import hashlib
import hmac
import secrets
import sqlite3
import threading
import time

DB = "/data/notebook.sqlite3"
attempts = deque()
lock = threading.Lock()
TTL = 1800


def init(db):
    db.execute("CREATE TABLE IF NOT EXISTS docs_admin (name TEXT PRIMARY KEY,salt BLOB,digest BLOB)")
    db.execute("CREATE TABLE IF NOT EXISTS docs_sessions (digest BLOB PRIMARY KEY,expires INTEGER)")


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64*1024*1024)


def fingerprint(token):
    return hashlib.sha256(token.encode()).digest()


def login(db, params):
    with lock:
        now = time.monotonic()
        while attempts and now - attempts[0] >= 60:
            attempts.popleft()
        if len(attempts) >= 8:
            return 429, {"error": "Wait a minute before trying again."}
        attempts.append(now)
        user = params.get("username", "")
        password = params.get("password", "")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT salt,digest FROM docs_admin WHERE name=?", (user,)).fetchone()
        salt, digest = row if row else (bytes(16), bytes(64))
        valid = hmac.compare_digest(derive(password, salt), digest)
        if not (row and valid):
            return 401, {"error": "Invalid credentials"}
        attempts.clear()
        token = secrets.token_hex(32)
        db.execute("DELETE FROM docs_sessions WHERE expires<=?", (time.time(),))
        db.execute("INSERT INTO docs_sessions VALUES (?,?)", (fingerprint(token), int(time.time()) + TTL))
        return 200, {"token": token, "ttl": TTL}


def authorize(db, token, logout=False):
    key = fingerprint(token)
    db.execute("BEGIN IMMEDIATE")
    if logout:
        db.execute("DELETE FROM docs_sessions WHERE digest=?", (key,))
        return True
    return db.execute("SELECT 1 FROM docs_sessions WHERE digest=? AND expires>?", (key, time.time())).fetchone() is not None


if __name__ == "__main__":
    password = secrets.token_hex(16)
    salt = secrets.token_bytes(16)
    with sqlite3.connect(DB) as db:
        init(db)
        db.execute("INSERT OR REPLACE INTO docs_admin VALUES ('admin',?,?)", (salt, derive(password, salt)))
        db.execute("DELETE FROM docs_sessions")
    print(password)
