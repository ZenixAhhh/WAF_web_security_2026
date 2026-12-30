"""Two isolated roles. Only the console can read audit events and submit policies."""
import json
import sqlite3
import sys
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ADMIN = sys.argv[1] == "console"
ROLE = "console" if ADMIN else "notebook"
PORT = 18181 if ADMIN else 18180
DB = "/data/notebook.sqlite3"

if ADMIN:
    import control
else:
    import docs_auth
    with closing(sqlite3.connect(DB)) as db, db:
        docs_auth.init(db)
        db.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, body TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)")


def notebook(path, params, method):
    with closing(sqlite3.connect(DB)) as db, db:
        db.row_factory = sqlite3.Row
        if path == "/api/search" and method == "GET":
            q = params.get("q", "")
            if len(q) > 1024:
                raise ValueError("Use at most 1024 characters")
            rows = db.execute("""SELECT * FROM notes WHERE instr(lower(title || ' ' || body), lower(?))>0
                                 ORDER BY id DESC LIMIT 101""", (q,)).fetchall()
            return 200, {"notes": [dict(item) for item in rows[:100]], "more": len(rows) > 100}
        if path == "/api/notes" and method == "POST":
            title, body = params.get("title", "").strip(), params.get("body", "").strip()
            if not title or not body or len(title) > 120 or len(body) > 2000:
                raise ValueError("Enter a title (1–120 characters) plus a note (1–2000 characters).")
            row = db.execute("INSERT INTO notes(title,body) VALUES(?,?)", (title, body))
            return 201, {"saved": row.lastrowid}
        if path == "/api/login" and method == "POST":
            return docs_auth.login(db, params)
        if path == "/api/logout" and method == "POST":
            docs_auth.authorize(db, params.get("session", ""), logout=True)
            return 200, {"signed_out": True}
        if path == "/api/remove" and method == "POST":
            if not docs_auth.authorize(db, params.get("session", "")):
                return 401, {"error": "Admin sign-in required"}
            item = db.execute("DELETE FROM notes WHERE id=?", (params.get("id"),))
            return (200, {"removed": True}) if item.rowcount else (404, {"error": "Note not found"})
        return 404, {"error": "Unknown route"}


def form(raw):
    fields = parse_qs(raw, keep_blank_values=True, max_num_fields=6, errors="strict")
    if any(len(value) != 1 for value in fields.values()):
        raise ValueError("Duplicate field")
    return {key: values[0] for key, values in fields.items()}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, fmt, *args):
        pass

    def send(self, status, value, mime="application/json"):
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime if mime.startswith("image/") else mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if ADMIN:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
        else:
            self.send_header("X-Notebook", "received")
        self.end_headers()
        self.wfile.write(raw)

    def handle_request(self):
        host = self.headers.get("Host", "")
        url = urlsplit(self.path)
        path = url.path
        if path == "/health" and self.command == "GET":
            return self.send(200, {"ok": True})
        if host not in (f"localhost:{PORT}", f"127.0.0.1:{PORT}"):
            return self.send(403, {"error": "Loopback host required"})
        if self.command == "GET":
            if path == "/favicon.ico":
                return self.send(204, b"")
            assets = {"/": (ROLE+".html", "text/html"), "/ui.css": ("ui.css", "text/css"),
                      "/education.png": ("education.png", "image/png"),
                      "/ui.js": (ROLE+".js", "text/javascript")}
            if ADMIN and path == "/api/crs":
                return self.send(200, control.builtin_rules())
            if path in assets:
                name, mime = assets[path]
                return self.send(200, Path(name).read_bytes(), mime)
            if ADMIN:
                if path == "/api/live":
                    return self.send(200, control.live())
                return self.send(404, {"error": "Not found"})
            params = form(url.query)
        else:
            if self.headers.get("Origin") not in (None, "http://" + host) or self.headers.get("X-WebSec") != ROLE:
                return self.send(403, {"error": "Use the local interface"})
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 32768:
                return self.send(413, {"error": "Invalid request length"})
            raw = self.rfile.read(length).decode()
            if ADMIN:
                if path != "/api/policy" or self.headers.get_content_type() != "application/json":
                    return self.send(400, {"error": "Expected a policy document"})
                return self.send(*control.apply(json.loads(raw)))
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.send(415, {"error": "Use form encoding"})
            params = form(raw)
        self.send(*notebook(path, params, self.command))

    def do_GET(self):
        try:
            self.handle_request()
        except (ValueError, TypeError, KeyError, IndexError):
            self.send(400, {"error": "Check your entries. Try again."})
        except (OSError, sqlite3.Error):
            self.send(503, {"error": "Storage is temporarily unavailable"})

    do_POST = do_GET


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
