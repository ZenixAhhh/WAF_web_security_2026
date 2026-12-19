#!/usr/bin/env python3
"""WAFBench Telemetry Worker Daemon (Stage 2 Evidence Collection -> Stage 3 Correlation Engine)

Reads the ModSecurity audit log (and optional vulnerable-app access log) line by line
with durable byte-offset/inode tracking, stages each record in event-db, joins it
with the runner's row on X-Request-ID, and classifies the row.
"""

import json
import os
import sys
import time
from typing import Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from log_parser import parse_audit_record, get_sample_audit_log_sqli, get_sample_audit_log_benign
import db
import correlation

LOG_FILE = os.getenv("LOG_FILE_PATH", "/var/log/modsec/audit.log")
APP_LOG_FILE = os.getenv("APP_LOG_FILE_PATH", "/var/log/app/access.log")
POLL_INTERVAL_S = float(os.getenv("TELEMETRY_POLL_INTERVAL_S", "0.05"))
SWEEP_INTERVAL_S = float(os.getenv("CORRELATION_SWEEP_S", "1"))
OFFSET_SAVE_INTERVAL_S = 1.0
DB_RETRY_S = 2.0


def process_audit_line(line: str, persist_db: bool = True) -> Tuple[Optional[dict], bool]:
    """
    Parses one audit line and, with persist_db, stages it and correlates its row.
    Returns (parsed or None, ok).
    """
    parsed = parse_audit_record(line)
    if not parsed or not parsed.get("correlation_id"):
        return None, True

    corr_id = parsed["correlation_id"]
    print(
        f"[+] Audit | Corr-ID: {corr_id[:8]}... | Engine: {parsed.get('waf_engine_mode') or '?':<13} | "
        f"Score: {parsed.get('inbound_score', 0):<3} | Action: {parsed.get('disruptive_action'):<5} | "
        f"Rules: {parsed.get('matched_rule_ids')}"
    )
    if not persist_db:
        return parsed, True

    if not db.stage_waf_audit(parsed):
        return parsed, False
    try:
        if db.update_waf_telemetry(corr_id, parsed):
            result = correlation.correlate_one(corr_id)
            if result:
                print(f"    -> {result['state']}: {result['metric_cell'] or '-'} ({result['validity']})")
        else:
            print("    -> staged; runner row not inserted yet, it will be joined on arrival")
    except Exception as e:
        print(f"    -> staged; correlation deferred ({e})")
    return parsed, True


def process_app_line(line: str, persist_db: bool = True) -> Tuple[Optional[dict], bool]:
    """Parses one vulnerable-app single-line JSON log entry and stages app receipt."""
    s = (line or "").strip()
    if not s.startswith("{"):
        return None, True
    try:
        entry = json.loads(s)
    except Exception:
        return None, True
    if not isinstance(entry, dict):
        return None, True
    corr_id = str(entry.get("correlation_id") or "").strip()
    if not corr_id or entry.get("tier") != "vulnerable-app":
        return None, True
    if not persist_db:
        return entry, True
    if not db.stage_app_access(entry):
        return entry, False
    db.update_app_telemetry(corr_id, entry)
    return entry, True


class OffsetStore:
    """Durable read position in event-db. Without a database it only lives in memory."""

    def __init__(self, path: str, persist: bool):
        self.path = path
        self.persist = persist

    def load(self, inode: int, size: int) -> int:
        if not self.persist:
            return 0
        saved = db.get_offset(self.path)
        if saved and saved.get("inode") == inode and 0 <= saved.get("file_offset", 0) <= size:
            return int(saved["file_offset"])
        return 0

    def save(self, inode: int, offset: int) -> None:
        if self.persist:
            db.save_offset(self.path, inode, offset)


class _LogFollower:
    """Non-blocking byte-offset/inode tailer for a single log file."""

    def __init__(self, path: str, handler, persist_db: bool, continuous: bool):
        self.path = path
        self.handler = handler
        self.persist_db = persist_db
        self.store = OffsetStore(path, persist=persist_db and continuous)
        self.continuous = continuous
        self.fp = None
        self.inode = None
        self.offset = 0
        self.last_saved = 0
        self.last_save_t = time.time()

    def _open_if_ready(self) -> bool:
        if self.fp is not None:
            return True
        if not os.path.exists(self.path):
            return False
        self.fp = open(self.path, "rb")
        st = os.fstat(self.fp.fileno())
        self.inode = st.st_ino
        self.offset = self.store.load(self.inode, st.st_size)
        self.fp.seek(self.offset)
        self.last_saved = self.offset
        print(f"[+] Reading {self.path} from byte {self.offset} (inode {self.inode})")
        return True

    def poll(self) -> tuple:
        """Reads all complete lines currently available. Returns (lines_read, db_ok)."""
        if not self._open_if_ready():
            return 0, True

        count = 0
        while True:
            pos = self.fp.tell()
            raw = self.fp.readline()
            if raw.endswith(b"\n") or (raw and not self.continuous):
                _, ok = self.handler(raw.decode("utf-8", "replace"), self.persist_db)
                if not ok:
                    self.fp.seek(pos)
                    return count, False
                self.offset = self.fp.tell()
                count += 1
            elif raw:
                self.fp.seek(pos)
                break
            else:
                break

        now = time.time()
        if self.offset != self.last_saved and (now - self.last_save_t >= OFFSET_SAVE_INTERVAL_S or count > 0):
            self.store.save(self.inode, self.offset)
            self.last_saved, self.last_save_t = self.offset, now

        if self.continuous:
            try:
                st = os.stat(self.path)
                if st.st_ino != self.inode or st.st_size < self.offset:
                    print(f"[*] Log rotation/truncation detected on {self.path}. Reading from byte 0...")
                    self.fp.close()
                    self.fp = open(self.path, "rb")
                    self.inode = os.fstat(self.fp.fileno()).st_ino
                    self.offset = 0
                    self.last_saved = -1
            except OSError:
                pass
        return count, True

    def close(self):
        if self.fp is not None:
            self.fp.close()
            self.fp = None


def wait_for_database():
    while not db.test_connection():
        print(f"[*] Waiting for event-db at {db.get_db_config()['host']}...")
        time.sleep(DB_RETRY_S)
    db.ensure_schema()


def tail_audit_log(
    file_path: str = LOG_FILE,
    continuous: bool = True,
    persist_db: bool = True,
    app_log_path: Optional[str] = APP_LOG_FILE,
):
    """
    Follows the audit log (and optional app access log).
    continuous=False reads a file once from byte 0 and exits (replay).
    """
    print("=" * 78)
    print("             WAFBench Telemetry Ingestion Daemon (worker.py)")
    print("=" * 78)
    print(f" Target Log File : {file_path}")
    print(f" App Log File    : {app_log_path or 'disabled'}")
    print(f" Continuous Tail : {continuous}")
    print(f" Timeout / Sweep : {correlation.CORRELATION_TIMEOUT_S}s / {SWEEP_INTERVAL_S}s")
    print("-" * 78)

    if persist_db:
        wait_for_database()

    while not os.path.exists(file_path):
        if not continuous:
            print(f"[!] Audit log file not found: {file_path}")
            return
        print(f"[*] Waiting for {file_path} to be created by WAF Gateway...")
        time.sleep(1.0)

    audit_follower = _LogFollower(file_path, process_audit_line, persist_db, continuous)
    app_follower = _LogFollower(app_log_path, process_app_line, persist_db, continuous) if app_log_path else None
    last_sweep_t = 0.0

    try:
        while True:
            n_audit, ok_audit = audit_follower.poll()
            if not ok_audit:
                time.sleep(DB_RETRY_S)
                continue

            n_app = 0
            if app_follower is not None:
                n_app, ok_app = app_follower.poll()
                if not ok_app:
                    time.sleep(DB_RETRY_S)
                    continue

            now = time.time()
            if persist_db and now - last_sweep_t >= SWEEP_INTERVAL_S:
                try:
                    n = correlation.run_correlation_pass()
                    if n:
                        print(f"[*] Correlation pass classified {n} row(s)")
                except Exception as e:
                    print(f"[!] Correlation pass failed, retrying next interval: {e}")
                else:
                    with open("/tmp/wafbench-alive", "w") as marker:
                        marker.write(str(time.time()))
                last_sweep_t = now

            if not continuous:
                break
            if n_audit == 0 and n_app == 0:
                time.sleep(POLL_INTERVAL_S)
    finally:
        audit_follower.close()
        if app_follower is not None:
            app_follower.close()
        if persist_db and not continuous:
            correlation.run_correlation_pass(timeout_s=0, limit=100000)


def run_local_daemon_demo():
    """Streams two records, one written in two parts, without a database."""
    import tempfile
    import threading

    print("=" * 78)
    print("      WAFBench Telemetry Worker Real-Time Daemon Demonstration")
    print("=" * 78)
    demo_log = os.path.join(tempfile.gettempdir(), "wafbench_demo_audit.log")
    open(demo_log, "wb").close()
    print(f"[*] Simulated audit stream: {demo_log}")

    def simulate_waf_traffic():
        time.sleep(0.5)
        print("\n[WAF] Writing an SQLi record in two parts...")
        rec = get_sample_audit_log_sqli().encode()
        with open(demo_log, "ab") as out:
            out.write(rec[:40])
            out.flush()
            time.sleep(0.8)
            out.write(rec[40:] + b"\n")
        time.sleep(0.5)
        print("\n[WAF] Writing a benign record...")
        with open(demo_log, "ab") as out:
            out.write(get_sample_audit_log_benign().encode() + b"\n")

    threading.Thread(target=simulate_waf_traffic, daemon=True).start()

    events, deadline = 0, time.time() + 6.0
    with open(demo_log, "rb") as f:
        while time.time() < deadline and events < 2:
            pos = f.tell()
            raw = f.readline()
            if raw.endswith(b"\n"):
                parsed, _ = process_audit_line(raw.decode(), persist_db=False)
                events += 1 if parsed else 0
            else:
                f.seek(pos)
                time.sleep(0.1)

    print("-" * 78)
    print(f"[+] Processed {events} records; the half-written record was parsed only once complete.")
    print("=" * 78)
    try:
        os.remove(demo_log)
    except OSError:
        pass


if __name__ == "__main__":
    if "--demo" in sys.argv:
        run_local_daemon_demo()
        sys.exit(0)

    if "--help" in sys.argv:
        print("WAFBench Telemetry Worker Daemon Usage:")
        print("  python worker.py            : follow LOG_FILE_PATH (default: /var/log/modsec/audit.log)")
        print("  python worker.py --demo     : local streaming simulation, no database")
        print("  python worker.py --file F   : ingest file F once from the start, then classify pending rows")
        print("  add --no-db to --file to only parse and print")
        sys.exit(0)

    if "--file" in sys.argv:
        try:
            target_file = sys.argv[sys.argv.index("--file") + 1]
        except IndexError:
            sys.exit("Usage: python worker.py --file <path_to_audit_log> [--no-db]")
        tail_audit_log(target_file, continuous=False, persist_db="--no-db" not in sys.argv, app_log_path=None)
        sys.exit(0)

    tail_audit_log(LOG_FILE, continuous=True)
