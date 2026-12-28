"""Read only new events for one run. Never match older entries after rotation."""
import subprocess
import time
from pathlib import Path

from scripts.audit_parser import parse_audit_record
from scripts.gateway import ROOT

LOG = "/var/log/modsec/audit.log"
LIMIT = 4 * 1024 * 1024


class AuditWindow:
    def __init__(self, path: Path | None = None):
        self.path = path
        self.inode, self.offset = self.position()

    @staticmethod
    def docker(*args):
        return subprocess.check_output(["docker", "compose", "exec", "-T", "waf-gateway", *args],
                                       cwd=ROOT, timeout=6)

    def position(self):
        if self.path is not None:
            if not self.path.is_file():
                raise ValueError(f"Audit file unavailable: {self.path}")
            stat = self.path.stat()
            return stat.st_ino, stat.st_size
        inode, size = self.docker("stat", "-c", "%i %s", LOG).split()
        return int(inode), int(size)

    def read_new(self):
        inode, end = self.position()
        size = end - self.offset
        if inode != self.inode or size < 0:
            raise ValueError("Audit rotated during the run. Retry this batch.")
        if size > LIMIT:
            raise ValueError("Audit window over 4 MiB. Use a smaller batch.")
        if not size:
            return b""
        if self.path is not None:
            with self.path.open("rb") as stream:
                stream.seek(self.offset)
                data = stream.read(size)
        else:
            data = self.docker("sh", "-ec", 'tail -c "+$1" "$2" | head -c "$3"',
                               "audit", str(self.offset + 1), LOG, str(size))
        if len(data) != size:
            raise ValueError("Incomplete audit read")
        self.offset = end
        return data

    def collect(self, wanted):
        found = {}
        partial = b""
        invalid = 0
        deadline = time.monotonic() + 3
        while wanted - found.keys():
            data = partial + self.read_new()
            if len(data) > LIMIT:
                raise ValueError("Audit line exceeds the size limit")
            *lines, partial = data.split(b"\n")
            for line in lines:
                rec = parse_audit_record(line.decode("utf-8", errors="replace"))
                if not rec:
                    invalid += 1
                    continue
                cid = rec["correlation_id"]
                if cid in wanted:
                    if cid in found:
                        raise ValueError(f"Duplicate request ID in audit: {cid}")
                    found[cid] = rec
            if time.monotonic() >= deadline or not wanted - found.keys():
                break
            time.sleep(0.1)
        if invalid:
            print(f"[WARN] Ignored {invalid} malformed audit line(s)")
        return found
