"""Initialize the private local file. Never replace existing secrets."""
import os
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / ".env"
if path.is_symlink():
    raise SystemExit("Refusing to edit a symlink")
os.umask(0o077)
if not path.exists():
    lines = (root / ".env.example").read_text().splitlines()
    with path.open("x") as f:
        for line in lines:
            key = line.partition("=")[0]
            if key in {"APP_DB_PASSWORD", "EVENT_DB_PASSWORD", "RESET_AUTH_TOKEN"}:
                line = key + "=" + secrets.token_hex(32)
            print(line, file=f)
else:
    lines = path.read_text().splitlines()
    hits = [i for i, line in enumerate(lines) if line.partition("=")[0].strip() == "RESET_AUTH_TOKEN"]
    if len(hits) > 1:
        raise SystemExit("Duplicate RESET_AUTH_TOKEN")
    if not hits:
        with path.open("a") as f:
            print("\nRESET_AUTH_TOKEN=" + secrets.token_hex(32), file=f)
    elif not lines[hits[0]].partition("=")[2].strip():
        lines[hits[0]] = "RESET_AUTH_TOKEN=" + secrets.token_hex(32)
        path.write_text("\n".join(lines) + "\n")
path.chmod(0o600)
