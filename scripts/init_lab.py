"""Create local credentials once, preserving initialized volumes and secrets."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
path = root / ".env"
if path.is_symlink():
    raise SystemExit("Refusing to edit a symlink")
os.umask(0o077)
source = path if path.is_file() else root / ".env.example"
lines = source.read_text(encoding="utf-8").splitlines()


def port_free(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


changed = False
ports = set()
for key in ("APP_DB_PASSWORD", "RESET_AUTH_TOKEN", "WAF_RULE_ENGINE", "WAF_PROFILE",
            "GATEWAY_PORT", "DIRECT_APP_PORT"):
    hits = [i for i, line in enumerate(lines) if line.partition("=")[0].strip() == key]
    if len(hits) > 1:
        raise SystemExit(f"Duplicate {key}")
    if key in ("GATEWAY_PORT", "DIRECT_APP_PORT"):
        default = 8080 if key == "GATEWAY_PORT" else 8001
        configured = lines[hits[0]].split("=", 1)[1].strip().strip("\"'") if hits else str(default)
        value = os.getenv(key) or configured
        if not value.isdecimal() or not 1 <= int(value) <= 65535:
            raise SystemExit(f"Invalid {key}")
        port = int(value)
        if not path.exists() and key not in os.environ and (not port_free(port) or port in ports):
            port = next((n for n in range(default + 10000, default + 10100)
                         if n not in ports and port_free(n)), None)
            if port is None:
                raise SystemExit(f"No free local port for {key}")
            print(f"[INFO] {key}: default busy, using {port}")
        if port in ports:
            raise SystemExit("Gateway and direct app must use different ports")
        ports.add(port)
        if not path.exists() and hits:
            lines[hits[0]] = f"{key}={port}"
        if not port_free(port):
            service, internal = ("waf-gateway", "80") if key == "GATEWAY_PORT" else ("vulnerable-app", "3000")
            bound = subprocess.run(["docker", "compose", "port", service, internal], cwd=root,
                                   capture_output=True, text=True)
            if bound.returncode or bound.stdout.strip() != f"127.0.0.1:{port}":
                raise SystemExit(f"{key}={port} is occupied outside this project. Choose a free port in .env.")
    if key not in ("APP_DB_PASSWORD", "RESET_AUTH_TOKEN"):
        continue
    current = lines[hits[0]].partition("=")[2].strip().strip("\"'") if hits else ""
    if current and current != "CHANGE_ME_APP_DB_PASS":
        continue
    if key == "APP_DB_PASSWORD":
        config = subprocess.check_output(["docker", "compose", "config", "--format", "json"], text=True, cwd=root)
        volume = json.loads(config)["volumes"]["app_db_data"]["name"]
        volumes = subprocess.check_output(["docker", "volume", "ls", "-q"], text=True)
        if volume in volumes.splitlines():
            raise SystemExit("Existing DB volume: restore its original APP_DB_PASSWORD before starting")
    new = key + "=" + secrets.token_hex(32)
    if hits:
        lines[hits[0]] = new
    else:
        lines.append(new)
    changed = True
if changed or not path.exists():
    with tempfile.NamedTemporaryFile(mode="w", dir=root, delete=False, encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    os.replace(out.name, path)
path.chmod(0o600)
