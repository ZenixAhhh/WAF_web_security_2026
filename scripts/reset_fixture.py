"""Explicit reset of the local demo application fixture (F1)."""
import os
from pathlib import Path
import sys
import uuid

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.env_loader import apply_dotenv_defaults


def main() -> None:
    apply_dotenv_defaults()
    token = os.environ.get("RESET_AUTH_TOKEN", "").strip()
    if not token:
        sys.exit("RESET_AUTH_TOKEN is missing. Run `python3 scripts/init_lab.py` first.")
    port = int(os.getenv("DIRECT_APP_PORT", "8001"))
    print(f"Resetting lab data at http://127.0.0.1:{port}/health/reset", flush=True)
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.post(
            f"http://127.0.0.1:{port}/health/reset",
            headers={"X-Reset-Token": token, "X-Request-ID": str(uuid.uuid4())},
            timeout=5,
            allow_redirects=False,
        )
        ok = response.status_code == 200 and response.json().get("success") is True
    except (requests.RequestException, ValueError) as exc:
        sys.exit(f"Fixture reset failed ({type(exc).__name__})")
    if not ok:
        sys.exit("Local fixture reset failed")
    print("Local fixture reset acknowledged")


if __name__ == "__main__":
    main()
