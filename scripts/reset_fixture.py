"""Explicit reset of the local lab only."""
from pathlib import Path
import os
import sys
import uuid
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from telemetry.env_loader import apply_dotenv_defaults

apply_dotenv_defaults()
port = int(os.getenv("DIRECT_APP_PORT", "8001"))
session = requests.Session()
session.trust_env = False
response = session.post(f"http://127.0.0.1:{port}/health/reset",
                        headers={"X-Reset-Token": os.environ["RESET_AUTH_TOKEN"],
                                 "X-Request-ID": str(uuid.uuid4())},
                        timeout=5, allow_redirects=False)
if response.status_code != 200 or response.json().get("success") is not True:
    sys.exit("Local fixture reset failed")
print("Local fixture reset acknowledged")
