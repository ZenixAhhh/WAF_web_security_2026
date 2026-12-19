#!/usr/bin/env python3
"""
Lightweight .env configuration loader for WAFBench components.
Populates unset environment variables from repository-root .env without
overriding explicit process environment variables.
"""

import os
from pathlib import Path
from typing import Dict


def find_repo_root() -> Path:
    """Locate the WAFBench repository root containing docker-compose.yml."""
    override = os.getenv("WAFBENCH_ROOT", "").strip()
    if override and Path(override).exists():
        return Path(override)
    here = Path(__file__).resolve()
    for parent in [here.parent, *here.parents]:
        if (parent / "docker-compose.yml").exists() or (parent / "corpus").is_dir():
            return parent
    return here.parent.parent


def load_dotenv_file(dotenv_path: Path = None) -> Dict[str, str]:
    """Parse key=value lines from a .env file into a dictionary."""
    target = dotenv_path or (find_repo_root() / ".env")
    values: Dict[str, str] = {}
    if not target.exists():
        return values
    with target.open("r", encoding="utf-8") as fp:
        for raw_line in fp:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                values[key] = val
    return values


def apply_dotenv_defaults(dotenv_path: Path = None) -> Dict[str, str]:
    """Set os.environ defaults from .env for variables not already present."""
    parsed = load_dotenv_file(dotenv_path)
    if not Path("/.dockerenv").exists():
        if parsed.get("EVENT_DB_HOST") == "event-db":
            parsed["EVENT_DB_HOST"] = "127.0.0.1"
        if parsed.get("APP_DB_HOST") == "app-db":
            parsed["APP_DB_HOST"] = ""
    for k, v in parsed.items():
        if k not in os.environ or os.environ[k] == "":
            os.environ[k] = v
    return parsed
