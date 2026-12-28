"""Manage the local gateway. Publish a mode change only after checking live files."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.env_loader import load_dotenv_file

ENV = ROOT / ".env"
ENGINE = "WAF_RULE_ENGINE"
PROFILE = "WAF_PROFILE"
PROFILES = {"c0_baseline": "c0", "c1_tuned": "c1", "C0": "c0", "C1": "c1", "c0": "c0", "c1": "c1"}


def compose(*args, env=None, capture=False):
    return subprocess.run(["docker", "compose", *args], cwd=ROOT, env=env, text=True,
                          stdout=subprocess.PIPE if capture else None, check=True, timeout=180).stdout


def active():
    state = compose("exec", "-T", "waf-gateway", "sh", "-ec", """
        cd /tmp/wafbench-modsec
        mode=$(awk '$1=="SecRuleEngine" {print $2}' main.conf)
        test "$mode" = "$WAF_RULE_ENGINE"
        case "$WAF_PROFILE" in
            c0_baseline|C0|c0) id=c0 ;;
            c1_tuned|C1|c1) id=c1 ;;
            *) exit 1 ;;
        esac
        cmp -s active_exclusions.conf "/etc/modsecurity.d/rules/exclusions_$id.conf"
        echo "$mode $WAF_PROFILE"
    """, capture=True).strip().split()
    if len(state) != 2:
        raise RuntimeError("Cannot verify gateway engine and profile")
    return tuple(state)


def verify(engine, profile):
    actual = active()
    if actual != (engine, profile):
        raise RuntimeError(f"Expected {(engine, profile)}, observed {actual}")
    print(f"[OK] Verified gateway: engine={engine} profile={profile}", flush=True)


def apply(engine, profile, *, full=False):
    if engine not in ("DetectionOnly", "On") or profile not in PROFILES:
        raise ValueError("Unsupported engine or profile")
    args = ["up", "-d", "--wait", "--wait-timeout", "120"]
    args += ["--build"] if full else ["--force-recreate", "--no-deps", "waf-gateway"]
    compose(*args, env={**os.environ, ENGINE: engine, PROFILE: profile})
    verify(engine, profile)


def persist(engine, profile):
    body = ENV.read_text(encoding="utf-8")
    for key, value in ((ENGINE, engine), (PROFILE, profile)):
        pattern = re.compile(rf"^{key}=.*$", re.M)
        if pattern.search(body):
            body = pattern.sub(f"{key}={value}", body)
        else:
            body = body.rstrip() + f"\n{key}={value}\n"
    with tempfile.NamedTemporaryFile(mode="w", dir=ROOT, delete=False, encoding="utf-8") as out:
        out.write(body)
    os.replace(out.name, ENV)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["up", "mode-blocking", "mode-detection", "profile-c0", "profile-c1",
                                            "restart", "reload-waf", "verify"])
    action = parser.parse_args().action
    if not ENV.is_file() or ENV.is_symlink():
        parser.error("Run make up to initialize a regular .env file")
    cfg = load_dotenv_file(ENV)
    engine = {"mode-blocking": "On", "mode-detection": "DetectionOnly"}.get(action, cfg.get(ENGINE, "DetectionOnly"))
    profile = {"profile-c0": "c0_baseline", "profile-c1": "c1_tuned"}.get(action, cfg.get(PROFILE, "c0_baseline"))
    if action == "verify":
        verify(engine, profile)
        return
    for key, target in ((ENGINE, engine), (PROFILE, profile)):
        if os.getenv(key) and os.getenv(key) != target:
            print(f"[INFO] Ignoring conflicting shell {key}. Requested value: {target}", flush=True)
    if action == "restart":
        compose("restart")
        compose("up", "-d", "--wait", "--wait-timeout", "120", env={**os.environ, ENGINE: engine, PROFILE: profile})
        verify(engine, profile)
    else:
        apply(engine, profile, full=action == "up")
    if action.startswith(("mode-", "profile-")):
        persist(engine, profile)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"Gateway operation failed: {exc}")
