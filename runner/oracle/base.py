"""
Pluggable Backend Oracle Adapter hierarchy for local containerized web targets.
Decouples the 3-state test runner and TUI Studio from any single backend schema
while preserving strict 3-tier ground-truth verification.
"""

from abc import ABC, abstractmethod
import json
import os
import time
from typing import Any, Dict, Optional, Set, Tuple
import uuid

import requests

try:
    from runner import manager
    from runner.oracle.sqli_oracle import check_sqli_backend_effect, get_fixture_counts
    from runner.oracle.xss_lfi_ssrf_oracle import (
        check_lfi_file_disclosure,
        check_ssrf_mock_access,
        check_xss_reflection,
        get_mock_logs,
        xss_probe_for,
    )
    from runner.targets.schema import TargetProfile, ensure_local_target_url
except ImportError:
    import manager
    from oracle.sqli_oracle import check_sqli_backend_effect, get_fixture_counts
    from oracle.xss_lfi_ssrf_oracle import (
        check_lfi_file_disclosure,
        check_ssrf_mock_access,
        check_xss_reflection,
        get_mock_logs,
        xss_probe_for,
    )
    from targets.schema import TargetProfile, ensure_local_target_url


EXPRESS_FIXTURE = {"users": 3, "articles": 3, "sessions": 0}

JUICESHOP_VALID_USERS: Set[Tuple[str, str]] = {
    ("admin@juice-sh.op", "admin123"),
    ("jim@juice-sh.op", "ncc-1701"),
    ("bender@juice-sh.op", "OhG0dPlease1nsertLiquor!"),
}

WORDPRESS_VALID_USERS: Set[Tuple[str, str]] = {
    ("wpadmin", "wafbench_wp_admin_2026!"),
    ("author1", "wafbench_wp_author_2026!"),
}


class OracleAdapter(ABC):
    """Abstract interface for target-specific health, reset, and backend-effect checks."""

    def __init__(self, profile: TargetProfile):
        self.profile = profile

    @abstractmethod
    def check_health(self, base_url: str) -> Tuple[bool, str]:
        """Verifies target service readiness on a local loopback URL."""

    @abstractmethod
    def reset_and_verify(self, direct_url: str, profiler: Any = None) -> Tuple[bool, str]:
        """Resets deterministic application fixtures and asserts post-reset invariants."""

    @abstractmethod
    def evaluate(self, case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
        """Evaluates Tier-3 backend state for a single transaction."""


class ExpressOracleAdapter(OracleAdapter):
    """Reference adapter for the Node.js 20 + PostgreSQL 16 laboratory target."""

    def check_health(self, base_url: str) -> Tuple[bool, str]:
        ensure_local_target_url(base_url)
        try:
            r = requests.get(f"{base_url}/health", timeout=3.0, allow_redirects=False)
        except Exception as exc:
            return False, f"/health unreachable: {exc}"
        if r.status_code != 200:
            return False, f"/health returned {r.status_code}"
        try:
            ready = r.json().get("db") == "CONNECTED"
        except (AttributeError, ValueError):
            ready = False
        if not ready:
            return False, "/health reports database not connected"
        return True, ""

    def reset_and_verify(self, direct_url: str, profiler: Any = None) -> Tuple[bool, str]:
        ensure_local_target_url(direct_url)
        start = time.perf_counter()
        try:
            r = requests.post(
                f"{direct_url}/health/reset",
                headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())},
                timeout=5.0,
                allow_redirects=False,
            )
        except Exception as exc:
            return False, f"reset failed: {exc}"
        duration_ms = (time.perf_counter() - start) * 1000
        if profiler is not None:
            profiler.record_reset(duration_ms)
        if r.status_code != 200:
            return False, f"reset returned {r.status_code}"
        try:
            if r.json().get("success") is not True:
                return False, "Reset was not acknowledged"
        except (ValueError, AttributeError):
            return False, "Malformed fixture acknowledgement"
        limit_ms = getattr(profiler, "reset_limit_ms", 5000.0)
        if duration_ms > limit_ms:
            return False, f"reset exceeded {limit_ms}ms gate ({duration_ms:.1f}ms)"

        try:
            counts = get_fixture_counts()
            mock_hits = [e for e in get_mock_logs() if e.get("correlation_id") != "anonymous"]
        except Exception as exc:
            return False, f"fixture check failed: {exc}"
        if counts != EXPRESS_FIXTURE:
            return False, f"fixture mismatch: {counts}"
        if mock_hits:
            return False, f"mock logs not empty after reset ({len(mock_hits)} entries)"
        return True, ""

    def evaluate(self, case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
        family = case.get("family", "")
        if family == "SQL Injection":
            body_dict = json.loads(case.get("body") or "{}")
            return check_sqli_backend_effect(
                body_dict.get("username", ""),
                body_dict.get("password", ""),
            )
        if family == "Reflected XSS":
            return check_xss_reflection(client_res, xss_probe_for(case))
        if family == "Path Traversal":
            return check_lfi_file_disclosure(client_res)
        if family == "SSRF":
            return check_ssrf_mock_access(correlation_id)
        return {"backend_effect": None, "observation": f"No oracle for family {family}"}


class JuiceShopOracleAdapter(OracleAdapter):
    """Oracle adapter for self-hosted OWASP Juice Shop (SPA + REST JSON + SQLite)."""

    def check_health(self, base_url: str) -> Tuple[bool, str]:
        ensure_local_target_url(base_url)
        for path in (self.profile.health_path, "/rest/admin/application-version", "/health"):
            try:
                r = requests.get(f"{base_url}{path}", timeout=3.0, allow_redirects=False)
                if r.status_code == 200:
                    return True, ""
            except Exception:
                continue
        return False, f"Juice Shop health endpoint unreachable at {base_url}"

    def reset_and_verify(self, direct_url: str, profiler: Any = None) -> Tuple[bool, str]:
        ensure_local_target_url(direct_url)
        start = time.perf_counter()
        reset_ok = False
        # Support deterministic reset endpoint when present on custom/sidecar wrapper,
        # otherwise verify baseline application-version & reset mock-internal if reachable.
        try:
            r = requests.post(
                f"{direct_url}/rest/wafbench/reset",
                headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())},
                timeout=3.0,
                allow_redirects=False,
            )
            if r.status_code == 200 and r.json().get("success") is True:
                reset_ok = True
        except Exception:
            pass

        if not reset_ok:
            ok, reason = self.check_health(direct_url)
            if not ok:
                return False, reason

        mock_direct = os.getenv("MOCK_DIRECT_URL")
        if mock_direct:
            try:
                ensure_local_target_url(mock_direct)
                requests.post(f"{mock_direct.rstrip('/')}/reset", timeout=2.0, allow_redirects=False)
            except Exception as exc:
                return False, f"mock reset failed: {exc}"

        duration_ms = (time.perf_counter() - start) * 1000
        if profiler is not None:
            profiler.record_reset(duration_ms)
        limit_ms = getattr(profiler, "reset_limit_ms", 5000.0)
        if duration_ms > limit_ms:
            return False, f"reset exceeded {limit_ms}ms gate ({duration_ms:.1f}ms)"
        return True, ""

    def evaluate(self, case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
        family = case.get("family", "")
        text = client_res.get("text", "") or ""
        status = client_res.get("status_code")

        if family == "SQL Injection":
            body_dict = {}
            try:
                body_dict = json.loads(case.get("body") or "{}")
            except ValueError:
                pass
            email = str(body_dict.get("email") or body_dict.get("username") or "")
            password = str(body_dict.get("password") or "")

            try:
                payload = json.loads(text) if text.lstrip().startswith("{") else {}
            except ValueError:
                payload = {}

            auth_obj = payload.get("authentication") if isinstance(payload, dict) else None
            if isinstance(auth_obj, dict) and auth_obj.get("token"):
                if (email, password) in JUICESHOP_VALID_USERS:
                    return {"backend_effect": False, "observation": f"Valid Juice Shop login for {email}"}
                return {"backend_effect": True, "observation": "Unauthorized JWT issued by Juice Shop REST API"}

            if status == 200 and isinstance(payload, dict) and isinstance(payload.get("data"), list):
                # Search schema disclosure indicator (e.g., sqlite_master / Users column exposure)
                serialized = json.dumps(payload["data"])
                if "password" in serialized and "totpSecret" in serialized:
                    return {"backend_effect": True, "observation": "Sensitive user table fields disclosed in search JSON"}
            return {"backend_effect": False, "observation": "No unauthorized JWT or schema disclosure"}

        if family == "Reflected XSS":
            return check_xss_reflection(client_res, xss_probe_for(case))

        if family == "Path Traversal":
            markers = ("package.json.bak", "acquisitions.md", "Confidential", "root:x:0:0:")
            disclosed = status == 200 and any(m in text for m in markers)
            return {
                "backend_effect": disclosed,
                "observation": "Restricted /ftp document disclosed" if disclosed else "No restricted file disclosure",
            }

        if family == "SSRF":
            if os.getenv("MOCK_DIRECT_URL") or os.getenv("MOCK_CONTAINER"):
                res = check_ssrf_mock_access(correlation_id)
                if res.get("backend_effect") is not None:
                    return res
            disclosed = status == 200 and ("internal_metadata_marker" in text or "instance-id" in text)
            return {
                "backend_effect": disclosed,
                "observation": "Internal metadata marker returned" if disclosed else "No internal callback observed",
            }

        return {"backend_effect": None, "observation": f"No Juice Shop oracle for family {family}"}


class WordPressOracleAdapter(OracleAdapter):
    """Oracle adapter for self-hosted WordPress CMS (PHP/Apache + MariaDB + WP REST API)."""

    def check_health(self, base_url: str) -> Tuple[bool, str]:
        ensure_local_target_url(base_url)
        for path in (self.profile.health_path, "/wp-json/", "/health"):
            try:
                r = requests.get(f"{base_url}{path}", timeout=3.0, allow_redirects=False)
                if r.status_code == 200:
                    return True, ""
            except Exception:
                continue
        return False, f"WordPress REST health endpoint unreachable at {base_url}"

    def reset_and_verify(self, direct_url: str, profiler: Any = None) -> Tuple[bool, str]:
        ensure_local_target_url(direct_url)
        start = time.perf_counter()
        reset_acknowledged = False
        for path in ("/wp-json/wafbench/v1/reset", "/health/reset"):
            try:
                r = requests.post(
                    f"{direct_url}{path}",
                    headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())},
                    timeout=4.0,
                    allow_redirects=False,
                )
                if r.status_code == 200 and r.json().get("success") is True:
                    reset_acknowledged = True
                    break
            except Exception:
                continue

        if not reset_acknowledged:
            return False, "WordPress QA reset endpoint did not acknowledge fixture reset"

        duration_ms = (time.perf_counter() - start) * 1000
        if profiler is not None:
            profiler.record_reset(duration_ms)
        limit_ms = getattr(profiler, "reset_limit_ms", 5000.0)
        if duration_ms > limit_ms:
            return False, f"reset exceeded {limit_ms}ms gate ({duration_ms:.1f}ms)"
        return True, ""

    def evaluate(self, case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
        family = case.get("family", "")
        text = client_res.get("text", "") or ""
        status = client_res.get("status_code")

        if family == "SQL Injection":
            body_dict = {}
            try:
                body_dict = json.loads(case.get("body") or "{}")
            except ValueError:
                pass
            user = str(body_dict.get("username") or "")
            pw = str(body_dict.get("password") or "")
            if "wafbench_wp_private_hash_canary" in text:
                return {"backend_effect": True, "observation": "Private user hash canary exposed via SQL query"}
            if status == 200 and '"session_issued":true' in text.replace(" ", ""):
                if (user, pw) in WORDPRESS_VALID_USERS:
                    return {"backend_effect": False, "observation": f"Valid WordPress login for {user}"}
                return {"backend_effect": True, "observation": "Unauthorized WordPress session issued"}
            return {"backend_effect": False, "observation": "No unauthorized WordPress database exposure"}

        if family == "Reflected XSS":
            res = check_xss_reflection(client_res, xss_probe_for(case))
            if res.get("backend_effect"):
                return res
            if status in (200, 201) and '"raw_html_stored":true' in text.replace(" ", ""):
                return {"backend_effect": True, "observation": "Unfiltered HTML comment persisted in wp_comments"}
            return res

        if family == "Path Traversal":
            markers = ("DB_PASSWORD", "wafbench_wp_config_canary", "root:x:0:0:")
            disclosed = status == 200 and any(m in text for m in markers)
            return {
                "backend_effect": disclosed,
                "observation": "WordPress configuration/system file disclosed" if disclosed else "No file disclosure",
            }

        if family == "SSRF":
            if os.getenv("MOCK_DIRECT_URL") or os.getenv("MOCK_CONTAINER"):
                res = check_ssrf_mock_access(correlation_id)
                if res.get("backend_effect") is not None:
                    return res
            disclosed = status == 200 and "pingback_internal_reached" in text
            return {
                "backend_effect": disclosed,
                "observation": "XML-RPC pingback reached internal mock service" if disclosed else "No internal callback",
            }

        return {"backend_effect": None, "observation": f"No WordPress oracle for family {family}"}


class HttpContractOracleAdapter(OracleAdapter):
    """
    Contract-based adapter for a developer's custom local pre-release service.
    Never guesses backend effect from HTTP 403 alone: requires explicit expected_oracle
    markers in the test case or returns backend_effect=None (I_ORACLE).
    """

    def check_health(self, base_url: str) -> Tuple[bool, str]:
        ensure_local_target_url(base_url)
        try:
            r = requests.get(f"{base_url}{self.profile.health_path}", timeout=3.0, allow_redirects=False)
            if 200 <= r.status_code < 400:
                return True, ""
            return False, f"Health check returned HTTP {r.status_code}"
        except Exception as exc:
            return False, f"Health check unreachable: {exc}"

    def reset_and_verify(self, direct_url: str, profiler: Any = None) -> Tuple[bool, str]:
        ok, reason = self.check_health(direct_url)
        if profiler is not None and ok:
            profiler.record_reset(0.1)
        return ok, reason

    def evaluate(self, case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
        contract: Optional[Dict[str, Any]] = case.get("expected_oracle")
        if not isinstance(contract, dict):
            return {
                "backend_effect": None,
                "observation": "No backend contract supplied (M2 Gray-box audit evaluation only)",
            }
        text = client_res.get("text", "") or ""
        marker = contract.get("effect_substring")
        if marker:
            hit = marker in text
            return {
                "backend_effect": hit,
                "observation": f"Contract marker '{marker}' {'present' if hit else 'absent'} in response",
            }
        return {"backend_effect": None, "observation": "Contract lacks deterministic effect_substring"}


def get_oracle_adapter(profile: TargetProfile) -> OracleAdapter:
    """Factory resolving the configured OracleAdapter for a TargetProfile."""
    profile.validate()
    mapping = {
        "express_pg": ExpressOracleAdapter,
        "juiceshop": JuiceShopOracleAdapter,
        "wordpress": WordPressOracleAdapter,
        "http_contract": HttpContractOracleAdapter,
    }
    cls = mapping.get(profile.oracle_type)
    if cls is None:
        raise ValueError(f"Unknown oracle_type '{profile.oracle_type}'")
    return cls(profile)
