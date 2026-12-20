"""Target profile definitions and strict loopback-only safety guard for WAFBench."""

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCAL_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def ensure_local_target_url(url: str) -> str:
    """
    Validates that an active test target URL points strictly to a local loopback
    interface (127.0.0.1, localhost, or ::1). External hosts are refused by design;
    external website evidence must be evaluated passively via `wafbench site-report`.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Target URL must be a non-empty string")
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'; expected http or https")
    hostname = (parsed.hostname or "").lower()
    if hostname not in LOCAL_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback target host '{hostname or url}'. "
            "Active WAF evaluation is restricted strictly to local loopback targets "
            "(127.0.0.1, localhost, ::1). For external websites, use passive offline "
            "log/HAR analysis via `./wafbench site-report`."
        )
    return url.strip().rstrip("/")


@dataclass(frozen=True)
class BlockSignature:
    """Configurable HTTP response signature for black-box / GoTestWAF-style ablation."""

    block_codes: Tuple[int, ...] = (403, 406, 429)
    pass_codes: Tuple[int, ...] = (200, 201, 204)
    block_body_regex: str = r"(?:ModSecurity|403 Forbidden|Access Denied|Request Blocked)"


@dataclass(frozen=True)
class TargetProfile:
    """Declarative configuration for a local containerized application behind wb-gateway."""

    target_id: str
    display_name: str
    evidence_mode: str  # "M3_WHITEBOX" | "M2_GRAYBOX" | "M1_BLACKBOX"
    gateway_url: str
    direct_url: Optional[str]
    host_header: str
    corpus_dir: str
    oracle_type: str  # "express_pg" | "juiceshop" | "wordpress" | "http_contract"
    backend_host: str
    backend_port: int
    c0_profile: str = "c0_baseline"
    c1_profile: str = "c1_tuned"
    health_path: str = "/health"
    compose_profile: Optional[str] = None
    description: str = ""
    block_signature: BlockSignature = field(default_factory=BlockSignature)

    def validate(self) -> "TargetProfile":
        ensure_local_target_url(self.gateway_url)
        if self.direct_url is not None:
            ensure_local_target_url(self.direct_url)
        if self.evidence_mode not in ("M3_WHITEBOX", "M2_GRAYBOX", "M1_BLACKBOX"):
            raise ValueError(f"Unsupported evidence_mode: {self.evidence_mode}")
        return self

    def resolved_corpus_path(self) -> Path:
        path = Path(self.corpus_dir)
        return path if path.is_absolute() else (REPO_ROOT / path)


def builtin_targets() -> Dict[str, TargetProfile]:
    gateway_port = os.getenv("GATEWAY_PORT", "8080")
    direct_port = os.getenv("DIRECT_APP_PORT", "8001")
    juiceshop_port = os.getenv("JUICESHOP_DIRECT_PORT", "8002")
    wordpress_port = os.getenv("WORDPRESS_DIRECT_PORT", "8003")
    custom_port = os.getenv("CUSTOM_DIRECT_PORT", "8004")

    gateway_url = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{gateway_port}")

    targets = {
        "lab_express": TargetProfile(
            target_id="lab_express",
            display_name="Target A: Reference Express + PostgreSQL (232 cases)",
            evidence_mode="M3_WHITEBOX",
            gateway_url=gateway_url,
            direct_url=os.getenv("DIRECT_APP_URL", f"http://127.0.0.1:{direct_port}"),
            host_header=os.getenv("WAF_HOST_HEADER", "app.wafbench.local"),
            corpus_dir="corpus/cases",
            oracle_type="express_pg",
            backend_host="vulnerable-app",
            backend_port=3000,
            c0_profile="c0_baseline",
            c1_profile="c1_tuned",
            health_path="/health",
            compose_profile=None,
            description="Reference Node.js 20 / PostgreSQL 16 3-tier verification target.",
        ),
        "juiceshop": TargetProfile(
            target_id="juiceshop",
            display_name="Target B: OWASP Juice Shop SPA/REST API (48 cases)",
            evidence_mode="M3_WHITEBOX",
            gateway_url=gateway_url,
            direct_url=os.getenv("JUICESHOP_DIRECT_URL", f"http://127.0.0.1:{juiceshop_port}"),
            host_header="localhost",
            corpus_dir="corpus/targets/juiceshop",
            oracle_type="juiceshop",
            backend_host="juiceshop",
            backend_port=3000,
            c0_profile="c0_baseline",
            c1_profile="juiceshop_c1",
            health_path="/rest/admin/application-version",
            compose_profile="juiceshop",
            description="Real-world Angular SPA & Node/Express/SQLite REST e-commerce target.",
        ),
        "wordpress": TargetProfile(
            target_id="wordpress",
            display_name="Target C: WordPress CMS PHP/MariaDB (48 cases)",
            evidence_mode="M3_WHITEBOX",
            gateway_url=gateway_url,
            direct_url=os.getenv("WORDPRESS_DIRECT_URL", f"http://127.0.0.1:{wordpress_port}"),
            host_header="localhost",
            corpus_dir="corpus/targets/wordpress",
            oracle_type="wordpress",
            backend_host="wordpress",
            backend_port=80,
            c0_profile="c0_baseline",
            c1_profile="wordpress_c1",
            health_path="/wp-json/",
            compose_profile="wordpress",
            description="Real-world PHP/MariaDB CMS target for HTML/REST false-positive tuning.",
        ),
        "custom_local": TargetProfile(
            target_id="custom_local",
            display_name="Target D: Developer Custom Local Service (Pre-Release QA)",
            evidence_mode="M2_GRAYBOX",
            gateway_url=gateway_url,
            direct_url=os.getenv("CUSTOM_DIRECT_URL", f"http://127.0.0.1:{custom_port}"),
            host_header="localhost",
            corpus_dir="corpus/targets/portable_qa",
            oracle_type="http_contract",
            backend_host=os.getenv("CUSTOM_BACKEND_HOST", "host.docker.internal"),
            backend_port=int(os.getenv("CUSTOM_BACKEND_PORT", custom_port)),
            c0_profile="c0_baseline",
            c1_profile="c1_tuned",
            health_path="/",
            compose_profile=None,
            description="Pre-release local developer service evaluated behind wb-gateway.",
        ),
    }
    return {k: v.validate() for k, v in targets.items()}


def load_target_profile(name_or_path: str) -> TargetProfile:
    """Loads a built-in target profile by ID or reads a local JSON target profile file."""
    registry = builtin_targets()
    key = (name_or_path or "lab_express").strip()
    if key in registry:
        return registry[key]

    candidate = Path(key)
    if candidate.is_file():
        raw = json.loads(candidate.read_text(encoding="utf-8"))
        sig_raw = raw.pop("block_signature", None) or {}
        sig = BlockSignature(
            block_codes=tuple(sig_raw.get("block_codes", (403, 406, 429))),
            pass_codes=tuple(sig_raw.get("pass_codes", (200, 201, 204))),
            block_body_regex=sig_raw.get(
                "block_body_regex",
                r"(?:ModSecurity|403 Forbidden|Access Denied|Request Blocked)",
            ),
        )
        return TargetProfile(block_signature=sig, **raw).validate()

    raise ValueError(
        f"Unknown target profile '{key}'. Available built-in targets: {', '.join(sorted(registry))}"
    )
