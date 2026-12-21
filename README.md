# Lightweight Web Application Firewall (WAF) Lab — ModSecurity v3 & OWASP CRS v4

A clean, self-contained **Web Application Firewall (WAF)** overview and **ModSecurity v3 + Nginx + OWASP Core Rule Set (CRS) v4** installation lab. Designed for reliable live demonstrations of Layer 7 HTTP inspection, blocking, custom rules, and false-positive tuning.

> Lightweight derivative of [sptqb2006/WAFBench_USTH](https://github.com/sptqb2006/WAFBench_USTH), retaining the 4-container core backend and ModSecurity gateway while removing the heavy Streamlit dashboard, Textual TUI, telemetry database, and multi-target QA stack.

---

## 1. Web Application Firewall (WAF) Overview

Unlike traditional network firewalls (OSI Layers 3/4) that filter by IP address and TCP/UDP port, a **Web Application Firewall (WAF)** operates at **OSI Layer 7 (HTTP/HTTPS)**. It acts as a reverse proxy in front of an application, inspecting request headers, query strings, URLs, and request bodies (including JSON) to detect and block application-layer attacks such as:

- **SQL Injection (SQLi)** — e.g., `admin'--` or `' OR '1'='1` (`CWE-89`)
- **Cross-Site Scripting (XSS)** — e.g., `<script>alert(1)</script>` (`CWE-79`)
- **Path Traversal / LFI** — e.g., `../../../../etc/passwd` (`CWE-22`)
- **Server-Side Request Forgery (SSRF)** — e.g., targeting internal `/metadata` (`CWE-918`)

### Architecture (4-Container Core Stack)

```mermaid
flowchart LR
    Client["Client / curl / demo_waf.py"] -->|"HTTP :8080 (Protected)"| WAF["waf-gateway (Nginx + ModSecurity v3 + OWASP CRS v4)"]
    Client -.->|"HTTP :8001 (Direct Baseline)"| App["vulnerable-app (Express Demo Target)"]
    WAF -->|"Reverse Proxy (frontend-net)"| App
    App -->|"SQL Queries (backend-net)"| DB["app-db (PostgreSQL 16)"]
    App -->|"SSRF Target (backend-net)"| Mock["mock-internal (Private HTTP Mock)"]
    WAF -->|"Serial JSON Audit Log"| Log["waf_audit_logs (/var/log/modsec/audit.log)"]
```

- **`waf-gateway`**: Nginx reverse proxy with `libmodsecurity3` and OWASP CRS v4 (`:8080`), plus custom JSON parser rule `1000005` and SSRF rule `1000001`.
- **`vulnerable-app`**: Node.js 20 / Express demo application exposing `/login` (SQLi), `/search` (XSS), `/file` (Path Traversal), and `/fetch` (SSRF). Also bound to `127.0.0.1:8001` for direct un-protected baseline comparison.
- **`app-db`**: PostgreSQL 16 seeded with deterministic Fixture `F1` (`users`, `articles`, `sessions`).
- **`mock-internal`**: Private internal HTTP target serving `/metadata` (sensitive) and `/public/avatar.png` (allowed).

### How ModSecurity v3 + OWASP CRS v4 Decide to Block

1. **Paranoia Level (`CRS_PARANOIA_LEVEL`, default `1`)**: Controls rule strictness (`1` = lowest false positives, `4` = strictest inspection).
2. **Anomaly Scoring (`CRS_INBOUND_ANOMALY_THRESHOLD`, default `5`)**: Each matching rule adds severity points (`CRITICAL = +5`, `ERROR = +4`, `WARNING = +3`, `NOTICE = +2`). When total inbound score reaches `>= 5`, CRS evaluation rule `949110` triggers.
3. **Operating Modes (`WAF_RULE_ENGINE`)**:
   - **`DetectionOnly`**: Inspects traffic and writes matches to `/var/log/modsec/audit.log` without blocking (requests still return the backend response).
   - **`On` (Blocking)**: Interrupts requests whose anomaly score meets the threshold and returns `HTTP 403`.
4. **False-Positive Tuning (`WAF_PROFILE`)**:
   - **`c0_baseline`**: Standard OWASP CRS rules with no exclusions.
   - **`c1_tuned`**: Applies surgical exclusions ([exclusions_c1.conf](gateway/modsec/rules/exclusions_c1.conf), rule `1000100`) removing only rules `942140`, `942230`, and `941390` on `/search` parameter `q`.

---

## 2. Installing ModSecurity

### Prerequisites
- **Docker + Docker Compose v2** running locally (no need to install Nginx, ModSecurity, Node.js, or PostgreSQL on the host). The first `make up` requires internet to pull/build images; all subsequent runs and `make present` work completely **offline**.
- **Python 3.10+** with `requests` (`pip install -e .` or `pip install requests`) for `make demo`, `make present`, and `make reset` (optional: `pip install -e ".[dev]"` for `make test` and `ruff`).
- **`make`** (pre-installed on Linux/WSL/macOS; on Windows without `make`, the underlying `docker compose` / `python3` commands work directly).

### Option A: Docker Compose Quickstart (Recommended for Live Demos)

```bash
make up                # Generates .env secrets and launches all 4 containers
make status            # Verify all 4 containers report healthy
make mode-detection    # Run ModSecurity in DetectionOnly mode
make mode-blocking     # Run ModSecurity in Blocking (On) mode
make profile-c0        # Standard CRS rules (no exclusions)
make profile-c1        # Surgical false-positive exclusions on /search?q=
make demo              # Run smoke_cases.json against :8080 and correlate audit.log
make present           # Interactive 4-act live presentation demo (works offline once built)
make audit-log         # Inspect last 20 parsed ModSecurity JSON audit events
```

Other useful commands:
```bash
make reset             # Reset demo DB fixture (POST 127.0.0.1:8001/health/reset)
make logs              # Stream container logs
make test              # Run pytest unit & smoke corpus validation tests
make down              # Stop containers (preserve volumes)
make clean             # Stop and remove containers, networks, and volumes
```

### Option B: Native Linux / Ubuntu Installation

For step-by-step bare-metal installation of `libmodsecurity3`, the `ModSecurity-nginx` dynamic module, and OWASP CRS v4 on Ubuntu/Debian, see [docs/MODSECURITY_INSTALL.md](docs/MODSECURITY_INSTALL.md).

---

## 3. Hands-On Live Demo Walkthrough

### Live Presentation Mode (`make present`)

Once `make up` has built and cached the 4 Docker images locally, the entire demo runs **100% offline** (no Wi-Fi required during your presentation):

```bash
make present                                   # Interactive 4-act demo (pauses between acts)
python3 scripts/present_demo.py --no-pause     # Non-interactive full rehearsal
python3 scripts/present_demo.py --step 4       # Jump directly to Act 1-4 during Q&A
```

The 4 acts demonstrate:
1. **Direct Baseline (`:8001`)** — all 4 attacks exploit the Express app with no WAF.
2. **`DetectionOnly` (`:8080`, `c0_baseline`)** — attacks return `200`, ModSecurity logs scores and rule IDs.
3. **`Blocking` (`:8080`, `c0_baseline`)** — attacks return `403`, normal traffic returns `200`, and 2 edge queries trigger false positives.
4. **Tuned `c1_tuned` (`:8080`)** — surgical rule `1000100` allows the 2 edge queries (`200`) while keeping XSS and SQLi blocked (`403`).

### Manual `curl` Commands: Direct Baseline (`:8001`) vs. ModSecurity Blocking (`:8080`)

Start the stack in Blocking mode:
```bash
make up
make mode-blocking
```

1. **SQL Injection (`POST /login`)**
   ```bash
   # Unprotected direct baseline (succeeds with 200 and issues a session token):
   curl -i -X POST http://127.0.0.1:8001/login \
     -H "Content-Type: application/json" \
     -d '{"username":"admin'\''--","password":"x"}'

   # Protected by ModSecurity (blocked with 403 by CRS rule 942100 + 949110):
   curl -i -X POST http://127.0.0.1:8080/login \
     -H "Content-Type: application/json" \
     -d '{"username":"admin'\''--","password":"x"}'
   ```

2. **Reflected XSS (`GET /search`)**
   ```bash
   # Blocked with 403 by CRS 941xxx rules:
   curl -i "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

   # Benign search returns 200:
   curl -i "http://127.0.0.1:8080/search?q=modsecurity+overview"
   ```

3. **Path Traversal (`GET /file`)**
   ```bash
   # Blocked with 403 by CRS 930xxx rules:
   curl -i "http://127.0.0.1:8080/file?filename=../../../../etc/passwd"

   # Legitimate PDF download returns 200:
   curl -I "http://127.0.0.1:8080/file?filename=report_2023.pdf"
   ```

4. **SSRF (`POST /fetch`) — Custom ModSecurity Rule `1000001`**
   ```bash
   # Blocked with 403 by custom rule 1000001:
   curl -i -X POST http://127.0.0.1:8080/fetch \
     -H "Content-Type: application/json" \
     -d '{"url":"http://mock-internal:8080/metadata"}'

   # Permitted internal public asset returns 200:
   curl -i -X POST http://127.0.0.1:8080/fetch \
     -H "Content-Type: application/json" \
     -d '{"url":"http://mock-internal:8080/public/avatar.png"}'
   ```

5. **False-Positive Tuning (`c0_baseline` vs `c1_tuned`)**
   ```bash
   make profile-c0
   curl -i "http://127.0.0.1:8080/search?q=how+to+use+northwind+database+or+tempdb"   # 403 (FP)
   curl -i "http://127.0.0.1:8080/search?q=algorithm+if+(a+<+b+&&+b+>+c)"             # 403 (FP)

   make profile-c1
   curl -i "http://127.0.0.1:8080/search?q=how+to+use+northwind+database+or+tempdb"   # 200 (allowed)
   curl -i "http://127.0.0.1:8080/search?q=algorithm+if+(a+<+b+&&+b+>+c)"             # 200 (allowed)
   ```

6. **Automated Smoke Corpus Run & Audit Log Correlation**
   ```bash
   make demo
   make audit-log
   ```

---

## 4. Repository Structure

```text
.
├── app/                     # Node.js 20 / Express vulnerable demo target + SQL schema/seed
├── corpus/smoke_cases.json  # 17 curated SQLi, XSS, Path Traversal, SSRF, and FP edge cases
├── docs/
│   └── MODSECURITY_INSTALL.md  # Native Ubuntu/Debian ModSecurity v3 + Nginx + CRS v4 guide
├── gateway/                 # Nginx + ModSecurity v3 Dockerfile, templates, custom & C1 rules
├── mock-internal/           # Private HTTP mock service for isolated SSRF demo
├── scripts/
│   ├── audit_parser.py      # Stdlib parser for ModSecurity serial JSON audit logs
│   ├── demo_waf.py          # Smoke corpus runner with X-Request-ID audit correlation
│   ├── env_loader.py        # Minimal .env loader
│   ├── init_lab.py          # Safe .env secret generator
│   └── reset_fixture.py     # Explicit Fixture F1 reset helper
├── tests/                   # Unit tests for audit_parser.py and smoke_cases.json
├── docker-compose.yml       # 4-container core stack
├── Makefile                 # Single-command lab & demo automation
└── pyproject.toml           # Minimal Python config (requests, pytest, ruff)
```
