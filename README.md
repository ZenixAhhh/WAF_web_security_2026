# WAFBench: A Reproducible Evaluation Framework for Web Application Firewalls

> **Local laboratory only.** The Docker image is pinned by digest. The verified runtime has Nginx 1.30.9, ModSecurity 3.0.18 and OWASP CRS 4.31.0. Section 5 describes an earlier environment.
>
> **Evidence policy.** A 403 response requires an explicit disruptive audit action, matching engine and response code, detection and an observed backend outcome. A confirmed deny with backend impact is stored as FN_B_STAR and counted in the aggregate FN_B total. Unknown or inconsistent evidence is excluded. Disagreeing repetitions are quarantined as I_UNSTABLE pending a separate run. The dashboard shows the latest batch and separates health observations from benchmark records. Sample mode requires explicit WAFBENCH_DEMO=1.

![WAFBench Laboratory Architecture and Telemetry Pipeline](screenshots/wafbench_architecture.png)

---

## 1. Overview & Core Methodology

A Web Application Firewall (WAF) inspects HTTP traffic to detect or intercept attacks. Relying solely on an HTTP `403` status code or a rule match cannot prove mitigation — the denial may originate from the application itself, or backend harm may already have occurred. **WAFBench** eliminates this *"HTTP 403 Fallacy"* through:

1. **Three-Tier Correlated Evidence (`X-Request-ID` / UUIDv4)**:
   - **Tier 1 (Client HTTP Capture):** Status code, round-trip latency, and `request_sha256`.
   - **Tier 2 (WAF Telemetry):** ModSecurity v3 serial JSON audit log ingested into `event-db` by `telemetry/worker.py` (`matched_rule_ids`, `root_rule_id`, `inbound_score`, `disruptive_action`, `waf_matched_variable`, `waf_payload_snippet`).
   - **Tier 3 (Application & Mock Oracles):** Independent PostgreSQL `sessions` inspection (`POST /login` SQLi), unescaped HTML reflection (`GET /search` XSS), container-local `/etc/passwd` disclosure (`GET /file` Path Traversal), and private mock access logs (`POST /fetch` SSRF).
2. **Three-State Differential Evaluation**:
   - **State 1 — `Direct-to-App (127.0.0.1:8001)`:** Loopback-only bypass confirming that each malicious probe genuinely triggers backend harm (**Baseline Gate**).
   - **State 2 — `DetectionOnly (:8080)`:** Measures Detection Rate (`DR`) and `FPR_D` (`SecRuleEngine DetectionOnly`, PL1, Inbound Threshold `5`).
   - **State 3 — `Blocking (:8080)`:** Measures attributable Blocking Rate (`BR`), `FPR_B`, and Holdout `RPR` (`SecRuleEngine On`), classifying failed preconditions as `Invalid (E_*)` and unattributed/conflicting runs as `Inconclusive (I_*)`.

---

## 2. Container Topology, Ports & Network Isolation

WAFBench runs **7 isolated microservices** across three Docker networks (`frontend-net`, internal `backend-net`, and `logging-net`):

| Container | Service | Technology | Networks | Host Port | Security & Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wb-gateway` | `waf-gateway` | `owasp/modsecurity-crs:nginx-alpine` | `frontend-net`, `logging-net` | `127.0.0.1:8080 -> 80` | Immutable reverse proxy; renders `main.conf`/`crs.conf` & C0/C1 exclusions from env at startup; blocks `POST /health/reset`. |
| `wb-app` | `vulnerable-app` | `node:20-alpine` (Express) | `frontend-net`, `backend-net` | `127.0.0.1:8001 -> 3000` | Non-root (`node`), `read_only: true`, `no-new-privileges`, `maxRedirects: 0`, egress sandbox; hosts `/login`, `/search`, `/file`, `/fetch`. |
| `wb-app-db` | `app-db` | `postgres:16-alpine` | `backend-net` (internal) | None | Stores Fixture `F1` (`users`, `articles`, `sessions`); isolated from host and gateway. |
| `wb-mock` | `mock-internal` | `node:20-alpine` (Express) | `backend-net` (internal) | None | Non-root (`node`), `read_only: true`; bounded ring-buffer SSRF oracle (`/metadata`, `/public/*` via `endpoints.json`). |
| `wb-telemetry` | `telemetry-worker` | `python:3.11-slim` | `logging-net` | None | Single-source-of-truth daemon tailing `/var/log/modsec/audit.log` and `/var/log/app/access.log` into `event-db`. |
| `wb-event-db` | `event-db` | `postgres:16-alpine` | `logging-net` | `127.0.0.1:5432 -> 5432` | Normalized 3-tier telemetry (`normalized_events`, `waf_audit_events`, `app_access_events`, `evaluation_metrics`). |
| `wb-dashboard` | `dashboard` | `python:3.11-slim` (Streamlit) | `logging-net` | `127.0.0.1:8501 -> 8501` | Analytics UI (`Overview`, `Case Explorer`, `Evidence Viewer`, `Live Demo` querying real ModSecurity telemetry). |

### Custom ModSecurity Rule ID Registry
* **`1000005`** (`gateway/modsec/main.conf.template`): Enables `ctl:requestBodyProcessor=JSON` for `application/json` payloads.
* **`1000001`** (`gateway/modsec/rules/custom.conf`): SSRF protection on `POST /fetch` targeting internal metadata (`+5` to `tx.inbound_anomaly_score_pl1`).
* **`1000100`** (`gateway/modsec/rules/exclusions_c1.conf`): C1 surgical exclusions (`942140`, `942230`, `941390` scoped strictly to `ARGS:q` on `/search`).

---

## 3. Repository Layout

```text
WAF_USTH/
├── pyproject.toml              # Unified Python dependencies, ruff/pytest config & wafbench script
├── docker-compose.yml          # 7-container isolated lab stack
├── Makefile                    # Declarative infrastructure & WAF mode/profile targets
├── .env.example                # Documented environment template
├── wafbench / cli.py           # Executable CLI & Textual TUI entrypoints
├── cli/                        # Modular CLI package (config, formatters, menu, commands/)
├── gateway/                    # Nginx + ModSecurity v3 + CRS v4.31.0 templates & C0/C1 rules
├── app/                        # Hardened non-root Node.js 20 vulnerable target app
├── mock-internal/              # Bounded-log SSRF mock target configured via endpoints.json
├── corpus/                     # 232 validated test cases (malicious/, benign/, edge/, holdout/)
├── telemetry/                  # Log parser, correlation engine, DB schema & ingestion daemon
├── runner/                     # 3-state replay driver, app oracles, Wilson CI reporter & DB sync
├── dashboard/                  # Streamlit web analytics UI & Live Demo sandbox
├── tui/                        # Posting-style full-screen Textual terminal console
├── dev/                        # Offline mock gateway utility for local UI development
├── tests/                      # Automated pytest suite (parser, correlation, oracles, TUI)
└── .github/workflows/ci.yml    # GitHub Actions CI pipeline
```

---

## 4. Quick-Start Deployment & Usage

### Prerequisites
- Docker Engine & Docker Compose v2 (`docker compose`)
- Python `>= 3.10` (`pip install -e ".[all,dev]"`) and GNU Make

### 1. Configure & Launch the Laboratory
```bash
python3 scripts/init_lab.py  # creates private secrets on first use and preserves existing DB settings
make up                # Build and start all 7 containers
make status            # Verify container healthchecks
python3 scripts/verify_lab.py  # read-only GET /health + event-db correlation, default DetectionOnly
```
- **WAF Ingress:** `http://localhost:8080` (`app.wafbench.local`)
- **Direct Baseline (Loopback):** `http://127.0.0.1:8001`
- **Streamlit Analytics Dashboard:** `http://localhost:8501`

For WSL2, keep the checkout on the Linux filesystem. Use a Linux Docker daemon with Compose v2 and free TCP ports 8001, 8080, 8501 and 5432. The host runner needs Docker access for container operations. To manage containers without adding a user to the docker group, use make COMPOSE="sudo docker compose" up or sudo docker compose ps. Keep Python processes unprivileged. The status view reports UNKNOWN when access is missing and never resets the fixture. Without socket access run the initializer as the repository owner and use sudo docker compose up -d --build --wait --wait-timeout 120 for the stack. The read-only health check works as an ordinary user with psycopg2 and requests. To check an already running Blocking gateway, pass --engine Enabled. The output under runner/results/verification contains JSONL evidence and SHA-256 checksums. Each check uses a unique directory. It never writes to normalized_events.

Use docker compose stop to pause the stack. Keep database volumes and audit logs private. Monitor disk usage because audit logging covers clean requests too. A fresh database gets generated passwords. An existing volume retains its original database credentials. On this lab the dashboard reads PostgreSQL over Docker DNS and the host reads the loopback port. Backend services have no published ports. No cross-platform certification has been performed.

### 2. Declarative WAF Mode & Profile Switching
Mode and profile switches recreate `waf-gateway` declaratively from environment variables (never mutating files inside a running container):
```bash
make mode-detection    # Recreate gateway with WAF_RULE_ENGINE=DetectionOnly
make mode-blocking     # Recreate gateway with WAF_RULE_ENGINE=On
make profile-c0        # Activate C0 Baseline (CRS 4.31.0 PL1 and local rules)
make profile-c1        # Activate C1 Tuned (surgical exclusions_c1.conf)
```

### 3. Corpus Validation & Automated 3-State Benchmark (C0 vs. C1)
```bash
python3 corpus/script/validator.py
python3 corpus/script/stats.py
python3 runner/test.py --profile c0_baseline --reps 3
python3 runner/test.py --profile c1_tuned --reps 3
python3 runner/report.py --from-db --out-dir runner/results/db_report
```

### 4. Interactive TUI, CLI Subcommands & Automated Tests
```bash
./wafbench                      # Launch Posting-style Textual TUI
./wafbench --menu               # Launch classic numbered terminal menu
./wafbench status               # Pre-flight container & fixture check
./wafbench burst -c 10 -n 50    # Concurrent attack burst simulator
./wafbench --tui --test-run     # Headless Textual TUI verification
pytest -v                       # Run full unit & integration test suite
```

---

## 5. Historical measurements, December 13, 2026

The two 232-case CSV files reference commit 2a09518. Their totals can be recounted. Missing explicit deny fields and audit references prevent independent verification under the current policy. These values are unverified historical results. Do not use them as a benchmark of this build.

Reported by the original team against `libmodsecurity3` v3.0.16 + OWASP CRS v4.0.0 (`2,088` transactions per 3-state run, `1,392` WAF runs):

| Configuration | Valid / Attempted | `DR` (counts) | `BR` (counts) | `FPR_D` | `FPR_B` | Holdout `RPR` | Latency `p50` (Direct / Block) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Baseline C0** (`run_baseline_c0_232`) | `1,392 / 1,392` (`0` invalid/inconcl) | **96.15%** (`300/312`) | **96.15%** (`300/312`) | **1.56%** (`6/384`) | **1.56%** (`6/384`) | **100.0%** (`54/54`) | `1.50 ms` / `2.51 ms` |
| **Tuned C1** (`run_tuned_c1_232`) | `1,392 / 1,392` (`0` invalid/inconcl) | **96.15%** (`300/312`) | **96.15%** (`300/312`) | **0.00%** (`0/384`) | **0.00%** (`0/384`) | **100.0%** (`54/54`) | `1.38 ms` / `2.44 ms` |
| **`N=10` Scaling** (`run_scaling_n10_35`) | `700 / 700` WAF (`1,050` total in **27.09s**) | **91.67%** (`110/120`) | **91.67%** (`110/120`) | **8.70%** (`20/230`) | **8.70%** (`20/230`) | **100.0%** (`80/80`) | `1.29 ms` / `2.53 ms` |

## 6. Website observations from authorized captures

Use site-report offline on a sanitized HAR or a JSONL export. It performs no network calls to the target. Keep captures outside the repository and remove cookies, tokens, query strings and response bodies before sharing. Never place original captures in version control. The example below refers to the local test host.

    ./wafbench site-report --host localhost --environment lab --har capture.har
    ./wafbench site-report --host localhost --environment lab --edge access.jsonl --waf audit.jsonl --app app.jsonl

The host filter matches a single hostname. Declare lab, staging or production based on capture provenance. Use --client-timing for JSONL measured by a client. Use separate files for each deployment, policy version and collection window. Keep the corresponding signed or independently archived source files.

- Edge JSONL requires host, timestamp (ISO 8601 with timezone) and integer status. Optional elapsed_ms must be measured in milliseconds. Use correlation_id as the shared UUIDv4. Native proxy logs may use seconds and require conversion.
- HAR uses request URL host, startedDateTime, response status, time and X-Request-ID where available. Each resource is one observation. A page load may include many resources. Cached responses can have no matching gateway events.
- Optional WAF input accepts ModSecurity JSON transactions one per line or normalized correlation_id, waf_http_code, waf_engine_mode and disruptive_action. Optional application input uses correlation_id and status. IDs must be generated by trusted infrastructure and shared across the logs. Missing or duplicate IDs cannot be joined reliably.
- Output is stored under runner/results/sites in a fresh folder with report.md, evidence.json and SHA256SUMS. Record numbers count nonblank input records. Input hashes identify the files processed. Counts, latency and audit actions describe the captured sample. No attack or legitimate labels are inferred. Do not present receipt, HTTP 403 frequency or audit deny frequency as prevention efficacy. Report DR, BR, FPR and RPR separately only when validated data supports them.
