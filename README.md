# WAFBench: A Reproducible Evaluation Framework for Web Application Firewalls

> **A Lightweight Module for Web Application Firewall (WAF) Testing of OWASP Vulnerabilities**  
> *Auditable, repeatable, and ground-truth empirical evaluation of Nginx 1.26, ModSecurity v3, and OWASP Core Rule Set v4.0.0.*

![WAFBench Laboratory Architecture and Telemetry Pipeline](screenshots/wafbench_architecture.png)

---

## Overview & Core Methodology

A Web Application Firewall (WAF) inspects HTTP traffic to detect or intercept attacks. However, an HTTP `403` status code or rule match alone cannot prove mitigation—the denial may originate from the application, or backend harm may already have occurred. **WAFBench** eliminates this *"HTTP 403 Fallacy"* through:

1. **Three-Tier Correlated Evidence (`X-Request-ID` / UUIDv4)**:
   - **Tier 1 (Client HTTP Capture):** Status code, round-trip latency, and `request_sha256`.
   - **Tier 2 (WAF Telemetry):** ModSecurity v3 serial JSON audit log (`matched_rule_ids`, `root_rule_id`, `inbound_score`, `disruptive_action`, `waf_matched_variable`, `waf_payload_snippet`).
   - **Tier 3 (Application & Mock Oracles):** Independent PostgreSQL `sessions` inspection (`POST /login` SQLi), unescaped HTML reflection (`GET /search` XSS), container-local `/etc/passwd` disclosure (`GET /file` Path Traversal), and private mock access logs (`POST /fetch` SSRF).
2. **Three-State Differential Evaluation**:
   - **State 1 — `Direct-to-App (:8001)`:** Loopback-only bypass confirming the vulnerability genuinely triggers backend harm (**Baseline Gate**).
   - **State 2 — `DetectionOnly (:8080)`:** Measures Detection Rate (`DR`) and `FPR_D` (`SecRuleEngine DetectionOnly`, PL1, Inbound Threshold `5`).
   - **State 3 — `Blocking (:8080)`:** Measures attributable Blocking Rate (`BR`), `FPR_B`, and Holdout `RPR` (`SecRuleEngine On`), classifying failed preconditions as `Invalid (E_*)` and unattributed/conflicting runs as `Inconclusive (I_*)`.

---

## Architectural Layout

- **`gateway/`**: Nginx + ModSecurity v3 + OWASP CRS v4.0.0 reverse proxy (`:8080`), JSON body parser (`id:1000005`), custom SSRF rule (`id:1000001`), and surgical C1 exclusions ([exclusions_c1.conf](gateway/modsec/rules/exclusions_c1.conf)).
- **`app/`**: Node.js 20 / Express vulnerable target (`127.0.0.1:8001`) with deterministic Fixture `F1` (`users`, `articles`, `sessions`) and sub-5-second `POST /health/reset` (forbidden on `:8080`).
- **`mock-internal/`**: Private mock HTTP target (`:8080` internal) serving sensitive `/metadata` and permitted `/public/*` assets for SSRF isolation.
- **`corpus/`**: **232 validated test cases** (`104 malicious`, `104 benign`, `24 edge`; `223 main + 9 holdout`) with generator, validator, and statistics scripts.
- **`telemetry/`**: Durable byte-offset audit ingestion worker (`worker.py`), ECS-lite parser (`log_parser.py`), 3-tier correlation engine (`correlation.py`), and PostgreSQL schema (`schema.sql`).
- **`runner/`**: Automated 3-state replay driver (`test.py`), family-specific oracles (`oracle/`), Wilson 95% CI + latency percentile + Comparable Benchmark reporter (`report.py`), and Event-DB sync (`sync.py`).
- **`dashboard/` & `tui/` (`cli.py` / `./wafbench`)**: Dual-interface Stage 5 SOC analytics: full-screen Posting-style Textual TUI (`./wafbench --tui`), concurrent attack burst simulator (`./wafbench burst`), and Streamlit Web Dashboard (`:8501`) with dynamic cumulative curves (`DR(t)`, `BR(t)`, `FPR(t)`), 4-family breakdown, and quick `FP`/`FN` triage.

---

## Measured Empirical Benchmark Results (232 Cases, C0 vs. C1)

Full experimental results are documented in [EMPIRICAL_BENCHMARK_REPORT.md](EMPIRICAL_BENCHMARK_REPORT.md) (executed live against ModSecurity v3.0.16 + OWASP CRS v4.0.0 + Express + PostgreSQL + Mock).

| Configuration | Attempted / Valid | `DR` (CI95) | `BR` (CI95) | `FPR_D` | `FPR_B` | Holdout `RPR` | Latency `p50` (Direct / Block) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Baseline C0** (`run_baseline_c0_232`) | `2,088` (`1,392` WAF valid, `0` invalid/inconcl) | **96.15%** (`300/312`) | **96.15%** (`300/312`) | **1.56%** (`6/384`) | **1.56%** (`6/384`) | **100.0%** (`54/54`) | `1.50 ms` / `2.51 ms` |
| **Tuned C1** (`run_tuned_c1_232`) | `2,088` (`1,392` WAF valid, `0` invalid/inconcl) | **96.15%** (`300/312`) | **96.15%** (`300/312`) | **0.00%** (`0/384`) | **0.00%** (`0/384`) | **100.0%** (`54/54`) | `1.38 ms` / `2.44 ms` |
| **`N=10` Scaling** (`run_scaling_n10_35`) | `1,050` txns (`35` cases x `10` reps in **27.09s**) | **91.67%** (`110/120`) | **91.67%** (`110/120`) | **8.70%** (`20/230`) | **8.70%** (`20/230`) | **100.0%** (`80/80`) | `1.29 ms` / `2.53 ms` |

---

## Quick-Start Deployment & Usage

### 1. Docker Compose Laboratory (7 Containers)
```bash
cp .env.example .env
make up                # Launch all 7 containers
make status            # Verify healthchecks
make mode-detection    # Switch WAF to DetectionOnly
make mode-blocking     # Switch WAF to Blocking (On)
make reset             # Fast Fixture F1 reset (<= 5s)
```
- **WAF Ingress:** `http://localhost:8080` (`app.wafbench.local`)
- **Direct Baseline (Loopback):** `http://127.0.0.1:8001`
- **Streamlit Analytics Dashboard:** `http://localhost:8501` (`dashboard.wafbench.local`)

### 2. Corpus Validation & Automated 3-State Runner
```bash
python3 corpus/script/validator.py
python3 corpus/script/stats.py
python3 runner/test.py --profile c0_baseline --reps 3 --output-prefix c0_baseline_232
python3 runner/test.py --profile c1_tuned --reps 3 --output-prefix c1_tuned_232
python3 runner/report.py --from-csv runner/results/c0_baseline_232.csv --out-dir runner/results/c0_report
```

### 3. Interactive TUI, Concurrent Burst & Offline Unit Verification
```bash
./wafbench                      # Launch Posting-style Textual TUI
./wafbench burst -c 10 -n 50    # Concurrent attack burst simulator
./wafbench --tui --test-run     # Headless TUI verification
python3 telemetry/log_parser.py
python3 telemetry/correlation.py
pytest tests/test_tui_quality.py
```
