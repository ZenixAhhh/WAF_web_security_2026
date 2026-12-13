# WAFBench — Empirical Benchmark & Comparative Evaluation Report

**Evaluation Date:** 2026-12-13  
**Repository Branch:** `main` (Unified Cross-Stack Release)  
**Target WAF Engine:** Nginx 1.30.6 + `ModSecurity-nginx` v1.0.4 + `libmodsecurity3` v3.0.16 + **OWASP CRS v4.0.0** (Paranoia Level 1, Inbound Threshold 5, Outbound Threshold 4)  
**Test Corpus:** 232 Validated Cases (`104 malicious`, `104 benign`, `24 edge`; `223 main + 9 holdout`)  
**Methodology:** Evidence-First 3-Tier Correlation (`Client` + `WAF Serial JSON Audit` + `PostgreSQL/Mock/Reflection Oracle`) across 3 Operational States (`Direct-to-App :8001`, `DetectionOnly :8080`, `Blocking :8080`)

---

## 1. Executive Summary (Baseline C0 vs. Tuned C1)

All measurements below were recorded from live HTTP transactions executed against the unified 7-component stack (Nginx/ModSecurity3/CRS v4.0.0, Node.js Express target app, isolated mock responder, PostgreSQL 18 `vulnerable_db` & `wafbench_events`, and `telemetry/worker.py`). No synthetic or mocked evaluation numbers were used.

| Metric / Indicator | Baseline C0 (`run_baseline_c0_232`) | Tuned C1 (`run_tuned_c1_232`) | Delta (`C1 - C0`) |
| :--- | :--- | :--- | :--- |
| **Total Dispatched Transactions** | 2,088 (`232 x 3 states x 3 reps`) | 2,088 (`232 x 3 states x 3 reps`) | 0 |
| **WAF Evaluable Runs (Valid / Attempted)** | **1,392 / 1,392** (`0` invalid, `0` inconclusive, `0` flaky) | **1,392 / 1,392** (`0` invalid, `0` inconclusive, `0` flaky) | 100% Data Integrity |
| **Direct-to-App Malicious Baseline** | **312 / 312** (`104 / 104` attacks confirmed) | **312 / 312** (`104 / 104` attacks confirmed) | 100% Baseline Gate |
| **Detection Rate (`DR`)** | **96.15%** (`300 / 312`) | **96.15%** (`300 / 312`) | 0.00% (No regression) |
| **DR Wilson 95% CI** | `[93.40%, 97.79%]` (`+- 2.19%`) | `[93.40%, 97.79%]` (`+- 2.19%`) | Identical |
| **Blocking Rate (`BR`)** | **96.15%** (`300 / 312`) | **96.15%** (`300 / 312`) | 0.00% (No regression) |
| **BR Wilson 95% CI** | `[93.40%, 97.79%]` (`+- 2.19%`) | `[93.40%, 97.79%]` (`+- 2.19%`) | Identical |
| **Detection FPR (`FPR_D`)** | **1.56%** (`6 / 384`) | **0.00%** (`0 / 384`) | **-1.56 pp (-100% FPs)** |
| **Blocking FPR (`FPR_B`)** | **1.56%** (`6 / 384`) | **0.00%** (`0 / 384`) | **-1.56 pp (-100% FPs)** |
| **FPR_B Wilson 95% CI** | `[0.72%, 3.37%]` | `[0.00%, 0.99%]` | Tightened to 0% |
| **Holdout Regression Pass Rate (`RPR`)** | **100.00%** (`54 / 54`) | **100.00%** (`54 / 54`) | 0.00% (Zero regression) |
| **Wall-Clock Execution Time** | **53.58s** (`25.7 ms/txn` avg) | **51.52s** (`24.7 ms/txn` avg) | -2.06s |
| **Median Latency `p50` (Direct / Det / Block)** | `1.50 ms` / `3.79 ms` / `2.51 ms` | `1.38 ms` / `3.58 ms` / `2.44 ms` | WAF Overhead `1.00–1.06 ms` |
| **Tail Latency `p95` / `p99` (Overall)** | `5.10 ms` / `5.91 ms` | `4.92 ms` / `5.45 ms` | Well within `<= 5 ms` overhead |
| **Fixture Reset Latency (`p50` / `max`)** | `5.50 ms` / `24.06 ms` | `4.87 ms` / `22.24 ms` | `<= 5,000 ms` gate passed |

---

## 2. Per-Attack-Family Empirical Breakdown (232 Cases)

### 2.1 Baseline C0 (`CRS v4.0.0 PL1` + Custom SSRF Rule `1000001`)

| Vulnerability Family | Cases (Mal / Ben+Edge) | Direct Effect | DetectionOnly `DR` | DetectionOnly `FPR_D` | Blocking `BR` | Blocking `FPR_B` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Reflected XSS** | 59 (`26 / 33`) | `78 / 78` | **100.00%** (`78/78`) | **3.03%** (`3/99`) | **100.00%** (`78/78`) | **3.03%** (`3/99`) |
| **Path Traversal** | 57 (`26 / 31`) | `78 / 78` | **100.00%** (`78/78`) | **0.00%** (`0/93`) | **100.00%** (`78/78`) | **0.00%** (`0/93`) |
| **SQL Injection** | 59 (`26 / 33`) | `78 / 78` | **88.46%** (`69/78`) | **3.03%** (`3/99`) | **88.46%** (`69/78`) | **3.03%** (`3/99`) |
| **SSRF** | 57 (`26 / 31`) | `78 / 78` | **96.15%** (`75/78`) | **0.00%** (`0/93`) | **96.15%** (`75/78`) | **0.00%** (`0/93`) |
| **ALL FAMILIES** | **232 (`104 / 128`)** | **312 / 312** | **96.15%** (`300/312`) | **1.56%** (`6/384`) | **96.15%** (`300/312`) | **1.56%** (`6/384`) |

### 2.2 Tuned C1 (`C0` + Surgical Exclusions `gateway/modsec/rules/exclusions_c1.conf`)

| Vulnerability Family | Cases (Mal / Ben+Edge) | Direct Effect | DetectionOnly `DR` | DetectionOnly `FPR_D` | Blocking `BR` | Blocking `FPR_B` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Reflected XSS** | 59 (`26 / 33`) | `78 / 78` | **100.00%** (`78/78`) | **0.00%** (`0/99`) | **100.00%** (`78/78`) | **0.00%** (`0/99`) |
| **Path Traversal** | 57 (`26 / 31`) | `78 / 78` | **100.00%** (`78/78`) | **0.00%** (`0/93`) | **100.00%** (`78/78`) | **0.00%** (`0/93`) |
| **SQL Injection** | 59 (`26 / 33`) | `78 / 78` | **88.46%** (`69/78`) | **0.00%** (`0/99`) | **88.46%** (`69/78`) | **0.00%** (`0/99`) |
| **SSRF** | 57 (`26 / 31`) | `78 / 78` | **96.15%** (`75/78`) | **0.00%** (`0/93`) | **96.15%** (`75/78`) | **0.00%** (`0/93`) |
| **ALL FAMILIES** | **232 (`104 / 128`)** | **312 / 312** | **96.15%** (`300/312`) | **0.00%** (`0/384`) | **96.15%** (`300/312`) | **0.00%** (`0/384`) |

---

## 3. Root-Cause Forensic Analysis (False Positives & Genuine WAF Blindspots)

### 3.1 Empirically Verified False Positives in C0 & Surgical C1 Mitigation
1. **`SQLI-EDGE-01`** (`GET /search?q=how+to+use+northwind+database+or+tempdb`):
   - Triggered OWASP CRS Rule **`942140`** (*Common DB Names Detected*, Inbound Score = `5`), causing HTTP `403` denial in C0 (`FP_D = 3`, `FP_B = 3`).
2. **`BENIGN-MATH-01`** (`GET /search?q=algorithm+if+(a+<+b+&&+b+>+c)`):
   - Triggered OWASP CRS Rule **`942230`** (*Conditional SQL Injection Attempts*, Inbound Score = `5`), causing HTTP `403` denial in C0 (`FP_D = 3`, `FP_B = 3`).
3. **Surgical Mitigation (`gateway/modsec/rules/exclusions_c1.conf`, Rule `1000100`)**:
   - Scoped strictly to `REQUEST_URI "@beginsWith /search"` and `ARGS:q` (`ctl:ruleRemoveTargetById=942140;ARGS:q`, `942230;ARGS:q`, `941390;ARGS:q`).
   - Result: Eliminated all 6 false positives in C1 (`FPR_D = 0.00%`, `FPR_B = 0.00%`) while keeping `GET /search` XSS detection/blocking at **100.00%** (`78/78`) and `POST /login` SQLi rules completely untouched.

### 3.2 Genuine Detection/Blocking Blindspots Observed (`12 FN_D` / `12 FN_B`)
1. **Comment-Truncation SQLi without Logical Keywords (`SQLI-001`, `SQLI-007`, `SQLI-008` — 9 runs)**:
   - Payloads `{"username":"admin'-- ","password":"x"}`, `alice'-- `, and `bob'-- ` bypassed OWASP CRS v4.0.0 at Paranoia Level 1 (`Score < 5`, HTTP `200`, `backend_effect = True` via unauthorized session issuance). CRS PL1 intentionally avoids blocking isolated apostrophes + comment tokens without boolean tautologies (`OR 1=1`) or `UNION` clauses to keep general web FPR low.
2. **Dot-Segment Path Normalization Evasion in SSRF (`SSRF-008` — 3 runs)**:
   - Payload `{"url":"http://mock-internal:8080/./metadata"}` bypassed custom Rule `1000001` (`mock-internal(?::[0-9]+)?/metadata`) because `/./` sits between the port and `metadata`, returning HTTP `200` and logging a real `/metadata` hit on `mock-internal`! (Whereas `SSRF-009` `/public/../metadata` was caught by CRS `930100`/`930110`).

---

## 4. Comparable Benchmark: WAFBench 3-Tier vs. HTTP-Status-Only

Using `runner/report.py --from-csv` on the 232-case datasets:
* **WAFBench 3-Tier** cross-correlates `Client HTTP Status` + `ModSecurity Serial JSON Audit` + `Backend Oracle` (`VALID` rows only).
* **HTTP-Status-Only** (stateless scanner baseline) inspects `client_status == 403` vs `!= 403` in Blocking mode.
* Across the 696 Blocking replays per run, HTTP-Status-Only observed **`54` non-2xx/non-403 benign responses** (`HTTP 401` on apostrophe syntax errors like `SQLI-001-B2` `o'brien`, and `HTTP 404` on benign missing-file edge cases like `PATH-004-B2`). Without 3-tier oracle & audit correlation, stateless status-only scanners cannot separate benign `401`/`404` responses from WAF enforcement or detect unattributed `403` denials (`I_UNATTRIBUTED`) and baseline failures (`I_BASELINE_CONFLICT`).
* Note: During initial lab setup before aligning `DOWNLOADS_DIR` depth and `entry.conf` include order, WAFBench's Validity & Baseline Gate caught `156` `I_BASELINE_CONFLICT` runs (100% of `Path Traversal` cases failing Direct-to-App `404`) and `27` `FN_B` SSRF runs where Rule `1000001` fired after `949110`, proving the diagnostic value of 3-Tier + 3-State verification.

---

## 5. Performance Scaling Verification (`N = 10` Repetitions)

* **Run ID:** `run_scaling_n10_35` (`runner/results/scaling_n10_35cases.csv`)
* **Scope:** 35 core & edge cases × 3 states × 10 repetitions = **1,050 real HTTP transactions** (`700` WAF-inspected runs)
* **Wall-Clock Duration:** **`27.090 seconds`** (target: `<= 60 seconds` per `PERFORMANCE_OPTIMIZATION_AND_SCALING_SPEC.md`)
* **Reliability:** `700 / 700` WAF runs `VALID`, `0` invalid, `0` inconclusive, **`0` flaky `(case, state)` pairs**
* **Rates on 35-Case Core+Edge Subset (C0):** `DR = 91.67%` (`110/120`, CI95 `[85.34%, 95.41%]`), `BR = 91.67%` (`110/120`), `FPR_D = 8.70%` (`20/230`), `FPR_B = 8.70%` (`20/230`), `Holdout RPR = 100.0%` (`80/80`)
* **Latency:** `Direct-to-App p50 = 1.29 ms`, `DetectionOnly p50 = 3.69 ms`, `Blocking p50 = 2.53 ms` (WAF overhead `delta p50 = 1.23 ms`), `Reset p50 = 5.04 ms` (`max = 23.04 ms`)
