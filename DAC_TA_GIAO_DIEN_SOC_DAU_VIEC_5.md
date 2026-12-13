# SOC Dashboard & 3-Tier Evidence Viewer Specification
*(WAFBench_USTH — Task 5)*

---

## 1. Role in the 5-Stage Pipeline

WAFBench runs in 5 stages:

1. **Traffic & Attack Dispatch** (`runner/`, `cli.py`)
2. **Evidence Collection** (Client HTTP, ModSecurity WAF, Backend Oracle)
3. **Correlation Engine** (`telemetry/worker.py`, `telemetry/correlation.py`)
4. **Classification Function** (`validity_oracle.py`, `metric_cell`)
5. **Metrics Computation & Visualization** (`tui/`, `dashboard/`)

This module handles **Stage 5**. It reads verified records from PostgreSQL and shows security metrics and 3-tier evidence in both the Terminal UI (`tui/`) and Web Dashboard (`dashboard/`).

---

## 2. Database Connection & Data Rules

Both `tui/db_client.py` and `dashboard/` connect to PostgreSQL (`wb-event-db`) using `psycopg2`:

- **`normalized_events` table:** Stores each request joined by `correlation_id` (`X-Request-ID`), along with `run_id`, `case_id`, `family_id`, `state`, Tier 1–3 fields, `validity`, `verdict`, and `metric_cell`.
- **`evaluation_metrics` table:** Stores batch summary metrics and the active `config_revision` (`C0` or `C1`).

### Key Data Rules
- **Dynamic Config:** The UI reads `config_revision` and summary metrics directly from `evaluation_metrics` instead of using hardcoded text.
- **Valid Rows Only:** Metrics (`DR`, `BR`, `FPR_D`, `FPR_B`) are calculated **only** on rows where:
  - `validity = 'VALID'`
  - `metric_cell != 'PENDING_TELEMETRY'`
- **Offline Fallback:** If `wb-event-db` is offline, the UI loads `dashboard/sample_events.json` and labels the source clearly.

---

## 3. 3-Tier Evidence Viewer & SOC Triage

In `dashboard/pages/3_Evidence_Viewer.py` and `tui/views/inspector.py`, users can search by `X-Request-ID` (`correlation_id`) or `case_id`, and filter by `run_id`, `family_id`, `state`, and `validity`.

Each selected request shows 3 panels side by side:
1. **Tier 1 (Client HTTP):** `method`, `endpoint`, `client_status`, `request_sha256`, and response snippet.
2. **Tier 2 (WAF Telemetry):** `waf_txn_id`, `matched_rule_ids`, `root_rule_id`, `inbound_score` vs threshold (`5`), `disruptive_action`, `waf_matched_variable`, `waf_payload_snippet`, and the ModSecurity JSON audit log snippet.
3. **Tier 3 (Backend Oracle):** `app_received`, `backend_effect`, `oracle_observation`, `validity`, and final `metric_cell` (`TP_B`, `FN_B`, `FP_B`, `TN_B`, etc.).

### Quick FP / FN Analysis
- **Find False Positives (`FP_B` / `FP_D`):** Select the **False Positives** triage filter to list benign requests blocked or flagged by mistake (for example, `o'brien` hitting CRS rule `942100` on `ARGS:username`). Tier 2 shows the exact rule ID and parameter needed to write a targeted exclusion in `exclusions.conf`.
- **Find False Negatives (`FN_B` / `FN_D`):** Select the **False Negatives** triage filter to list attacks that bypassed the WAF (`200 OK`, score `< 5`) and compromised the backend (`backend_effect = true` in Tier 3, such as SSRF to `/metadata`). This gives direct proof to add a custom rule (such as Rule `200001`).

---

## 4. Metrics & Per-Attack Breakdown

In `dashboard/pages/1_Overview.py` and `tui/views/matrix.py`:
- Users can filter results by **`run_id`** to compare different test runs (e.g., `C0` vs `C1`).
- Two 2x2 confusion matrices separate **Blocking Mode** (`TP_B, FN_B, FP_B, TN_B`) and **DetectionOnly Mode** (`TP_D, FN_D, FP_D, TN_D`).
- A per-attack table and grouped bar chart show `DR`, `BR`, `FPR_D`, and `FPR_B` for all 4 attack types: **SQL Injection**, **Reflected XSS**, **Path Traversal**, and **SSRF**.
