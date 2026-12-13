# Task 5 — Summary of Changes & Upgrades (`cli` branch)

## 1. Added
- **`tui/db_client.py` (New file):**
  - Connects the Terminal UI (`tui/`) and `cli.py` to PostgreSQL (`normalized_events` and `evaluation_metrics`) using `psycopg2`.
  - Falls back automatically to `dashboard/sample_events.json` if PostgreSQL is offline.
  - Enforces the data rule: only counts rows with `validity == 'VALID'` and `metric_cell != 'PENDING_TELEMETRY'`.
  - Calculates overall metrics (`DR`, `BR`, `FPR_D`, `FPR_B`, `RPR`) and per-attack metrics for 4 families (`SQL Injection`, `Reflected XSS`, `Path Traversal`, `SSRF`).
- **`DAC_TA_GIAO_DIEN_SOC_DAU_VIEC_5.md` (New file):**
  - Short English technical spec explaining how the SOC UI connects to PostgreSQL and supports FP/FN analysis for the report.
- **`screenshots/` (New folder, untracked):**
  - 3 real Windows Terminal screenshots: `mainmenu.png`, `3 state matrix.png`, `workflow.png`.
  - 3 live Web Dashboard screenshots (connected to `wb-event-db`): `web_app_live.png`, `web_overview_live.png`, `web_evidence_viewer_live.png`.

## 2. Upgraded in Terminal UI (`cli.py` & `tui/`)
- **`cli.py`:**
  - Fixed broken SQL column names in `inspect` queries (`anomaly_score`, `matched_rules` -> `inbound_score`, `matched_rule_ids` to match `telemetry/schema.sql`).
  - Updated `inspect` to read full 3-tier details from PostgreSQL via `fetch_event_by_correlation_id()`.
  - Updated `python cli.py workflow` to use the 5 standard stage names (`Traffic & Attack Dispatch`, `Evidence Collection`, `Correlation Engine`, `Classification Function`, `Metrics Computation & Visualization`).
- **`tui/renderables.py`:**
  - Added `root_rule_id`, `root_rule_name`, `waf_matched_variable`, and `waf_payload_snippet` to Tier 2 of `build_three_tier_inspector()`.
  - Added `build_family_breakdown_table()` to display `DR`, `BR`, `FPR_D`, and `FPR_B` per attack family.
- **`tui/views/matrix.py`:**
  - Replaced static sample numbers with live data from `fetch_events_and_config()`.
  - Added a `run_id` filter dropdown, dynamic `config_revision` label, and the 4-family breakdown table.
- **`tui/views/inspector.py`:**
  - Connected to PostgreSQL (`fetch_events_and_config()` and `fetch_event_by_correlation_id()`).
  - Added Quick SOC Triage filter (`FP`, `FN`, `TP`, `TN`, `I_*/E_*`) plus `family_id`, `state`, `validity`, and `run_id` filters.
  - Added a ModSecurity v3 JSON audit log snippet panel below the 3-tier view.
- **`tui/views/studio.py`:**
  - Replaced hardcoded metrics (`81.25%`, `87.50%`) in the `Metrics Summary` tab with live calculations from `tui/db_client.py` and the 4-family breakdown table.

## 3. Synced & Cleaned in Web Dashboard (`dashboard/`)
- Synced the upgraded `dashboard/` files from `web-ui` onto `cli` (`app.py`, `1_Overview.py`, `2_Case_Explorer.py`, `3_Evidence_Viewer.py`, `4_Live_Demo.py`, `styles.py`, `.streamlit/config.toml`, `sample_events.json`).
- Includes `run_id` filter, dynamic `evaluation_metrics` config, Plotly 4-family bar chart, Quick SOC Triage (`FP`/`FN`), and extra `FP_B` / `FN_B` sample cases.
- Removed emojis from `dashboard/pages/3_Evidence_Viewer.py` and raw `&lt;` entities from `dashboard/pages/1_Overview.py` so `tests/test_tui_quality.py` passes cleanly.

## 4. Removed (Cleanup)
- Deleted temporary generated `tui_*.png` / `tui_*.svg` screenshots from `screenshots/`.
- Deleted temporary Google Docs export files/scripts (`doc_*`, `gdoc*`, `extract_*.py`, etc.) from `G:\GroupProject\`, and removed `.pytest_cache` / `__pycache__` folders.
