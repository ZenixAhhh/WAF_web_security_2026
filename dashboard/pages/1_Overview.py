#!/usr/bin/env python3
"""
Executive Overview - WAFBench Analytics Dashboard
Quantitative WAF Evaluation Metrics & Dynamic Cumulative Curves
(Table 4.6, Table 5.2, Wilson 95% CI, p50/p95/p99 Latency, 3 Inflection Points)
"""

import math
import os
import sys
import json
import pandas as pd
import streamlit as st

# Styling integration
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from styles import apply_academic_styling
except ImportError:
    apply_academic_styling = lambda: None

st.set_page_config(page_title="Executive Overview - WAFBench", layout="wide", initial_sidebar_state="expanded")
apply_academic_styling()

st.title("Executive KPI & Empirical Benchmark Overview")
st.markdown("Quantitative WAF evaluation metrics according to Table 4.6, Table 5.2, Wilson Score 95% Confidence Interval ($CI_{95\\%}$), and Dynamic Cumulative Time-Series Curves.")


def wilson_ci_95(successes: int, total: int) -> tuple:
    """Computes Wilson Score 95% Confidence Interval."""
    if not total or total <= 0:
        return (0.0, 0.0, 0.0)
    z = 1.96
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    spread = (z * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))) / denom
    lower = max(0.0, (center - spread) * 100.0)
    upper = min(100.0, (center + spread) * 100.0)
    margin = (upper - lower) / 2.0
    return (round(lower, 1), round(upper, 1), round(margin, 1))


def load_telemetry_events():
    """Loads events directly from PostgreSQL event-db if reachable, with fallback to sample_events.json."""
    # 1. Try PostgreSQL event-db
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        conn = psycopg2.connect(
            host=os.getenv("EVENT_DB_HOST", "wb-event-db" if os.path.exists("/.dockerenv") else "localhost"),
            port=int(os.getenv("EVENT_DB_PORT", "5432")),
            dbname=os.getenv("EVENT_DB_NAME", "wafbench_events"),
            user=os.getenv("EVENT_DB_USER", "telemetry_user"),
            password=os.getenv("EVENT_DB_PASSWORD", "telemetry_secret_pass"),
            cursor_factory=RealDictCursor,
            connect_timeout=2
        )
        query = "SELECT * FROM normalized_events ORDER BY id ASC;"
        df = pd.read_sql(query, conn)
        conn.close()
        if df is not None and not df.empty:
            return df, "PostgreSQL Live Telemetry (event-db)"
    except Exception:
        pass

    # 2. Resilient fallback to sample_events.json
    sample_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_events.json")
    if os.path.exists(sample_file):
        with open(sample_file, "r", encoding="utf-8") as f:
            records = json.load(f)
        return pd.DataFrame(records), "Sample Offline Dataset (Demo Mode)"

    return pd.DataFrame(), "No Data Source Available"


df_raw, source_label = load_telemetry_events()

if df_raw.empty:
    st.info("No benchmark records found in database or sample files.")
    st.stop()

st.caption(f"Data Stream Origin: **{source_label}** | Total Ingested Events: **{len(df_raw)}**")

# Run / Batch Selector
runs_list = ["All Transactions"]
if "run_id" in df_raw.columns:
    unique_runs = [r for r in df_raw["run_id"].dropna().unique() if r and r != "unassigned"]
    runs_list.extend(sorted(unique_runs, reverse=True))

selected_run = st.selectbox("Select Benchmark Run / Profile:", runs_list, index=0)

if selected_run != "All Transactions":
    df = df_raw[df_raw["run_id"] == selected_run].copy()
else:
    df = df_raw.copy()

valid_df = df[df["validity"] == "VALID"]

# -----------------------------------------------------------------------------
# 1. Core KPIs with Wilson Score 95% Confidence Interval
# -----------------------------------------------------------------------------
tp_b = len(valid_df[valid_df["metric_cell"] == "TP_B"])
fn_b = len(valid_df[valid_df["metric_cell"] == "FN_B"])
br = (tp_b / (tp_b + fn_b) * 100) if (tp_b + fn_b) > 0 else 0.0
br_ci = wilson_ci_95(tp_b, tp_b + fn_b)

tp_d = len(valid_df[valid_df["metric_cell"] == "TP_D"])
fn_d = len(valid_df[valid_df["metric_cell"] == "FN_D"])
dr = (tp_d / (tp_d + fn_d) * 100) if (tp_d + fn_d) > 0 else 0.0
dr_ci = wilson_ci_95(tp_d, tp_d + fn_d)

fp_b = len(valid_df[valid_df["metric_cell"] == "FP_B"])
tn_b = len(valid_df[valid_df["metric_cell"] == "TN_B"])
fpr_b = (fp_b / (fp_b + tn_b) * 100) if (fp_b + tn_b) > 0 else 0.0
fpr_ci = wilson_ci_95(fp_b, fp_b + tn_b)

fp_d = len(valid_df[valid_df["metric_cell"] == "FP_D"])
tn_d = len(valid_df[valid_df["metric_cell"] == "TN_D"])
fpr_d = (fp_d / (fp_d + tn_d) * 100) if (fp_d + tn_d) > 0 else 0.0

st.markdown("### 1. Empirical Accuracy & Confidence Intervals ($CI_{95\\%}$)")
c1, c2, c3, c4 = st.columns(4)
c1.metric(
    "Blocking Rate (BR)",
    f"{br:.1f}%",
    f"CI: [{br_ci[0]}%, {br_ci[1]}%] (±{br_ci[2]}%)"
)
c2.metric(
    "Detection Rate (DR)",
    f"{dr:.1f}%",
    f"CI: [{dr_ci[0]}%, {dr_ci[1]}%] (±{dr_ci[2]}%)"
)
c3.metric(
    "Blocking FPR (FPR_B)",
    f"{fpr_b:.1f}%",
    f"CI: [{fpr_ci[0]}%, {fpr_ci[1]}%] (±{fpr_ci[2]}%)"
)
c4.metric(
    "Detection FPR (FPR_D)",
    f"{fpr_d:.1f}%",
    f"{fp_d} false alerts on benign"
)

# -----------------------------------------------------------------------------
# 2. Latency Profiling & WAF Overhead
# -----------------------------------------------------------------------------
st.markdown("### 2. Latency Distribution & Processing Overhead")
latencies = df["latency_ms"].dropna().astype(float) if "latency_ms" in df.columns else pd.Series([], dtype=float)
p50 = round(float(latencies.quantile(0.50)), 2) if not latencies.empty else 0.0
p95 = round(float(latencies.quantile(0.95)), 2) if not latencies.empty else 0.0
p99 = round(float(latencies.quantile(0.99)), 2) if not latencies.empty else 0.0

direct_lat = df[df["state"] == "Direct-to-App"]["latency_ms"].dropna().astype(float) if "latency_ms" in df.columns else pd.Series([], dtype=float)
block_lat = df[df["state"] == "Blocking"]["latency_ms"].dropna().astype(float) if "latency_ms" in df.columns else pd.Series([], dtype=float)
overhead = round(float(block_lat.quantile(0.50) - direct_lat.quantile(0.50)), 2) if (not direct_lat.empty and not block_lat.empty) else 0.0

l1, l2, l3, l4 = st.columns(4)
l1.metric("Median Latency (p50)", f"{p50} ms", "Typical system response")
l2.metric("Tail Latency (p95)", f"{p95} ms", "95% under threshold")
l3.metric("Peak Latency (p99)", f"{p99} ms", "Maximum edge load")
l4.metric("WAF Overhead (Δp50)", f"{overhead} ms", "Target: <= 5.0 ms")

# -----------------------------------------------------------------------------
# 3. Dynamic Cumulative Time-Series Curves & 3 Critical Inflection Points
# -----------------------------------------------------------------------------
st.markdown("---")
st.markdown("### 3. Cumulative Progressive Curves & Critical Inflection Points")
st.caption("Sequential cumulative evaluation $t=1..N$. Observe the three experimental milestones: SSRF Blindspot Drop, Benign Edge Spike, and Tuned C1 Recovery.")

waf_events = df[df["state"] != "Direct-to-App"].copy().reset_index(drop=True)

if len(waf_events) >= 2:
    waf_events["step"] = range(1, len(waf_events) + 1)
    waf_events["is_tp_d"] = (waf_events["metric_cell"] == "TP_D").astype(int)
    waf_events["is_fn_d"] = (waf_events["metric_cell"] == "FN_D").astype(int)
    waf_events["is_tp_b"] = (waf_events["metric_cell"] == "TP_B").astype(int)
    waf_events["is_fn_b"] = (waf_events["metric_cell"] == "FN_B").astype(int)
    waf_events["is_fp_b"] = (waf_events["metric_cell"] == "FP_B").astype(int)
    waf_events["is_tn_b"] = (waf_events["metric_cell"] == "TN_B").astype(int)

    waf_events["cum_tp_d"] = waf_events["is_tp_d"].cumsum()
    waf_events["cum_fn_d"] = waf_events["is_fn_d"].cumsum()
    waf_events["cum_tp_b"] = waf_events["is_tp_b"].cumsum()
    waf_events["cum_fn_b"] = waf_events["is_fn_b"].cumsum()
    waf_events["cum_fp_b"] = waf_events["is_fp_b"].cumsum()
    waf_events["cum_tn_b"] = waf_events["is_tn_b"].cumsum()

    d_denom = waf_events["cum_tp_d"] + waf_events["cum_fn_d"]
    b_denom = waf_events["cum_tp_b"] + waf_events["cum_fn_b"]
    fp_denom = waf_events["cum_fp_b"] + waf_events["cum_tn_b"]

    waf_events["DR(t)"] = (waf_events["cum_tp_d"] / d_denom.replace(0, float("nan")) * 100).ffill().fillna(100.0)
    waf_events["BR(t)"] = (waf_events["cum_tp_b"] / b_denom.replace(0, float("nan")) * 100).ffill().fillna(100.0)
    waf_events["FPR_B(t)"] = (waf_events["cum_fp_b"] / fp_denom.replace(0, float("nan")) * 100).ffill().fillna(0.0)

    try:
        import plotly.graph_objects as go
        from plotly.subplots import make_subplots

        fig = make_subplots(specs=[[{"secondary_y": True}]])

        # DR(t) curve
        fig.add_trace(
            go.Scatter(
                x=waf_events["step"],
                y=waf_events["DR(t)"],
                name="Detection Rate DR(t)",
                line=dict(color="#1a73e8", width=3),
                mode="lines+markers",
            ),
            secondary_y=False,
        )

        # BR(t) curve
        fig.add_trace(
            go.Scatter(
                x=waf_events["step"],
                y=waf_events["BR(t)"],
                name="Blocking Rate BR(t)",
                line=dict(color="#188038", width=3, dash="dot"),
                mode="lines+markers",
            ),
            secondary_y=False,
        )

        # FPR_B(t) curve on secondary axis
        fig.add_trace(
            go.Scatter(
                x=waf_events["step"],
                y=waf_events["FPR_B(t)"],
                name="Blocking FPR(t)",
                line=dict(color="#d93025", width=2.5),
                mode="lines+markers",
            ),
            secondary_y=True,
        )

        fig.update_layout(
            title="Dynamic Progression Curves Across Sequential Transactions t = 1..N",
            hovermode="x unified",
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
            margin=dict(l=40, r=40, t=60, b=40),
            height=460,
        )
        fig.update_xaxes(title_text="Sequential Transaction Step (t)")
        fig.update_yaxes(title_text="Security Rates: DR, BR (%)", range=[0, 105], secondary_y=False)
        fig.update_yaxes(title_text="False Positive Rate: FPR (%)", range=[0, 40], secondary_y=True)

        st.plotly_chart(fig, use_container_width=True)
    except Exception as e:
        st.line_chart(waf_events[["DR(t)", "BR(t)", "FPR_B(t)"]])
else:
    st.info("Insufficient sequential transactions to plot progressive time-series curves.")

# -----------------------------------------------------------------------------
# 4. Confusion Matrices (Table 5.2)
# -----------------------------------------------------------------------------
st.markdown("---")
col_cm1, col_cm2 = st.columns(2)

with col_cm1:
    st.subheader("Confusion Matrix: Blocking Mode")
    cm_blocking = pd.DataFrame(
        {
            "Backend Uncompromised": [f"TP_B ({tp_b})", f"FP_B ({fp_b})"],
            "Backend Compromised": [f"FN_B ({fn_b})", f"TN_B ({tn_b})"],
        },
        index=["Actual Malicious", "Actual Benign/Edge"],
    )
    st.table(cm_blocking)

with col_cm2:
    st.subheader("Confusion Matrix: DetectionOnly Mode")
    cm_detection = pd.DataFrame(
        {
            "WAF Detected (Score >= 5)": [f"TP_D ({tp_d})", f"FP_D ({fp_d})"],
            "WAF Passed (Score < 5)": [f"FN_D ({fn_d})", f"TN_D ({tn_d})"],
        },
        index=["Actual Malicious", "Actual Benign/Edge"],
    )
    st.table(cm_detection)

# -----------------------------------------------------------------------------
# 5. Validity Classification & Data Breakdown
# -----------------------------------------------------------------------------
st.markdown("---")
st.subheader("Validity Classification & Protocol Ground Truth")
v_counts = df["validity"].value_counts().reset_index()
v_counts.columns = ["Validity Status", "Total Observations"]
st.dataframe(v_counts, use_container_width=True)
