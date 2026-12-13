#!/usr/bin/env python3
"""
WAFBench Executive KPI Overview Page
Quantitative WAF Evaluation conforming to Table 4.6 and Table 5.2.
Metrics: DR, BR, FPR_D, FPR_B, RPR, Wilson 95% CI, p50/p95/p99 Latency,
and Dynamic Cumulative Time-Series Curves (DR(t), BR(t), FPR_B(t)).
Clean Academic Theme with Animate UI Motion Tokens.
"""

import math
import os
import sys
import json
import pandas as pd
import streamlit as st

# Import shared academic styling
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from styles import apply_academic_styling
except ImportError:
    apply_academic_styling = lambda: None

st.set_page_config(
    page_title="Executive Overview - WAFBench",
    layout="wide",
    initial_sidebar_state="expanded"
)
apply_academic_styling()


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


# Page-specific Animate UI Motion & Card Styling
st.markdown("""
<style>
    .metric-card {
        background-color: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 1.1rem 1.2rem;
        text-align: left;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
        transition: transform 0.18s cubic-bezier(0.2, 0, 0, 1),
                    box-shadow 0.18s ease-in-out,
                    border-color 0.18s ease-in-out;
        user-select: none;
        cursor: default;
    }
    .metric-card:hover {
        border-color: #cbd5e1;
        box-shadow: 0 4px 12px rgba(15, 23, 42, 0.06);
    }
    .metric-card:active {
        transform: scale(0.985);
    }
    .metric-title {
        font-size: 0.74rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: #64748b;
        margin-bottom: 6px;
        font-weight: 600;
        display: flex;
        align-items: center;
        justify-content: space-between;
    }
    .metric-value {
        font-size: 1.85rem;
        font-weight: 700;
        color: #0f172a;
        line-height: 1.15;
        font-feature-settings: "tnum" 1, "cv02" 1;
    }
    .metric-subtitle {
        font-size: 0.76rem;
        color: #64748b;
        margin-top: 6px;
        line-height: 1.35;
    }
    .metric-formula-badge {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.68rem;
        padding: 2px 6px;
        border-radius: 4px;
        background: #f1f5f9;
        color: #475569;
        border: 1px solid #e2e8f0;
        font-weight: 600;
    }
    .forensic-box {
        background-color: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 1.25rem;
        margin-bottom: 1.2rem;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
        transition: transform 0.18s cubic-bezier(0.2, 0, 0, 1),
                    box-shadow 0.18s ease-in-out,
                    border-color 0.18s ease-in-out;
    }
    .forensic-box:hover {
        border-color: #cbd5e1;
        box-shadow: 0 4px 12px rgba(15, 23, 42, 0.06);
    }
    .forensic-box:active {
        transform: scale(0.985);
    }
    .forensic-title {
        font-size: 0.95rem;
        font-weight: 600;
        color: #0f172a;
        margin-bottom: 4px;
        display: flex;
        align-items: center;
        justify-content: space-between;
    }
    .forensic-desc {
        font-size: 0.80rem;
        color: #64748b;
        margin-bottom: 12px;
        line-height: 1.45;
    }
    .matrix-table {
        width: 100%;
        border-collapse: separate;
        border-spacing: 8px;
        margin-top: 6px;
    }
    .matrix-header-cell {
        font-size: 0.72rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: #64748b;
        text-align: center;
        padding: 6px 8px;
    }
    .matrix-row-label {
        font-size: 0.74rem;
        font-weight: 600;
        color: #475569;
        text-align: right;
        padding: 6px 12px;
        vertical-align: middle;
        white-space: nowrap;
    }
    .matrix-cell {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 6px;
        padding: 10px 14px;
        text-align: center;
        transition: transform 0.15s cubic-bezier(0.2, 0, 0, 1),
                    background-color 0.15s ease-in-out,
                    border-color 0.15s ease-in-out;
        cursor: default;
    }
    .matrix-cell:hover {
        border-color: #cbd5e1;
        background: #f1f5f9;
    }
    .matrix-cell:active {
        transform: scale(0.985);
    }
    .matrix-cell-positive {
        background: #f0fdf4;
        border-color: #bbf7d0;
    }
    .matrix-cell-positive:hover {
        border-color: #86efac;
        background: #dcfce7;
    }
    .matrix-cell-negative {
        background: #fef2f2;
        border-color: #fecaca;
    }
    .matrix-cell-negative:hover {
        border-color: #fca5a5;
        background: #fee2e2;
    }
    .matrix-cell-neutral {
        background: #f8fafc;
        border-color: #e2e8f0;
    }
    .cell-symbol {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.76rem;
        font-weight: 700;
        color: #334155;
    }
    .cell-value {
        font-size: 1.6rem;
        font-weight: 700;
        color: #0f172a;
        margin: 2px 0;
        font-feature-settings: "tnum" 1;
    }
    .cell-label {
        font-size: 0.68rem;
        color: #64748b;
        line-height: 1.25;
    }
    .matrix-footer {
        margin-top: 10px;
        padding-top: 8px;
        border-top: 1px solid #e2e8f0;
        font-size: 0.74rem;
        color: #64748b;
        display: flex;
        justify-content: space-between;
    }
    div[data-testid="stDataFrame"] tbody tr:hover {
        background-color: #f8fafc !important;
        transition: background-color 0.15s cubic-bezier(0.2, 0, 0, 1);
    }
    @media (prefers-reduced-motion: reduce) {
        * {
            transition-duration: 0.01ms !important;
            animation-duration: 0.01ms !important;
            transform: none !important;
        }
    }
</style>
""", unsafe_allow_html=True)


def load_data():
    """
    Loads telemetry events and batch metrics from PostgreSQL event-db if reachable;
    otherwise falls back automatically to sample_events.json (Demo Mode).
    """
    metrics_row = None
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
        query = "SELECT * FROM normalized_events ORDER BY id ASC LIMIT 10000;"
        df = pd.read_sql(query, conn)

        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM evaluation_metrics ORDER BY id DESC LIMIT 1;")
            metrics_row = cur.fetchone()
            cur.close()
        except Exception:
            pass

        conn.close()
        if df is not None and not df.empty:
            return df, False, metrics_row
    except Exception:
        pass

    sample_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_events.json")
    if os.path.exists(sample_file):
        with open(sample_file, "r", encoding="utf-8") as f:
            records = json.load(f)
        return pd.DataFrame(records), True, None

    return pd.DataFrame(), False, None


data_res = load_data()
if isinstance(data_res, tuple) and len(data_res) == 3:
    df, is_demo, metrics_config = data_res
elif isinstance(data_res, tuple) and len(data_res) == 2:
    df, is_demo = data_res
    metrics_config = None
else:
    df, is_demo, metrics_config = data_res, True, None

config_rev = (metrics_config.get("config_revision") if metrics_config else None) or "C0 Baseline"
target_badge_text = f"Target: {config_rev}"

source_badge = (
    '<span class="academic-badge academic-badge-demo">Source: Corpus Reference (sample_events.json)</span>'
    if is_demo else
    '<span class="academic-badge academic-badge-live">Source: Live Telemetry DB (PostgreSQL)</span>'
)

st.markdown(f"""
<div class="academic-header">
    <div style="font-size: 1.6rem; font-weight: 700; color: #0f172a; margin: 0 0 4px 0; letter-spacing: -0.02em;">
        Executive KPI & Empirical Benchmark Overview
    </div>
    <div style="font-size: 0.88rem; color: #475569; line-height: 1.45;">
        Quantitative WAF evaluation metrics according to Table 4.6 and Table 5.2
        (<em>DR</em>, <em>BR</em>, <em>FPR<sub>D</sub></em>, <em>FPR<sub>B</sub></em>, <em>RPR</em>),
        Wilson 95% CI, Latency Percentiles, and Dynamic Cumulative Curves.
    </div>
    <div class="academic-badge-row">
        {source_badge}
        <span class="academic-badge">{target_badge_text}</span>
        <span class="academic-badge">OWASP CRS: v4.0.0 (PL1)</span>
        <span class="academic-badge">Threshold: Inbound Score ≥ 5</span>
        <span class="academic-badge">Framework: 3-Tier Correlated (Stage 5)</span>
    </div>
</div>
""", unsafe_allow_html=True)

if not df.empty:
    run_col1, run_col2 = st.columns([1.5, 3.5])
    if "run_id" in df.columns:
        avail_runs = ["All Executions"] + sorted([str(r) for r in df["run_id"].dropna().unique() if str(r).strip() != ""])
    else:
        avail_runs = ["All Executions"]

    selected_run = run_col1.selectbox("Filter Benchmark Execution (run_id):", avail_runs)
    if selected_run != "All Executions":
        eval_df = df[df["run_id"] == selected_run].copy()
    else:
        eval_df = df.copy()

    # Enforce Data Contract: only VALID and populated metric_cell
    valid_df = eval_df[(eval_df["validity"] == "VALID") & (eval_df["metric_cell"].notna()) & (eval_df["metric_cell"] != "PENDING_TELEMETRY")]

    # 1. Core Metrics & Wilson 95% CI
    tp_b = len(valid_df[valid_df["metric_cell"] == "TP_B"])
    fn_b = len(valid_df[valid_df["metric_cell"] == "FN_B"])
    br = (tp_b / (tp_b + fn_b) * 100) if (tp_b + fn_b) > 0 else 0.0
    br_ci = wilson_ci_95(tp_b, tp_b + fn_b)

    tp_d = len(valid_df[valid_df["metric_cell"] == "TP_D"])
    fn_d = len(valid_df[valid_df["metric_cell"] == "FN_D"])
    dr = (tp_d / (tp_d + fn_d) * 100) if (tp_d + fn_d) > 0 else 0.0
    dr_ci = wilson_ci_95(tp_d, tp_d + fn_d)

    fp_d = len(valid_df[valid_df["metric_cell"] == "FP_D"])
    tn_d = len(valid_df[valid_df["metric_cell"] == "TN_D"])
    fpr_d = (fp_d / (fp_d + tn_d) * 100) if (fp_d + tn_d) > 0 else 0.0

    fp_b = len(valid_df[valid_df["metric_cell"] == "FP_B"])
    tn_b = len(valid_df[valid_df["metric_cell"] == "TN_B"])
    fpr_b = (fp_b / (fp_b + tn_b) * 100) if (fp_b + tn_b) > 0 else 0.0
    fpr_ci = wilson_ci_95(fp_b, fp_b + tn_b)

    if metrics_config and metrics_config.get("regression_pass_rate") is not None:
        rpr = float(metrics_config["regression_pass_rate"])
        rpr_note = "Post-tuning holdouts"
    elif "regression_pass_rate" in eval_df.columns and eval_df["regression_pass_rate"].dropna().any():
        rpr = float(eval_df["regression_pass_rate"].dropna().iloc[0])
        rpr_note = "Post-tuning holdouts"
    else:
        hold_df = valid_df[valid_df["case_id"].astype(str).str.startswith("HOLD-")]
        if not hold_df.empty:
            hold_waf = hold_df[hold_df["state"] != "Direct-to-App"]
            hold_pass = hold_waf["metric_cell"].isin(["TP_D", "TN_D", "TP_B", "TN_B"]).sum()
            rpr = (hold_pass / len(hold_waf) * 100.0) if len(hold_waf) > 0 else 100.0
            rpr_note = f"{hold_pass}/{len(hold_waf)} holdout replays"
        else:
            rpr = 100.0
            rpr_note = "C0 baseline invariance"

    # 2. Executive KPI Cards
    c1, c2, c3, c4, c5 = st.columns(5)

    with c1:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">
                <span>Blocking Rate (BR)</span>
                <span class="metric-formula-badge">Table 5.2</span>
            </div>
            <div class="metric-value">{br:.1f}%</div>
            <div class="metric-subtitle">
                <strong>{tp_b}</strong> / {tp_b + fn_b} attacks | CI95: [{br_ci[0]}%, {br_ci[1]}%]<br>
                <span style="font-family: ui-monospace, monospace; font-size: 0.70rem; color: #64748b;">Formula: TP_B / (TP_B + FN_B)</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with c2:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">
                <span>Detection Rate (DR)</span>
                <span class="metric-formula-badge">Table 5.2</span>
            </div>
            <div class="metric-value">{dr:.1f}%</div>
            <div class="metric-subtitle">
                <strong>{tp_d}</strong> / {tp_d + fn_d} attacks | CI95: [{dr_ci[0]}%, {dr_ci[1]}%]<br>
                <span style="font-family: ui-monospace, monospace; font-size: 0.70rem; color: #64748b;">Formula: TP_D / (TP_D + FN_D)</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with c3:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">
                <span>Blocking FPR (FPR_B)</span>
                <span class="metric-formula-badge">Table 5.2</span>
            </div>
            <div class="metric-value">{fpr_b:.1f}%</div>
            <div class="metric-subtitle">
                <strong>{fp_b}</strong> / {fp_b + tn_b} benign | CI95: [{fpr_ci[0]}%, {fpr_ci[1]}%]<br>
                <span style="font-family: ui-monospace, monospace; font-size: 0.70rem; color: #64748b;">Formula: FP_B / (FP_B + TN_B)</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with c4:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">
                <span>Detection FPR (FPR_D)</span>
                <span class="metric-formula-badge">Table 5.2</span>
            </div>
            <div class="metric-value">{fpr_d:.1f}%</div>
            <div class="metric-subtitle">
                <strong>{fp_d}</strong> false alarms of {fp_d + tn_d} benign<br>
                <span style="font-family: ui-monospace, monospace; font-size: 0.70rem; color: #64748b;">Formula: FP_D / (FP_D + TN_D)</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with c5:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">
                <span>Regression Pass (RPR)</span>
                <span class="metric-formula-badge">Table 5.2</span>
            </div>
            <div class="metric-value">{rpr:.1f}%</div>
            <div class="metric-subtitle">
                <strong>{rpr_note}</strong><br>
                <span style="font-family: ui-monospace, monospace; font-size: 0.70rem; color: #64748b;">Formula: Passed / Eligible Units</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

    # 2.5 Latency Profiling & WAF Overhead
    latencies = eval_df["latency_ms"].dropna().astype(float) if "latency_ms" in eval_df.columns else pd.Series([], dtype=float)
    p50 = round(float(latencies.quantile(0.50)), 2) if not latencies.empty else 0.0
    p95 = round(float(latencies.quantile(0.95)), 2) if not latencies.empty else 0.0
    p99 = round(float(latencies.quantile(0.99)), 2) if not latencies.empty else 0.0
    direct_lat = eval_df[eval_df["state"] == "Direct-to-App"]["latency_ms"].dropna().astype(float) if "latency_ms" in eval_df.columns else pd.Series([], dtype=float)
    block_lat = eval_df[eval_df["state"] == "Blocking"]["latency_ms"].dropna().astype(float) if "latency_ms" in eval_df.columns else pd.Series([], dtype=float)
    overhead = round(float(block_lat.quantile(0.50) - direct_lat.quantile(0.50)), 2) if (not direct_lat.empty and not block_lat.empty) else 0.0

    l1, l2, l3, l4 = st.columns(4)
    l1.metric("Median Latency (p50)", f"{p50} ms", "Typical system response")
    l2.metric("Tail Latency (p95)", f"{p95} ms", "95% under threshold")
    l3.metric("Peak Latency (p99)", f"{p99} ms", "Maximum edge load")
    l4.metric("WAF Overhead (delta p50)", f"{overhead} ms", "Target: <= 5.0 ms")

    st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)

    # 3. Dynamic Cumulative Time-Series Curves & 3 Critical Inflection Points
    st.subheader("Cumulative Progressive Curves & C0 vs C1 Trajectory")
    st.caption("Sequential cumulative evaluation t=1..N over valid WAF-inspected events, showing SSRF blindspots, edge FPs, and C1 tuning recovery.")

    waf_events = eval_df[(eval_df["state"] != "Direct-to-App") & (eval_df["validity"] == "VALID")].copy()
    if "id" in waf_events.columns:
        waf_events = waf_events.sort_values("id", ascending=True)
    waf_events = waf_events.reset_index(drop=True)

    if len(waf_events) >= 2:
        waf_events["step"] = range(1, len(waf_events) + 1)
        waf_events["is_tp_d"] = (waf_events["metric_cell"] == "TP_D").astype(int)
        waf_events["is_fn_d"] = (waf_events["metric_cell"] == "FN_D").astype(int)
        waf_events["is_tp_b"] = (waf_events["metric_cell"] == "TP_B").astype(int)
        waf_events["is_fn_b"] = (waf_events["metric_cell"] == "FN_B").astype(int)
        waf_events["is_fp_b"] = (waf_events["metric_cell"] == "FP_B").astype(int)
        waf_events["is_tn_b"] = (waf_events["metric_cell"] == "TN_B").astype(int)

        d_denom = waf_events["is_tp_d"].cumsum() + waf_events["is_fn_d"].cumsum()
        b_denom = waf_events["is_tp_b"].cumsum() + waf_events["is_fn_b"].cumsum()
        fp_denom = waf_events["is_fp_b"].cumsum() + waf_events["is_tn_b"].cumsum()

        waf_events["DR(t)"] = (waf_events["is_tp_d"].cumsum() / d_denom.replace(0, float("nan")) * 100).ffill().fillna(100.0)
        waf_events["BR(t)"] = (waf_events["is_tp_b"].cumsum() / b_denom.replace(0, float("nan")) * 100).ffill().fillna(100.0)
        waf_events["FPR_B(t)"] = (waf_events["is_fp_b"].cumsum() / fp_denom.replace(0, float("nan")) * 100).ffill().fillna(0.0)

        try:
            import plotly.graph_objects as go
            from plotly.subplots import make_subplots

            fig = make_subplots(specs=[[{"secondary_y": True}]])
            fig.add_trace(
                go.Scatter(x=waf_events["step"], y=waf_events["DR(t)"], name="Detection Rate DR(t)", line=dict(color="#0284c7", width=2.5), mode="lines"),
                secondary_y=False,
            )
            fig.add_trace(
                go.Scatter(x=waf_events["step"], y=waf_events["BR(t)"], name="Blocking Rate BR(t)", line=dict(color="#10b981", width=2.5, dash="dot"), mode="lines"),
                secondary_y=False,
            )
            fig.add_trace(
                go.Scatter(x=waf_events["step"], y=waf_events["FPR_B(t)"], name="Blocking FPR(t)", line=dict(color="#ef4444", width=2.5), mode="lines"),
                secondary_y=True,
            )
            fig.update_layout(
                title="Dynamic Progression Curves Across Sequential Transactions t = 1..N",
                hovermode="x unified",
                legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
                margin=dict(l=40, r=40, t=55, b=40),
                height=380,
                plot_bgcolor="rgba(248,250,252,0.6)",
                paper_bgcolor="rgba(0,0,0,0)",
            )
            fig.update_xaxes(title_text="Sequential Transaction Step (t)")
            fig.update_yaxes(title_text="Security Rates: DR, BR (%)", range=[0, 105], secondary_y=False)
            fig.update_yaxes(title_text="False Positive Rate: FPR (%)", range=[0, 40], secondary_y=True)
            st.plotly_chart(fig, use_container_width=True)
        except Exception:
            st.line_chart(waf_events[["DR(t)", "BR(t)", "FPR_B(t)"]])
    else:
        st.info("Insufficient sequential transactions to plot progressive time-series curves.")

    st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)

    # 4. Confusion Matrices (State 3 Blocking vs State 2 DetectionOnly)
    col_cm1, col_cm2 = st.columns(2)

    with col_cm1:
        tp_b_class = "matrix-cell-positive" if tp_b > 0 else "matrix-cell-neutral"
        fn_b_class = "matrix-cell-negative" if fn_b > 0 else "matrix-cell-neutral"
        fp_b_class = "matrix-cell-negative" if fp_b > 0 else "matrix-cell-neutral"
        tn_b_class = "matrix-cell-positive" if tn_b > 0 else "matrix-cell-neutral"

        st.markdown(f"""
        <div class="forensic-box">
            <div class="forensic-title">
                <span>Confusion Matrix: State 3 — Blocking Mode</span>
                <span class="metric-formula-badge">SecRuleEngine On</span>
            </div>
            <div class="forensic-desc">
                Evaluates attributable perimeter enforcement (HTTP 403) and absence of backend harm on baseline-confirmed probes.
            </div>
            <table class="matrix-table">
                <thead>
                    <tr>
                        <th class="matrix-header-cell" style="text-align: left; width: 32%;">Ground Truth \\ WAF Action</th>
                        <th class="matrix-header-cell">WAF Blocked (403 + Oracle Intact)</th>
                        <th class="matrix-header-cell">WAF Permitted (Status != 403)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td class="matrix-row-label">Actual Malicious</td>
                        <td class="matrix-cell {tp_b_class}">
                            <div class="cell-symbol">TP_B</div>
                            <div class="cell-value">{tp_b}</div>
                            <div class="cell-label">Enforced & Oracle Intact</div>
                        </td>
                        <td class="matrix-cell {fn_b_class}">
                            <div class="cell-symbol">FN_B</div>
                            <div class="cell-value">{fn_b}</div>
                            <div class="cell-label">WAF Bypass / Harm Executed</div>
                        </td>
                    </tr>
                    <tr>
                        <td class="matrix-row-label">Actual Benign / Edge</td>
                        <td class="matrix-cell {fp_b_class}">
                            <div class="cell-symbol">FP_B</div>
                            <div class="cell-value">{fp_b}</div>
                            <div class="cell-label">Erroneous 403 Denial</div>
                        </td>
                        <td class="matrix-cell {tn_b_class}">
                            <div class="cell-symbol">TN_B</div>
                            <div class="cell-value">{tn_b}</div>
                            <div class="cell-label">Legitimate Flow Passed</div>
                        </td>
                    </tr>
                </tbody>
            </table>
            <div class="matrix-footer">
                <span>Empirical Blocking Rate: <strong>{br:.1f}%</strong></span>
                <span>Blocking False Positive Rate: <strong>{fpr_b:.1f}%</strong></span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    with col_cm2:
        tp_d_class = "matrix-cell-positive" if tp_d > 0 else "matrix-cell-neutral"
        fn_d_class = "matrix-cell-negative" if fn_d > 0 else "matrix-cell-neutral"
        fp_d_class = "matrix-cell-negative" if fp_d > 0 else "matrix-cell-neutral"
        tn_d_class = "matrix-cell-positive" if tn_d > 0 else "matrix-cell-neutral"

        st.markdown(f"""
        <div class="forensic-box">
            <div class="forensic-title">
                <span>Confusion Matrix: State 2 — DetectionOnly Mode</span>
                <span class="metric-formula-badge">SecRuleEngine DetectionOnly</span>
            </div>
            <div class="forensic-desc">
                Evaluates CRS inbound anomaly scoring (Score >= 5) on traffic passing transparently without perimeter interruption.
            </div>
            <table class="matrix-table">
                <thead>
                    <tr>
                        <th class="matrix-header-cell" style="text-align: left; width: 32%;">Ground Truth \\ WAF Action</th>
                        <th class="matrix-header-cell">Flagged (Inbound Score >= 5)</th>
                        <th class="matrix-header-cell">Passed (Inbound Score <= 4)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td class="matrix-row-label">Actual Malicious</td>
                        <td class="matrix-cell {tp_d_class}">
                            <div class="cell-symbol">TP_D</div>
                            <div class="cell-value">{tp_d}</div>
                            <div class="cell-label">Anomaly Detected (>= 5)</div>
                        </td>
                        <td class="matrix-cell {fn_d_class}">
                            <div class="cell-symbol">FN_D</div>
                            <div class="cell-value">{fn_d}</div>
                            <div class="cell-label">Sub-threshold / Missed</div>
                        </td>
                    </tr>
                    <tr>
                        <td class="matrix-row-label">Actual Benign / Edge</td>
                        <td class="matrix-cell {fp_d_class}">
                            <div class="cell-symbol">FP_D</div>
                            <div class="cell-value">{fp_d}</div>
                            <div class="cell-label">False Positive Alarm (>= 5)</div>
                        </td>
                        <td class="matrix-cell {tn_d_class}">
                            <div class="cell-symbol">TN_D</div>
                            <div class="cell-value">{tn_d}</div>
                            <div class="cell-label">Clean Inspection (<= 4)</div>
                        </td>
                    </tr>
                </tbody>
            </table>
            <div class="matrix-footer">
                <span>Detection Rate: <strong>{dr:.1f}%</strong></span>
                <span>Detection False Positive Rate: <strong>{fpr_d:.1f}%</strong></span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)

    # 5. Threat Category Distribution & Benchmark Breakdown
    st.subheader("Threat Category Distribution & Evaluation Breakdown")
    st.markdown(
        "Empirical performance distribution across the 4 OWASP vulnerability families "
        "(<em>SQLi</em>, <em>XSS</em>, <em>Path Traversal</em>, <em>SSRF</em>). "
        "Strictly evaluable on baseline-confirmed probes."
    )

    def normalize_family(f: str) -> str:
        s = str(f).lower().strip()
        if "sql" in s:
            return "SQL Injection"
        if "xss" in s:
            return "Reflected XSS"
        if "path" in s or "traversal" in s or "lfi" in s:
            return "Path Traversal"
        if "ssrf" in s or "fetch" in s:
            return "SSRF"
        return str(f).strip() or "Other"

    eval_df_cat = valid_df.copy()
    if not eval_df_cat.empty and "family_id" in eval_df_cat.columns:
        eval_df_cat["norm_family"] = eval_df_cat["family_id"].apply(normalize_family)
        target_fams = ["SQL Injection", "Reflected XSS", "Path Traversal", "SSRF"]
        cat_metrics = []

        for fam in target_fams:
            sub = eval_df_cat[eval_df_cat["norm_family"] == fam]
            _tpb = len(sub[sub["metric_cell"] == "TP_B"])
            _fnb = len(sub[sub["metric_cell"] == "FN_B"])
            _fpb = len(sub[sub["metric_cell"] == "FP_B"])
            _tnb = len(sub[sub["metric_cell"] == "TN_B"])

            _tpd = len(sub[sub["metric_cell"] == "TP_D"])
            _fnd = len(sub[sub["metric_cell"] == "FN_D"])
            _fpd = len(sub[sub["metric_cell"] == "FP_D"])
            _tnd = len(sub[sub["metric_cell"] == "TN_D"])

            _br = (_tpb / (_tpb + _fnb) * 100) if (_tpb + _fnb) > 0 else 0.0
            _dr = (_tpd / (_tpd + _fnd) * 100) if (_tpd + _fnd) > 0 else 0.0
            _fpr_b = (_fpb / (_fpb + _tnb) * 100) if (_fpb + _tnb) > 0 else 0.0
            _fpr_d = (_fpd / (_fpd + _tnd) * 100) if (_fpd + _tnd) > 0 else 0.0

            cat_metrics.append({
                "Vulnerability Class": fam,
                "Tested Probes": len(sub),
                "Blocking Rate (BR)": f"{_br:.1f}%",
                "Detection Rate (DR)": f"{_dr:.1f}%",
                "Blocking FPR": f"{_fpr_b:.1f}%",
                "Detection FPR": f"{_fpr_d:.1f}%",
                "_br_val": _br,
                "_dr_val": _dr,
                "_fpr_b_val": _fpr_b,
                "_fpr_d_val": _fpr_d
            })

        try:
            import plotly.graph_objects as go
            fig = go.Figure(data=[
                go.Bar(name='Blocking Rate (BR)', x=target_fams, y=[c["_br_val"] for c in cat_metrics], marker_color='#10b981'),
                go.Bar(name='Detection Rate (DR)', x=target_fams, y=[c["_dr_val"] for c in cat_metrics], marker_color='#0284c7'),
                go.Bar(name='Blocking FPR (FPR_B)', x=target_fams, y=[c["_fpr_b_val"] for c in cat_metrics], marker_color='#ef4444'),
                go.Bar(name='Detection FPR (FPR_D)', x=target_fams, y=[c["_fpr_d_val"] for c in cat_metrics], marker_color='#f97316')
            ])
            fig.update_layout(
                barmode='group',
                height=320,
                margin=dict(l=20, r=20, t=25, b=25),
                yaxis=dict(title='Percentage (%)', range=[0, 105]),
                legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
                plot_bgcolor='rgba(248,250,252,0.6)',
                paper_bgcolor='rgba(0,0,0,0)'
            )
            st.plotly_chart(fig, use_container_width=True)
        except Exception:
            pass

        cat_table_df = pd.DataFrame(cat_metrics)[[
            "Vulnerability Class", "Tested Probes", "Blocking Rate (BR)",
            "Detection Rate (DR)", "Blocking FPR", "Detection FPR"
        ]]
        st.dataframe(cat_table_df, use_container_width=True, hide_index=True)

    st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)

    # 6. Population Breakdown & Validity Classification (Table 4.6)
    st.subheader("Population Breakdown & Validity Classification")
    st.markdown(
        "Strict verification of attempted cases conforming to Table 4.6. "
        "Inconclusive and invalid cases are strictly isolated from the evaluation rate denominators."
    )

    total_attempted = len(eval_df)
    total_evaluable = len(valid_df[valid_df["verdict"] != "INCONCLUSIVE"])
    total_inconclusive = len(eval_df[eval_df["verdict"] == "INCONCLUSIVE"])
    total_invalid = sum(1 for v in eval_df["validity"] if str(v).startswith("E_"))

    p1, p2, p3, p4 = st.columns(4)
    with p1:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Attempted Test Cases</div>
            <div class="metric-value">{total_attempted}</div>
            <div class="metric-subtitle">Total benchmark probes dispatched</div>
        </div>
        """, unsafe_allow_html=True)

    with p2:
        eval_pct = (total_evaluable / total_attempted * 100) if total_attempted > 0 else 0.0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Valid & Evaluable Units</div>
            <div class="metric-value">{total_evaluable}</div>
            <div class="metric-subtitle">{eval_pct:.1f}% of total population</div>
        </div>
        """, unsafe_allow_html=True)

    with p3:
        inconc_pct = (total_inconclusive / total_attempted * 100) if total_attempted > 0 else 0.0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Inconclusive Denials</div>
            <div class="metric-value">{total_inconclusive}</div>
            <div class="metric-subtitle">{inconc_pct:.1f}% unconfirmed attribution</div>
        </div>
        """, unsafe_allow_html=True)

    with p4:
        inv_pct = (total_invalid / total_attempted * 100) if total_attempted > 0 else 0.0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-title">Execution Anomalies</div>
            <div class="metric-value">{total_invalid}</div>
            <div class="metric-subtitle">{inv_pct:.1f}% telemetry/correlation errors</div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    v_taxonomy = {
        "VALID": {
            "classification": "Valid Evaluable",
            "desc": "Conforms strictly to 3-tier correlation criteria across Client, WAF, and Oracle."
        },
        "I_UNATTRIBUTED": {
            "classification": "Inconclusive",
            "desc": "Client-observed denial attributable to neither the WAF nor the application."
        },
        "I_BASELINE_CONFLICT": {
            "classification": "Inconclusive",
            "desc": "Malicious probe exhibited no effect in State 1 baseline harness."
        },
        "I_UNSTABLE": {
            "classification": "Inconclusive",
            "desc": "Disagreement across repeated test runs violating stability rule."
        },
        "E_CORRELATION": {
            "classification": "Execution Error",
            "desc": "Missing X-Request-ID correlation header across telemetry tiers."
        },
        "E_MISSING_WAF_LOG": {
            "classification": "Execution Error",
            "desc": "Observed HTTP 403 status without attributable ModSecurity JSON audit log entry."
        }
    }

    v_counts = eval_df["validity"].value_counts().reset_index()
    v_counts.columns = ["validity", "count"]
    v_rows = []
    for _, row in v_counts.iterrows():
        val = str(row["validity"])
        cnt = int(row["count"])
        pct = (cnt / total_attempted * 100) if total_attempted > 0 else 0.0
        tax = v_taxonomy.get(val, {"classification": "Other", "desc": "Custom classification"})
        v_rows.append({
            "Validity Code": val,
            "Classification": tax["classification"],
            "Count": cnt,
            "Share (%)": f"{pct:.1f}%",
            "Methodological Definition (Table 4.6 & Section 5.2)": tax["desc"]
        })

    breakdown_df = pd.DataFrame(v_rows)
    st.dataframe(breakdown_df, use_container_width=True, hide_index=True)

else:
    st.markdown("""
    <div class="forensic-box" style="text-align: center; padding: 2rem;">
        <div style="font-weight: 600; font-size: 1.1rem; color: #0f172a; margin-bottom: 6px;">
            No Benchmark Records Available
        </div>
        <div style="font-size: 0.88rem; color: #64748b;">
            No telemetry records were found in the database or sample dataset.
            Start Docker Compose services or execute the benchmark runner to populate evaluation metrics.
        </div>
    </div>
    """, unsafe_allow_html=True)
