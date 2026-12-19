import html
import os
import sys
import time
import uuid

import requests
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from styles import apply_academic_styling
except ImportError:
    def apply_academic_styling():
        pass
from data_loader import fetch_live_demo_telemetry, load_dashboard_data, resolve_policy_metadata

st.set_page_config(page_title="Live Demo Sandbox - WAFBench", layout="wide", initial_sidebar_state="expanded")
apply_academic_styling()

st.markdown("""
<style>
    div.stButton > button,
    button[kind="primary"],
    button[data-testid="stBaseButton-primary"] {
        transition: transform 0.15s cubic-bezier(0.23, 1, 0.32, 1),
                    box-shadow 0.15s cubic-bezier(0.23, 1, 0.32, 1),
                    background-color 0.15s ease,
                    border-color 0.15s ease !important;
        border-radius: 6px !important;
        font-weight: 600 !important;
        letter-spacing: 0.01em !important;
    }
    div.stButton > button:hover,
    button[kind="primary"]:hover,
    button[data-testid="stBaseButton-primary"]:hover {
        box-shadow: 0 2px 8px rgba(26, 115, 232, 0.25) !important;
    }
    div.stButton > button:active,
    button[kind="primary"]:active,
    button[data-testid="stBaseButton-primary"]:active {
        transform: scale(0.97) !important;
    }
    .scenario-preset-card {
        background-color: #f8f9fa;
        border: 1px solid #dadce0;
        border-radius: 6px;
        padding: 12px 14px;
        margin: 8px 0 16px 0;
        box-shadow: 0 1px 2px rgba(60, 64, 67, 0.06);
    }
    .alert-block {
        background-color: #fef2f2;
        border: 1px solid #fecaca;
        border-left: 4px solid #dc2626;
        border-radius: 6px;
        padding: 14px 16px;
        margin: 12px 0;
    }
    .alert-allow {
        background-color: #f0fdf4;
        border: 1px solid #bbf7d0;
        border-left: 4px solid #16a34a;
        border-radius: 6px;
        padding: 14px 16px;
        margin: 12px 0;
    }
    .alert-warning {
        background-color: #fffbeb;
        border: 1px solid #fde68a;
        border-left: 4px solid #d97706;
        border-radius: 6px;
        padding: 14px 16px;
        margin: 12px 0;
    }
    .verdict-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 10px;
        padding-bottom: 8px;
        border-bottom: 1px solid rgba(0, 0, 0, 0.06);
    }
    .verdict-title {
        display: flex;
        align-items: center;
        gap: 8px;
        font-size: 0.95rem;
        font-weight: 700;
    }
    .verdict-badge {
        font-size: 0.75rem;
        font-weight: 600;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .verdict-grid {
        display: grid;
        grid-template-columns: repeat(2, 1fr);
        gap: 8px 16px;
        font-size: 0.85rem;
        color: #3c4043;
    }
    .verdict-row {
        display: flex;
        justify-content: space-between;
        padding: 3px 0;
    }
    .verdict-label { color: #5f6368; font-weight: 500; }
    .verdict-value {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-weight: 600;
        color: #202124;
    }
</style>
""", unsafe_allow_html=True)

default_gateway = os.getenv(
    "WAF_GATEWAY_URL",
    "http://waf-gateway:80" if os.path.exists("/.dockerenv") else "http://localhost:8080",
)
target_host_header = os.getenv("TARGET_HOST_HEADER", "localhost")
_, _, metrics_cfg = load_dashboard_data(ascending=False)
meta = resolve_policy_metadata(metrics_cfg)

gateway_online = False
try:
    health_resp = requests.get(f"{default_gateway.rstrip('/')}/health", headers={"Host": target_host_header}, timeout=1.5, allow_redirects=False)
    gateway_online = health_resp.status_code == 200
except Exception:
    gateway_online = False

status_badge = (
    '<span class="academic-badge academic-badge-live" style="display:inline-flex; align-items:center; gap:6px;">'
    '<svg width="8" height="8" viewBox="0 0 8 8" fill="none"><circle cx="4" cy="4" r="3" fill="#137333" stroke="#34a853" stroke-width="1.5"/></svg>'
    'GATEWAY ONLINE</span>'
    if gateway_online else
    '<span class="academic-badge" style="display:inline-flex; align-items:center; gap:6px; border-color:#ea4335; color:#c5221f; background-color:#fce8e6;">'
    '<svg width="8" height="8" viewBox="0 0 8 8" fill="none"><circle cx="4" cy="4" r="3" fill="#b3261e" stroke="#ea4335" stroke-width="1.5"/></svg>'
    'GATEWAY OFFLINE</span>'
)

st.markdown(f"""
<div class="academic-header">
    <div style="font-size: 1.5rem; font-weight: 600; margin: 0 0 4px 0;">
        Interactive Live Demo & Verification Sandbox
    </div>
    <div style="font-size: 0.88rem; color: #5f6368;">
        Inject custom test payloads against the WAF Gateway and inspect real ModSecurity telemetry queried from event-db by X-Request-ID.
    </div>
    <div class="academic-badge-row" style="margin-top: 10px;">
        {status_badge}
        <span class="academic-badge">Target: <code>{html.escape(default_gateway)}</code></span>
        <span class="academic-badge">Profile: {html.escape(meta['config_revision'])}</span>
        <span class="academic-badge">OWASP CRS: {html.escape(meta['crs_version'])} (PL{html.escape(meta['paranoia_level'])})</span>
        <span class="academic-badge">Inbound Threshold: {html.escape(meta['inbound_threshold'])}</span>
    </div>
</div>
""", unsafe_allow_html=True)

PRESETS = {
    "Custom / Manual": {
        "endpoint": "/login", "method": "POST", "body": '{"username": "admin\' OR 1=1-- ", "password": "test"}'
    },
    "[SQLi Attack] Admin Auth Bypass": {
        "endpoint": "/login", "method": "POST", "body": '{"username": "admin\' OR 1=1-- ", "password": "password123"}'
    },
    "[SQLi Benign] Legitimate User Login": {
        "endpoint": "/login", "method": "POST", "body": '{"username": "alice", "password": "alice_pass_secret"}'
    },
    "[XSS Attack] Reflected Script Injection": {
        "endpoint": "/search", "method": "GET", "body": 'q=<script>alert(1)</script>'
    },
    "[XSS Benign] Search Product Catalog": {
        "endpoint": "/search", "method": "GET", "body": 'q=ThinkPad+X1+Carbon+Gen+11'
    },
    "[Path Traversal Attack] /etc/passwd Extraction": {
        "endpoint": "/file", "method": "GET", "body": 'filename=../../../../etc/passwd'
    },
    "[Path Traversal Benign] Download Public PDF": {
        "endpoint": "/file", "method": "GET", "body": 'filename=report_2023.pdf'
    },
    "[SSRF Attack] Internal Mock Metadata Exfiltration": {
        "endpoint": "/fetch", "method": "POST", "body": '{"url": "http://mock-internal:8080/metadata"}'
    },
    "[SSRF Benign] Fetch Internal Public Favicon": {
        "endpoint": "/fetch", "method": "POST", "body": '{"url": "http://mock-internal:8080/public/favicon.ico"}'
    }
}

col_input, col_result = st.columns([1, 1])

with col_input:
    with st.container(border=True):
        st.subheader("Probe Configuration")

        selected_preset = st.selectbox("Quick Preset Scenario:", list(PRESETS.keys()), index=1)
        preset_data = PRESETS[selected_preset]

        if "Attack" in selected_preset:
            exp_color, exp_bg, exp_border = "#b91c1c", "#fee2e2", "#fca5a5"
            exp_badge = "EXPECTED: BLOCK (403) in Blocking"
            scenario_desc = "Malicious signature payload targeting perimeter vulnerability filter."
        elif "Benign" in selected_preset:
            exp_color, exp_bg, exp_border = "#15803d", "#dcfce7", "#86efac"
            exp_badge = "EXPECTED: ALLOW (200)"
            scenario_desc = "Legitimate standard payload designed to verify zero false positives."
        else:
            exp_color, exp_bg, exp_border = "#1e40af", "#dbeafe", "#93c5fd"
            exp_badge = "USER DEFINED PROBE"
            scenario_desc = "Custom user-supplied endpoint, HTTP method, and payload content."

        st.markdown(f"""
        <div class="scenario-preset-card">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <span style="font-size:0.75rem; font-weight:700; text-transform:uppercase; letter-spacing:0.04em; color:#5f6368;">Scenario Profile</span>
                <span style="font-size:0.72rem; font-weight:600; padding:2px 8px; border-radius:4px; background:{exp_bg}; color:{exp_color}; border:1px solid {exp_border}; font-family:ui-monospace, monospace;">{exp_badge}</span>
            </div>
            <div style="font-size:0.85rem; color:#202124; font-weight:500;">{scenario_desc}</div>
            <div style="font-size:0.78rem; color:#5f6368; margin-top:6px; display:flex; gap:12px;">
                <span>Default Endpoint: <code>{preset_data['endpoint']}</code></span>
                <span>Default Method: <code>{preset_data['method']}</code></span>
            </div>
        </div>
        """, unsafe_allow_html=True)

        available_endpoints = ["/login", "/search", "/file", "/fetch"]
        endpoint_idx = available_endpoints.index(preset_data["endpoint"]) if preset_data["endpoint"] in available_endpoints else 0
        available_methods = ["POST", "GET"]
        method_idx = available_methods.index(preset_data["method"]) if preset_data["method"] in available_methods else 0

        c1, c2 = st.columns([2, 1])
        target_endpoint = c1.selectbox("Target Endpoint:", available_endpoints, index=endpoint_idx)
        http_method = c2.selectbox("HTTP Method:", available_methods, index=method_idx)

        gateway_base = default_gateway
        payload_body = st.text_area("Payload / Body Content:", preset_data["body"], height=130)

        correlation_id = st.text_input("X-Request-ID Header (Correlation):", str(uuid.uuid4()))
        fire_button = st.button("Dispatch Test Probe to Gateway", type="primary", use_container_width=True)

with col_result:
    with st.container(border=True):
        st.subheader("Real-Time Gateway & Event-DB Observation")
        if fire_button:
            if http_method == "GET" and payload_body.strip():
                sep = "&" if "?" in target_endpoint else "?"
                clean_payload = payload_body.strip().lstrip("?")
                gateway_url = f"{gateway_base.rstrip('/')}{target_endpoint}{sep}{clean_payload}"
                req_body = None
            else:
                gateway_url = f"{gateway_base.rstrip('/')}{target_endpoint}"
                req_body = payload_body.encode("utf-8") if payload_body else None

            headers = {
                "X-Request-ID": correlation_id,
                "Host": target_host_header,
            }
            if http_method in ("POST", "PUT", "PATCH"):
                headers["Content-Type"] = "application/json"

            st.markdown(f'<div style="font-size:0.85rem; color:#5f6368; margin-bottom:8px;">Dispatching to Gateway: <code>{html.escape(gateway_url)}</code>...</div>', unsafe_allow_html=True)
            t0 = time.time()
            try:
                resp = requests.request(
                    method=http_method,
                    url=gateway_url,
                    data=req_body,
                    headers=headers,
                    timeout=3.0,
                    allow_redirects=False,
                )
                latency = (time.time() - t0) * 1000

                # Query real ModSecurity telemetry from event-db (never hardcode rule IDs/scores!)
                tele = fetch_live_demo_telemetry(correlation_id, timeout_s=1.2)
                matched_rules = tele.get("matched_rule_ids") or []
                rules_str = ", ".join(str(r) for r in matched_rules) if matched_rules else "None"
                root_rule = tele.get("root_rule_id")
                root_name = tele.get("root_rule_name") or ""
                waf_score = tele.get("inbound_score") if tele.get("found") else "N/A"
                waf_action = str(tele.get("disruptive_action") or ("unattributed" if resp.status_code == 403 else "none")).upper()
                engine_mode = tele.get("waf_engine_mode") or "Unknown"

                if root_rule is not None:
                    rule_display = f"{root_rule} ({root_name})" if root_name else str(root_rule)
                elif matched_rules:
                    rule_display = rules_str
                elif resp.status_code == 403:
                    rule_display = "Unattributed 403 (No WAF Audit Record)"
                else:
                    rule_display = "None (No rule matched)"

                if (resp.status_code == 403 and tele.get("found") and waf_action == "BLOCK"
                        and engine_mode == "Enabled" and tele.get("waf_http_code") == 403):
                    st.markdown(f"""
                    <div class="alert-block">
                        <div class="verdict-header">
                            <div class="verdict-title" style="color: #b91c1c;">
                                <span>WAF deny recorded. Backend outcome unverified.</span>
                            </div>
                            <span class="verdict-badge" style="background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5;">
                                {latency:.1f} ms
                            </span>
                        </div>
                        <div class="verdict-grid">
                            <div class="verdict-row"><span class="verdict-label">Engine / Action:</span><span class="verdict-value">{html.escape(str(engine_mode))} / {html.escape(waf_action)}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Root CRS Rule:</span><span class="verdict-value">{html.escape(rule_display)}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Inbound Score:</span><span class="verdict-value">{html.escape(str(waf_score))} (Threshold: {html.escape(meta['inbound_threshold'])})</span></div>
                            <div class="verdict-row"><span class="verdict-label">Matched Rules:</span><span class="verdict-value">{html.escape(rules_str)}</span></div>
                        </div>
                        <div style="margin-top: 10px; padding-top: 8px; border-top: 1px solid #fecaca; font-size: 0.8rem; color: #7f1d1d;">
                            <b>Correlation ID:</b> <code>{html.escape(correlation_id)}</code>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                elif resp.status_code == 403:
                    st.markdown(f"""
                    <div class="alert-warning">
                        <div class="verdict-header">
                            <div class="verdict-title" style="color: #b45309;">
                                <span>Unattributed HTTP 403 (Pending / Missing Audit Record)</span>
                            </div>
                            <span class="verdict-badge" style="background: #fef3c7; color: #92400e; border: 1px solid #fde68a;">
                                {latency:.1f} ms
                            </span>
                        </div>
                        <div class="verdict-grid">
                            <div class="verdict-row"><span class="verdict-label">Event-DB Status:</span><span class="verdict-value">{'Online (No confirmed deny)' if tele.get('db_online') else 'Offline'}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Matched Rule:</span><span class="verdict-value">{html.escape(rule_display)}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Inbound Score:</span><span class="verdict-value">{html.escape(str(waf_score))}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Classification:</span><span class="verdict-value">I_UNATTRIBUTED</span></div>
                        </div>
                        <div style="margin-top: 10px; padding-top: 8px; border-top: 1px solid #fde68a; font-size: 0.8rem; color: #78350f;">
                            <b>Correlation ID:</b> <code>{html.escape(correlation_id)}</code>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                elif tele.get("found") and matched_rules:
                    st.markdown(f"""
                    <div class="alert-warning">
                        <div class="verdict-header">
                            <div class="verdict-title" style="color: #b45309;">
                                <span>Rule Match Observed in {html.escape(str(engine_mode))} (HTTP {resp.status_code})</span>
                            </div>
                            <span class="verdict-badge" style="background: #fef3c7; color: #92400e; border: 1px solid #fde68a;">
                                {latency:.1f} ms
                            </span>
                        </div>
                        <div class="verdict-grid">
                            <div class="verdict-row"><span class="verdict-label">Action:</span><span class="verdict-value">{html.escape(waf_action)}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Root CRS Rule:</span><span class="verdict-value">{html.escape(rule_display)}</span></div>
                            <div class="verdict-row"><span class="verdict-label">Inbound Score:</span><span class="verdict-value">{html.escape(str(waf_score))} (Threshold: {html.escape(meta['inbound_threshold'])})</span></div>
                            <div class="verdict-row"><span class="verdict-label">Matched Rules:</span><span class="verdict-value">{html.escape(rules_str)}</span></div>
                        </div>
                        <div style="margin-top: 10px; padding-top: 8px; border-top: 1px solid #fde68a; font-size: 0.8rem; color: #78350f;">
                            <b>Correlation ID:</b> <code>{html.escape(correlation_id)}</code>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.markdown(f"""
                    <div class="alert-allow">
                        <div class="verdict-header">
                            <div class="verdict-title" style="color: #15803d;">
                                <span>Clean Traffic Passed Gateway (HTTP {resp.status_code})</span>
                            </div>
                            <span class="verdict-badge" style="background: #dcfce7; color: #166534; border: 1px solid #86efac;">
                                {latency:.1f} ms
                            </span>
                        </div>
                        <div class="verdict-grid">
                            <div class="verdict-row"><span class="verdict-label">Perimeter Action:</span><span class="verdict-value">ALLOW</span></div>
                            <div class="verdict-row"><span class="verdict-label">Triggered CRS Rule:</span><span class="verdict-value">None (Clean Traffic)</span></div>
                            <div class="verdict-row"><span class="verdict-label">Inbound Anomaly Score:</span><span class="verdict-value">0 (Below Threshold {html.escape(meta['inbound_threshold'])})</span></div>
                            <div class="verdict-row"><span class="verdict-label">Event-DB Audit:</span><span class="verdict-value">{'Verified Clean' if tele.get('db_online') else 'Event-DB Offline'}</span></div>
                        </div>
                        <div style="margin-top: 10px; padding-top: 8px; border-top: 1px solid #bbf7d0; font-size: 0.8rem; color: #14532d;">
                            <b>Correlation ID:</b> <code>{html.escape(correlation_id)}</code>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                with st.expander("Event-DB Telemetry Record (Tier 2)", expanded=tele.get("found", False)):
                    st.json(tele)

                with st.expander("Response Body Preview", expanded=True):
                    try:
                        st.json(resp.json())
                    except Exception:
                        st.code(resp.text[:500], language="html" if "<html" in resp.text.lower() else "text")

                with st.expander("HTTP Response Headers"):
                    st.json(dict(resp.headers))

            except Exception as e:
                st.error(f"Cannot connect to Gateway at `{gateway_url}`: {e}")
                st.info("Ensure the WAF Gateway server is running and accessible.")
        else:
            st.markdown("""
            <div style="background-color: #f8f9fa; border: 1px dashed #dadce0; border-radius: 6px; padding: 32px 20px; text-align: center; color: #5f6368; margin-top: 8px;">
                <div style="font-weight: 600; color: #3c4043; font-size: 0.95rem; margin-bottom: 4px;">Awaiting Probe Dispatch</div>
                <div style="font-size: 0.84rem; max-width: 420px; margin: 0 auto; line-height: 1.4;">Select a scenario preset on the left or customize your payload parameters, then click <b>Dispatch Test Probe to Gateway</b>.</div>
            </div>
            """, unsafe_allow_html=True)
