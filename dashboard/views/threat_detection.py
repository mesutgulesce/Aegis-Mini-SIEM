"""Threat Detection view: rule overview, threshold tuning, and engine execution."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from core.config import SEVERITIES
from dashboard.components import apply_dark_plotly_layout, render_alert_card, render_page_header
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db


def render_threat_detection(db: SIEMDatabase) -> None:
    render_page_header(
        "Threat Detection",
        "Explainable rule-based analytics engine with configurable detection thresholds",
    )

    settings = db.get_settings()

    col_run, col_info = st.columns([1.2, 2.8])
    with col_run:
        if st.button("Run Detection Engine Now", type="primary", use_container_width=True):
            result = run_detection_on_db(db)
            st.success(
                f"Scanned **{result['logs_scanned']}** logs • "
                f"Evaluated **{result['alerts_evaluated']}** alert match(es) • "
                f"Created **{result['new_alerts_created']}** new alert(s)."
            )
    with col_info:
        st.caption(
            "Detection runs deterministically against normalized logs in SQLite. "
            "Repeated runs are deduplicated via alert fingerprints so existing incident states and notes are preserved."
        )

    tab_rules, tab_results = st.tabs(["Rule Configuration", "Detected Threats Summary"])

    with tab_rules:
        with st.form("rule_config_form"):
            st.markdown("##### RULE-001 · Brute Force Detection")
            r1a, r1b, r1c, r1d = st.columns(4)
            bf_enabled = r1a.checkbox("Enabled", value=bool(settings["brute_force_enabled"]), key="bf_en")
            bf_thresh = r1b.number_input("Failed logins threshold", 2, 100, int(settings["brute_force_threshold"]), key="bf_th")
            bf_win = r1c.number_input("Time window (min)", 1, 120, int(settings["brute_force_window_minutes"]), key="bf_win")
            bf_sev = r1d.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(settings["brute_force_severity"]), key="bf_sev")

            st.divider()
            st.markdown("##### RULE-002 · Password Spraying Detection")
            r2a, r2b, r2c, r2d = st.columns(4)
            ps_enabled = r2a.checkbox("Enabled", value=bool(settings["password_spray_enabled"]), key="ps_en")
            ps_thresh = r2b.number_input("Distinct users threshold", 2, 50, int(settings["password_spray_user_threshold"]), key="ps_th")
            ps_win = r2c.number_input("Time window (min)", 1, 180, int(settings["password_spray_window_minutes"]), key="ps_win")
            ps_sev = r2d.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(settings["password_spray_severity"]), key="ps_sev")

            st.divider()
            st.markdown("##### RULE-003 · Suspicious Login After Failures")
            r3a, r3b, r3c, r3d = st.columns(4)
            sl_enabled = r3a.checkbox("Enabled", value=bool(settings["suspicious_login_enabled"]), key="sl_en")
            sl_thresh = r3b.number_input("Prior failures threshold", 1, 50, int(settings["suspicious_login_fail_threshold"]), key="sl_th")
            sl_win = r3c.number_input("Time window (min)", 1, 120, int(settings["suspicious_login_window_minutes"]), key="sl_win")
            sl_sev = r3d.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(settings["suspicious_login_severity"]), key="sl_sev")

            st.divider()
            st.markdown("##### RULE-004 · Off-Hours Successful Login")
            r4a, r4b, r4c, r4d = st.columns(4)
            oh_enabled = r4a.checkbox("Enabled", value=bool(settings["off_hours_enabled"]), key="oh_en")
            oh_start = r4b.number_input("Off-hours start (UTC hour)", 0, 23, int(settings["off_hours_start"]), key="oh_st")
            oh_end = r4c.number_input("Off-hours end (UTC hour)", 0, 23, int(settings["off_hours_end"]), key="oh_end")
            oh_sev = r4d.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(settings["off_hours_severity"]), key="oh_sev")

            st.divider()
            st.markdown("##### RULE-005 · Unusual & Privileged Account Activity")
            r5a, r5b, r5c, r5d = st.columns(4)
            ua_enabled = r5a.checkbox("Enabled", value=bool(settings["unusual_activity_enabled"]), key="ua_en")
            ua_thresh = r5b.number_input("Privileged fail threshold", 2, 50, int(settings["privileged_fail_threshold"]), key="ua_th")
            ua_win = r5c.number_input("Time window (min)", 1, 180, int(settings["privileged_window_minutes"]), key="ua_win")
            ua_sev = r5d.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(settings["unusual_activity_severity"]), key="ua_sev")

            priv_text = st.text_input(
                "Privileged accounts (comma-separated)",
                value=", ".join(settings.get("privileged_accounts", [])),
            )
            eids_text = st.text_input(
                "High-risk Windows Event IDs (comma-separated)",
                value=", ".join(settings.get("high_risk_event_ids", [])),
            )

            submitted = st.form_submit_button("Save Rule Thresholds", type="primary")
            if submitted:
                db.save_settings(
                    {
                        "brute_force_enabled": bf_enabled,
                        "brute_force_threshold": int(bf_thresh),
                        "brute_force_window_minutes": int(bf_win),
                        "brute_force_severity": bf_sev,
                        "password_spray_enabled": ps_enabled,
                        "password_spray_user_threshold": int(ps_thresh),
                        "password_spray_window_minutes": int(ps_win),
                        "password_spray_severity": ps_sev,
                        "suspicious_login_enabled": sl_enabled,
                        "suspicious_login_fail_threshold": int(sl_thresh),
                        "suspicious_login_window_minutes": int(sl_win),
                        "suspicious_login_severity": sl_sev,
                        "off_hours_enabled": oh_enabled,
                        "off_hours_start": int(oh_start),
                        "off_hours_end": int(oh_end),
                        "off_hours_severity": oh_sev,
                        "unusual_activity_enabled": ua_enabled,
                        "privileged_fail_threshold": int(ua_thresh),
                        "privileged_window_minutes": int(ua_win),
                        "unusual_activity_severity": ua_sev,
                        "privileged_accounts": [x.strip() for x in priv_text.split(",") if x.strip()],
                        "high_risk_event_ids": [x.strip() for x in eids_text.split(",") if x.strip()],
                    }
                )
                st.success("Detection thresholds saved to SQLite. Run the engine to apply them to existing logs.")

    with tab_results:
        alerts = db.get_alerts(limit=500)
        if not alerts:
            st.info("No alerts detected yet. Click 'Run Detection Engine Now' to analyze ingested logs.")
            return

        df = pd.DataFrame(alerts)
        grouped = (
            df.groupby(["rule_id", "event_type"], as_index=False)
            .size()
            .rename(columns={"size": "count"})
            .sort_values("count", ascending=False)
        )
        fig = px.bar(
            grouped,
            x="count",
            y="event_type",
            color="rule_id",
            orientation="h",
            labels={"count": "Alerts", "event_type": "", "rule_id": "Rule"},
        )
        fig.update_layout(yaxis=dict(autorange="reversed"))
        apply_dark_plotly_layout(fig, height=320)
        st.plotly_chart(fig, use_container_width=True)

        st.markdown("##### Latest Alert Triggered")
        for alert in alerts[:8]:
            render_alert_card(alert)
