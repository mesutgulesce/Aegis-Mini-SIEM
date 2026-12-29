"""Aegis Mini SIEM — Streamlit Application Entry Point."""

from __future__ import annotations

import streamlit as st

from core.config import APP_NAME, APP_VERSION
from core.realtime import get_realtime_monitor
from dashboard.styles import inject_soc_theme
from dashboard.views.incidents import render_incidents
from dashboard.views.log_explorer import render_log_explorer
from dashboard.views.overview import render_overview
from dashboard.views.realtime import render_realtime_monitoring
from dashboard.views.reports import render_reports
from dashboard.views.settings import render_settings
from dashboard.views.threat_detection import render_threat_detection
from database.db import SIEMDatabase

NAV_ITEMS = [
    "Overview",
    "Real-Time Monitoring",
    "Log Explorer",
    "Threat Detection",
    "Incidents",
    "Reports",
    "Settings",
]


def get_database() -> SIEMDatabase:
    if "siem_db" not in st.session_state:
        st.session_state["siem_db"] = SIEMDatabase()
    return st.session_state["siem_db"]


def main() -> None:
    st.set_page_config(
        page_title=f"{APP_NAME} — SOC Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_soc_theme()
    db = get_database()
    monitor = get_realtime_monitor(db)
    stats = db.get_dashboard_stats()
    live_running = monitor.is_running
    live_label = "Live: ON" if live_running else "Live: OFF"
    live_color = "#3D7A5F" if live_running else "#6E7787"

    with st.sidebar:
        st.markdown(
            f"""
            <div class="siem-brand">
                <div class="siem-brand-title">🛡️ {APP_NAME}</div>
                <div class="siem-brand-sub">Security Operations Center</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        page = st.radio(
            "Navigation",
            options=NAV_ITEMS,
            index=0,
            label_visibility="visible",
        )

        st.markdown(
            f"""
            <div class="sidebar-status">
                <div><span class="status-dot" style="background-color:{live_color};"></span><strong>Engine Online</strong> &nbsp; ({live_label})</div>
                <div style="margin-top:0.35rem;">
                    Logs: <strong>{stats['total_logs']:,}</strong> &nbsp;|&nbsp;
                    Open Alerts: <strong>{stats['status_counts']['Open']:,}</strong>
                </div>
                <div style="margin-top:0.2rem; color:#64748B;">Bound: 127.0.0.1 (local only)</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if page == "Overview":
        render_overview(db)
    elif page == "Real-Time Monitoring":
        render_realtime_monitoring(db)
    elif page == "Log Explorer":
        render_log_explorer(db)
    elif page == "Threat Detection":
        render_threat_detection(db)
    elif page == "Incidents":
        render_incidents(db)
    elif page == "Reports":
        render_reports(db)
    elif page == "Settings":
        render_settings(db)


if __name__ == "__main__":
    main()
