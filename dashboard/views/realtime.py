"""Real-Time Monitoring view: live Windows Event Log collection controls and telemetry."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.config import ORIGIN_LABELS, WINDOWS_LOG_CHANNELS
from core.realtime import RealtimeMonitor, get_realtime_monitor
from dashboard.components import render_alert_card, render_kpi_card, render_page_header
from database.db import SIEMDatabase


def _render_live_telemetry(db: SIEMDatabase, monitor: RealtimeMonitor) -> None:
    status = monitor.get_status()
    origin_counts = db.get_origin_counts()
    running = status["running"]

    # KPI Row
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            "Monitor Status",
            "ACTIVE" if running else "STOPPED",
            f"Poll: {status['poll_interval_seconds']}s  •  Cycles: {status['total_cycles']}",
            "#3D7A5F" if running else "#64748B",
        )
    with k2:
        render_kpi_card(
            "Windows Live Logs",
            f"{status['total_live_logs_db']:,}",
            f"+{status['total_collected_session']} this session",
            "#8B2635",
        )
    with k3:
        last_ok = status["last_success_time"] or "—"
        render_kpi_card(
            "Last Successful Poll",
            last_ok.split("T")[-1] if "T" in last_ok else last_ok,
            last_ok.split("T")[0] if "T" in last_ok else "Not polled yet",
            "#64748B",
        )
    with k4:
        render_kpi_card(
            "Collector Latency",
            f"{status['last_latency_ms']:.0f} ms",
            f"Alerts (session): {status['total_new_alerts_session']}",
            "#B7922B" if status["last_latency_ms"] > 3000 else "#3D7A5F",
        )

    # Origin breakdown strip
    o1, o2, o3 = st.columns(3)
    with o1:
        render_kpi_card(ORIGIN_LABELS["windows_live"], f"{origin_counts.get('windows_live', 0):,}", "Real-time collector", "#8B2635")
    with o2:
        render_kpi_card(ORIGIN_LABELS["manual_import"], f"{origin_counts.get('manual_import', 0):,}", "Uploaded CSV / JSON / Log", "#64748B")
    with o3:
        render_kpi_card(ORIGIN_LABELS["demo"], f"{origin_counts.get('demo', 0):,}", "Bundled synthetic logs", "#B7922B")

    # Errors / permission hints
    if status["errors"]:
        for err in status["errors"]:
            st.warning(err)

    # Channel status table
    st.markdown("#### Monitored Windows Channels")
    channel_rows = []
    for ch in status["channels"]:
        ch_status = status["channel_status"].get(ch, "Idle (not polled yet)")
        if ch == "Security" and not status["is_admin"] and ch_status.startswith("Idle"):
            ch_status = "Requires Admin"
        channel_rows.append(
            {
                "Channel": ch,
                "Status": ch_status,
                "Last RecordId Checkpoint": status["checkpoints"].get(ch, 0),
                "Mode": "Read-only polling",
            }
        )
    st.dataframe(pd.DataFrame(channel_rows), use_container_width=True, hide_index=True)

    # Recent live events & alerts
    left, right = st.columns([1.35, 1])
    with left:
        st.markdown("#### Latest Live Events (Windows Live)")
        live_logs = db.get_logs(origin="windows_live", limit=25)
        if live_logs:
            df_live = pd.DataFrame(live_logs)[
                ["timestamp", "source_type", "event_id", "event_type", "username", "ip_address", "status", "message"]
            ]
            st.dataframe(df_live, use_container_width=True, height=340, hide_index=True)
        else:
            st.info("No live Windows events collected yet. Click **Start Monitoring** or **Poll Once Now**.")

    with right:
        st.markdown("#### Recent Security Alerts")
        recent_alerts = db.get_alerts(limit=5)
        if recent_alerts:
            for alert in recent_alerts:
                render_alert_card(alert)
        else:
            st.caption("No security alerts generated yet.")


def render_realtime_monitoring(db: SIEMDatabase) -> None:
    render_page_header(
        "Real-Time Monitoring",
        "Read-only live collection from local Windows Event Log channels with checkpoint persistence",
    )

    monitor = get_realtime_monitor(db)
    status = monitor.get_status()

    if not status["is_admin"]:
        st.info(
            "Running **without Administrator privileges**: `Application` and `System` channels "
            "can be monitored live right now. To include the `Security` channel (4624/4625/4720/etc.), "
            "launch Streamlit from an Administrator PowerShell window."
        )

    # Controls Panel
    c1, c2, c3, c4 = st.columns([1.8, 1, 1, 1])
    with c1:
        default_channels = status["channels"] or list(WINDOWS_LOG_CHANNELS)
        selected_channels = st.multiselect(
            "Windows Channels",
            options=list(WINDOWS_LOG_CHANNELS),
            default=[c for c in default_channels if c in WINDOWS_LOG_CHANNELS],
        )
    with c2:
        poll_interval = st.number_input(
            "Poll Interval (s)",
            min_value=5,
            max_value=60,
            value=int(status["poll_interval_seconds"]),
            step=1,
        )
    with c3:
        st.write("")
        if not status["running"]:
            if st.button("Start Monitoring", type="primary", use_container_width=True, disabled=not selected_channels):
                monitor.configure(poll_interval_seconds=int(poll_interval), channels=selected_channels)
                monitor.start()
                st.success("Real-time monitoring started.")
                st.rerun()
        else:
            if st.button("Stop Monitoring", type="secondary", use_container_width=True):
                monitor.stop()
                st.info("Real-time monitoring stopped.")
                st.rerun()
    with c4:
        st.write("")
        if st.button("Poll Once Now", use_container_width=True, disabled=not selected_channels):
            monitor.configure(poll_interval_seconds=int(poll_interval), channels=selected_channels)
            res = monitor.run_once()
            st.success(
                f"Poll finished — Imported: **{res['imported']}**, "
                f"Duplicates: **{res['duplicates']}**, "
                f"New alerts: **{res['new_alerts']}**."
            )
            st.rerun()

    auto_refresh = st.toggle(
        "Auto-refresh dashboard while monitoring is active",
        value=status["running"],
    )

    if auto_refresh and status["running"] and hasattr(st, "fragment"):
        refresh_sec = max(5, int(poll_interval))

        @st.fragment(run_every=refresh_sec)
        def _auto_section() -> None:
            _render_live_telemetry(db, monitor)

        _auto_section()
    else:
        _render_live_telemetry(db, monitor)
