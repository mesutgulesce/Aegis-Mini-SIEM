"""Overview SOC dashboard view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from collectors.manager import load_demo_data
from core.config import SEVERITIES, SEVERITY_COLORS
from dashboard.components import (
    apply_dark_plotly_layout,
    render_alert_card,
    render_kpi_card,
    render_page_header,
)
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db


def render_overview(db: SIEMDatabase) -> None:
    render_page_header(
        "SOC Overview",
        "Real-time posture summary of ingested logs, threat detections, and active incidents",
    )

    stats = db.get_dashboard_stats()
    if stats["total_logs"] == 0:
        st.info(
            "No security logs are currently loaded. Load the bundled synthetic demo dataset "
            "with one click, or upload your own CSV, JSON, or Linux auth.log files in Log Explorer."
        )
        col_btn, _ = st.columns([1.2, 3])
        with col_btn:
            if st.button("Load Demo Data & Run Detection", type="primary", use_container_width=True):
                results = load_demo_data(db)
                det = run_detection_on_db(db)
                total_imported = sum(r.imported_count for r in results)
                st.success(
                    f"Loaded {total_imported} demo log events and created {det['new_alerts_created']} security alerts."
                )
                st.rerun()
        return

    sev = stats["severity_counts"]
    status_counts = stats["status_counts"]

    # Row 1: Primary KPIs
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card("Total Logs", f"{stats['total_logs']:,}", "Normalized events", "#8B2635")
    with c2:
        render_kpi_card(
            "Security Alerts",
            f"{stats['total_alerts']:,}",
            f"{status_counts['Open']} open",
            "#C96A29",
        )
    with c3:
        render_kpi_card(
            "Failed Logins",
            f"{stats['failed_logins']:,}",
            "Auth failures",
            "#B7922B",
        )
    with c4:
        render_kpi_card(
            "Suspicious IPs",
            f"{stats['suspicious_ips']:,}",
            "Unique alert sources",
            "#C0392B",
        )
    with c5:
        render_kpi_card(
            "Critical / High",
            f"{sev['Critical']} / {sev['High']}",
            f"Med: {sev['Medium']}  •  Low: {sev['Low']}",
            "#C0392B",
        )

    # Row 2: Severity Distribution Strip
    sc1, sc2, sc3, sc4 = st.columns(4)
    for col, level in zip((sc1, sc2, sc3, sc4), SEVERITIES):
        with col:
            render_kpi_card(
                f"{level} Alerts",
                sev[level],
                f"{(sev[level] / stats['total_alerts'] * 100):.0f}% of total" if stats["total_alerts"] else "0%",
                SEVERITY_COLORS[level],
            )

    # Row 3: Charts
    logs = db.get_logs(limit=5000)
    alerts = db.get_alerts(limit=500)

    chart_left, chart_right = st.columns([1.8, 1])

    with chart_left:
        st.markdown("#### Events Over Time")
        if logs:
            df_logs = pd.DataFrame(logs)
            df_logs["dt"] = pd.to_datetime(df_logs["timestamp"], errors="coerce")
            df_logs["hour"] = df_logs["dt"].dt.floor("h")
            df_logs["category"] = df_logs["status"].map(
                lambda s: "Failed / Warning" if s in {"failure", "warning"} else "Normal / Other"
            )
            grouped = (
                df_logs.groupby(["hour", "category"], as_index=False)
                .size()
                .rename(columns={"size": "count"})
            )
            fig_time = px.bar(
                grouped,
                x="hour",
                y="count",
                color="category",
                color_discrete_map={
                    "Failed / Warning": "#C0392B",
                    "Normal / Other": "#526073",
                },
                barmode="stack",
            )
            fig_time.update_layout(xaxis_title="", yaxis_title="Events", legend_title="")
            apply_dark_plotly_layout(fig_time, height=320)
            st.plotly_chart(fig_time, use_container_width=True)

    with chart_right:
        st.markdown("#### Severity Distribution")
        values = [sev[s] for s in SEVERITIES]
        if sum(values) > 0:
            fig_sev = go.Figure(
                data=[
                    go.Pie(
                        labels=list(SEVERITIES),
                        values=values,
                        hole=0.58,
                        marker=dict(colors=[SEVERITY_COLORS[s] for s in SEVERITIES]),
                        textinfo="label+value",
                    )
                ]
            )
            fig_sev.update_layout(showlegend=False)
            apply_dark_plotly_layout(fig_sev, height=320)
            st.plotly_chart(fig_sev, use_container_width=True)
        else:
            st.caption("No alerts detected yet. Run Threat Detection to populate severity metrics.")

    # Row 4: Top Active IPs & Recent Alerts
    bottom_left, bottom_right = st.columns([1.15, 1.35])

    with bottom_left:
        st.markdown("#### Most Active IP Addresses")
        if logs:
            df_ip = pd.DataFrame(logs)
            df_ip = df_ip[df_ip["ip_address"].notna() & (df_ip["ip_address"] != "")]
            if not df_ip.empty:
                ip_summary = (
                    df_ip.groupby("ip_address")
                    .agg(
                        total=("id", "count"),
                        failures=("status", lambda s: (s == "failure").sum()),
                    )
                    .sort_values("total", ascending=False)
                    .head(10)
                    .reset_index()
                )
                fig_ip = go.Figure()
                fig_ip.add_trace(
                    go.Bar(
                        y=ip_summary["ip_address"],
                        x=ip_summary["failures"],
                        name="Failures",
                        orientation="h",
                        marker_color="#C0392B",
                    )
                )
                fig_ip.add_trace(
                    go.Bar(
                        y=ip_summary["ip_address"],
                        x=ip_summary["total"] - ip_summary["failures"],
                        name="Other Events",
                        orientation="h",
                        marker_color="#526073",
                    )
                )
                fig_ip.update_layout(
                    barmode="stack",
                    yaxis=dict(autorange="reversed"),
                    xaxis_title="Log Count",
                )
                apply_dark_plotly_layout(fig_ip, height=320)
                st.plotly_chart(fig_ip, use_container_width=True)
            else:
                st.caption("No IP addresses found in ingested logs.")

    with bottom_right:
        st.markdown("#### Recent Security Alerts")
        if alerts:
            for alert in alerts[:5]:
                render_alert_card(alert)
        else:
            st.caption("No alerts currently stored. Visit Threat Detection to scan logs.")
