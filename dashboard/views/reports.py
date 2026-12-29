"""Reporting view: date-filtered executive summary, CSV & PDF exports."""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime, timedelta

import pandas as pd
import streamlit as st

from core.config import SEVERITIES
from dashboard.components import render_kpi_card, render_page_header
from database.db import SIEMDatabase
from reports.csv_report import generate_alerts_csv, generate_logs_csv
from reports.pdf_report import generate_security_pdf


def render_reports(db: SIEMDatabase) -> None:
    render_page_header(
        "Reports",
        "Generate date-scoped executive PDF and formula-safe CSV reports",
    )

    stats = db.get_dashboard_stats()
    min_ts = stats.get("min_timestamp")
    max_ts = stats.get("max_timestamp")

    if min_ts and max_ts:
        default_start = datetime.strptime(min_ts[:10], "%Y-%m-%d").date()
        default_end = datetime.strptime(max_ts[:10], "%Y-%m-%d").date()
    else:
        default_end = date.today()
        default_start = default_end - timedelta(days=7)

    c1, c2 = st.columns(2)
    with c1:
        start_date = st.date_input("Start Date (UTC)", value=default_start)
    with c2:
        end_date = st.date_input("End Date (UTC)", value=default_end)

    if start_date > end_date:
        st.error("Start Date cannot be later than End Date.")
        return

    start_iso = f"{start_date.isoformat()}T00:00:00"
    end_iso = f"{end_date.isoformat()}T23:59:59"

    alerts = db.get_alerts(start_time=start_iso, end_time=end_iso, limit=2000)
    logs = db.get_logs(start_time=start_iso, end_time=end_iso, limit=5000)
    failed_count = sum(
        1 for l in logs if l.get("event_type") == "failed_login" or l.get("status") == "failure"
    )
    sev_counts = Counter(a.get("severity", "Low") for a in alerts)
    threat_counts = Counter(a.get("event_type", "Unknown") for a in alerts)

    st.markdown("#### Report Scope Preview")
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Logs in Range", len(logs), f"{start_date} to {end_date}", "#8B2635")
    with k2:
        render_kpi_card("Alerts in Range", len(alerts), "Matched rules", "#C96A29")
    with k3:
        render_kpi_card("Failed Logins", failed_count, "Auth failures", "#B7922B")
    with k4:
        render_kpi_card(
            "Critical / High",
            f"{sev_counts.get('Critical', 0)} / {sev_counts.get('High', 0)}",
            f"Med: {sev_counts.get('Medium', 0)} • Low: {sev_counts.get('Low', 0)}",
            "#C0392B",
        )

    left, right = st.columns(2)
    with left:
        st.markdown("##### Severity Breakdown")
        st.dataframe(
            pd.DataFrame([{"Severity": s, "Count": sev_counts.get(s, 0)} for s in SEVERITIES]),
            use_container_width=True,
            hide_index=True,
        )
    with right:
        st.markdown("##### Detected Threat Summary")
        if threat_counts:
            st.dataframe(
                pd.DataFrame(
                    [{"Threat Type": k, "Alerts": v} for k, v in threat_counts.most_common()]
                ),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("No threats in the selected date range.")

    st.markdown("---")
    st.markdown("#### Export Downloads")

    d1, d2, d3 = st.columns(3)
    with d1:
        pdf_bytes = generate_security_pdf(
            alerts,
            total_logs=len(logs),
            failed_logins=failed_count,
            date_start=start_date.isoformat(),
            date_end=end_date.isoformat(),
        )
        st.download_button(
            label="Download PDF Security Report",
            data=pdf_bytes,
            file_name=f"aegis_siem_report_{start_date}_{end_date}.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=True,
        )

    with d2:
        alerts_csv = generate_alerts_csv(alerts)
        st.download_button(
            label="Download Alerts CSV (Safe)",
            data=alerts_csv,
            file_name=f"aegis_siem_alerts_{start_date}_{end_date}.csv",
            mime="text/csv",
            use_container_width=True,
        )

    with d3:
        logs_csv = generate_logs_csv(logs)
        st.download_button(
            label="Download Logs CSV (Safe)",
            data=logs_csv,
            file_name=f"aegis_siem_logs_{start_date}_{end_date}.csv",
            mime="text/csv",
            use_container_width=True,
        )

    st.caption(
        "CSV exports automatically neutralize formula injection characters (=, +, -, @) "
        "to protect analysts opening reports in spreadsheet tools."
    )
