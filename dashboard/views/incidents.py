"""Incident Management view: filter, triage, update status, analyst notes, and audit history."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.config import INCIDENT_STATUSES, SEVERITIES
from core.security import escape_html, sanitize_search_query
from dashboard.components import (
    render_page_header,
    severity_badge_html,
    status_badge_html,
)
from database.db import SIEMDatabase


def render_incidents(db: SIEMDatabase) -> None:
    render_page_header(
        "Incidents",
        "Investigate alerts, triage statuses, review linked evidence logs, and track analyst actions",
    )

    f1, f2, f3 = st.columns([2, 1, 1])
    with f1:
        search = sanitize_search_query(st.text_input("Search Alert ID, IP, user, type, or description", ""))
    with f2:
        sev_filter = st.selectbox("Severity", ["All", *SEVERITIES])
    with f3:
        status_filter = st.selectbox("Status", ["All", *INCIDENT_STATUSES])

    alerts = db.get_alerts(
        search=search,
        severity=sev_filter,
        status=status_filter,
        limit=500,
    )

    if not alerts:
        st.info("No incidents match the selected filters.")
        return

    st.caption(f"Showing **{len(alerts)}** security incident(s).")

    df = pd.DataFrame(alerts)[
        [
            "alert_id",
            "timestamp",
            "severity",
            "status",
            "event_type",
            "ip_address",
            "username",
            "rule_id",
            "evidence_count",
        ]
    ]
    st.dataframe(df, use_container_width=True, height=280, hide_index=True)

    st.markdown("---")
    st.markdown("#### Incident Triage & Detail")

    selected_id = st.selectbox(
        "Select Incident to Inspect",
        options=[a["alert_id"] for a in alerts],
        format_func=lambda aid: next(
            f"{a['alert_id']}  |  [{a['severity']}] {a['event_type']}  |  {a['status']}"
            for a in alerts
            if a["alert_id"] == aid
        ),
    )

    alert = db.get_alert_by_id(selected_id)
    if not alert:
        return

    # Header card (escaped untrusted values)
    st.markdown(
        f"""
        <div class="soc-panel">
            <div class="alert-item-top">
                <span class="alert-item-title" style="font-size:1.1rem;">
                    {escape_html(alert['alert_id'])} — {escape_html(alert['event_type'])}
                </span>
                <span>{severity_badge_html(alert['severity'])} &nbsp; {status_badge_html(alert['status'])}</span>
            </div>
            <div class="alert-item-meta" style="margin-bottom:0.5rem;">
                Rule: <strong>{escape_html(alert['rule_id'])}</strong> &nbsp;|&nbsp;
                Time: <strong>{escape_html(alert['timestamp'])} UTC</strong> &nbsp;|&nbsp;
                IP: <code>{escape_html(alert['ip_address'])}</code> &nbsp;|&nbsp;
                User: <code>{escape_html(alert.get('username') or 'N/A')}</code>
            </div>
            <div class="alert-item-desc">{escape_html(alert['description'])}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    triage_left, triage_right = st.columns([1, 1.3])

    with triage_left:
        st.markdown("##### Update Status")
        current_idx = (
            INCIDENT_STATUSES.index(alert["status"])
            if alert["status"] in INCIDENT_STATUSES
            else 0
        )
        new_status = st.selectbox("Workflow status", INCIDENT_STATUSES, index=current_idx)
        actor = st.text_input("Analyst name", value="SOC Analyst", key=f"actor_{selected_id}")
        if st.button("Update Incident Status", type="primary"):
            db.update_alert_status(selected_id, new_status, actor=actor.strip() or "SOC Analyst")
            st.success(f"Updated {selected_id} status to **{new_status}**.")
            st.rerun()

    with triage_right:
        st.markdown("##### Add Analyst Note")
        note_text = st.text_area(
            "Investigation note",
            placeholder="Document triage findings, containment steps, or false-positive reasoning...",
            height=105,
            key=f"note_{selected_id}",
        )
        if st.button("Save Note"):
            if db.add_incident_note(selected_id, note_text, author=actor.strip() or "SOC Analyst"):
                st.success("Analyst note saved.")
                st.rerun()
            else:
                st.warning("Please enter a non-empty note before saving.")

    tab_evidence, tab_notes, tab_history = st.tabs(
        ["Related Log Records", "Analyst Notes", "Audit History"]
    )

    with tab_evidence:
        evidence = db.get_alert_logs(selected_id)
        if evidence:
            ev_df = pd.DataFrame(evidence)[
                ["id", "timestamp", "source_type", "event_type", "event_id", "username", "ip_address", "status", "message"]
            ]
            st.dataframe(ev_df, use_container_width=True, hide_index=True)
        else:
            st.caption("No linked raw log records found for this alert.")

    with tab_notes:
        notes = db.get_incident_notes(selected_id)
        if notes:
            for n in notes:
                st.markdown(
                    f"""
                    <div class="alert-item">
                        <div class="alert-item-meta">
                            <strong>{escape_html(n['author'])}</strong> &nbsp;|&nbsp; {escape_html(n['created_at'])} UTC
                        </div>
                        <div class="alert-item-desc">{escape_html(n['note'])}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No analyst notes yet.")

    with tab_history:
        history = db.get_incident_history(selected_id)
        if history:
            st.dataframe(
                pd.DataFrame(history)[["created_at", "actor", "action", "old_value", "new_value"]],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("No history recorded.")
