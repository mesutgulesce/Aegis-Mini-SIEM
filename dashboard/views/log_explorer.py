"""Log Explorer view: upload logs, load demo data, search, filter, and inspect raw entries."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from collectors.manager import ingest_bytes, load_demo_data
from core.config import LOG_ORIGINS, ORIGIN_LABELS
from core.security import sanitize_search_query
from dashboard.components import render_page_header
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db


def render_log_explorer(db: SIEMDatabase) -> None:
    render_page_header(
        "Log Explorer",
        "Ingest CSV, JSON, Windows Event Log exports, or Linux auth.log files and inspect normalized events",
    )

    # Ingestion panel
    with st.expander("Import Log Files & Demo Data", expanded=db.get_dashboard_stats()["total_logs"] == 0):
        left, right = st.columns([2, 1])

        with left:
            uploaded_files = st.file_uploader(
                "Upload log files (.csv, .json, .jsonl, .log, .txt — max 10 MB each)",
                type=["csv", "json", "jsonl", "log", "txt"],
                accept_multiple_files=True,
            )
            format_choice = st.selectbox(
                "Parser mode",
                options=["auto", "linux_auth", "csv", "json"],
                format_func=lambda x: {
                    "auto": "Auto-detect format",
                    "linux_auth": "Linux auth.log / Syslog",
                    "csv": "CSV (Generic / Windows Event Log)",
                    "json": "JSON / JSONL (Generic / Windows Event Log)",
                }[x],
            )
            auto_detect = st.checkbox("Run Threat Detection automatically after import", value=True)
            if st.button("Import Uploaded Files", type="primary", disabled=not uploaded_files):
                for uf in uploaded_files:
                    res = ingest_bytes(db, uf.name, uf.getvalue(), format_hint=format_choice)
                    if res.fatal_error:
                        st.error(f"**{res.filename}**: {res.fatal_error}")
                    else:
                        msg = (
                            f"**{res.filename}** ({res.source_type}) — "
                            f"Imported: **{res.imported_count}**, "
                            f"Duplicates skipped: **{res.duplicate_count}**, "
                            f"Parse errors: **{res.error_count}**"
                        )
                        if res.error_count > 0:
                            st.warning(msg)
                            with st.expander(f"View {res.error_count} parse error(s) in {res.filename}"):
                                st.dataframe(pd.DataFrame(res.to_error_dicts()), use_container_width=True)
                        else:
                            st.success(msg)
                if auto_detect:
                    det = run_detection_on_db(db)
                    st.info(
                        f"Detection completed: scanned {det['logs_scanned']} logs, "
                        f"created {det['new_alerts_created']} new alert(s)."
                    )

        with right:
            st.markdown("##### Quick Start")
            st.caption(
                "Load realistic synthetic logs covering normal traffic, brute-force, "
                "password spraying, failed-then-success logins, off-hours access, and "
                "Windows high-risk events."
            )
            if st.button("Load Demo Data", use_container_width=True):
                results = load_demo_data(db)
                total_imp = sum(r.imported_count for r in results)
                total_dup = sum(r.duplicate_count for r in results)
                total_err = sum(r.error_count for r in results)
                det = run_detection_on_db(db)
                st.success(
                    f"Demo import finished — Imported: {total_imp}, Duplicates: {total_dup}, "
                    f"Errors: {total_err}, New Alerts: {det['new_alerts_created']}."
                )
                st.rerun()

    # Filters
    st.markdown("#### Filter & Search Normalized Logs")
    f1, f2, f3, f4, f5 = st.columns([2, 0.9, 1, 0.9, 1])
    with f1:
        search = sanitize_search_query(st.text_input("Search message, user, IP, host, or file", ""))
    with f2:
        origin_filter = st.selectbox(
            "Origin",
            ["All", *LOG_ORIGINS],
            format_func=lambda x: "All" if x == "All" else ORIGIN_LABELS.get(x, x),
        )
    with f3:
        sources = ["All"] + db.get_distinct_log_values("source_type")
        source_filter = st.selectbox("Source Type", sources)
    with f4:
        statuses = ["All"] + db.get_distinct_log_values("status")
        status_filter = st.selectbox("Status", statuses)
    with f5:
        event_types = ["All"] + db.get_distinct_log_values("event_type")
        event_filter = st.selectbox("Event Type", event_types)

    limit = st.slider("Max rows to display", min_value=50, max_value=2000, value=300, step=50)

    logs = db.get_logs(
        search=search,
        source_type=source_filter,
        status=status_filter,
        event_type=event_filter,
        origin=origin_filter,
        limit=limit,
    )

    st.caption(f"Showing **{len(logs)}** matching log event(s).")

    if not logs:
        st.info("No log records match your current filters.")
        return

    df = pd.DataFrame(logs)[
        [
            "id",
            "timestamp",
            "origin",
            "source_type",
            "event_type",
            "event_id",
            "username",
            "ip_address",
            "hostname",
            "status",
            "message",
        ]
    ]
    st.dataframe(df, use_container_width=True, height=400, hide_index=True)

    # Raw log inspector
    with st.expander("Inspect Raw Log Entry"):
        selected_id = st.selectbox(
            "Select Log ID",
            options=[r["id"] for r in logs],
            format_func=lambda lid: f"#{lid} — {next(r['timestamp'] + ' | ' + r['event_type'] for r in logs if r['id'] == lid)}",
        )
        chosen = next((r for r in logs if r["id"] == selected_id), None)
        if chosen:
            st.code(chosen["raw_data"], language="text")

    # Recent Import History
    history = db.get_import_history(limit=10)
    if history:
        with st.expander("Recent Import History"):
            hist_rows = []
            for h in history:
                errs = json.loads(h.get("errors_json") or "[]")
                hist_rows.append(
                    {
                        "Imported At": h["imported_at"],
                        "File": h["filename"],
                        "Format": h["source_type"],
                        "Total": h["total_records"],
                        "Imported": h["imported_count"],
                        "Duplicates": h["duplicate_count"],
                        "Errors": h["error_count"],
                        "Sample Error": errs[0]["reason"] if errs else "",
                    }
                )
            st.dataframe(pd.DataFrame(hist_rows), use_container_width=True, hide_index=True)
