"""Settings view: database status, demo data management, and safe reset."""

from __future__ import annotations

import streamlit as st

from collectors.manager import load_demo_data
from core.config import APP_NAME, APP_VERSION, DB_PATH, DEFAULT_RULE_SETTINGS
from dashboard.components import render_page_header
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db


def render_settings(db: SIEMDatabase) -> None:
    render_page_header(
        "Settings",
        "Manage demo datasets, rule defaults, and local SQLite storage",
    )

    stats = db.get_dashboard_stats()
    db_size_kb = DB_PATH.stat().st_size / 1024 if DB_PATH.exists() else 0.0

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("#### System & Storage Info")
        st.markdown(
            f"""
            - **Application:** `{APP_NAME} v{APP_VERSION}`
            - **Database:** `{DB_PATH}`
            - **Database Size:** `{db_size_kb:.1f} KB`
            - **Total Logs:** `{stats['total_logs']:,}`
            - **Total Alerts:** `{stats['total_alerts']:,}`
            - **Network Binding:** `127.0.0.1` (localhost only)
            """
        )

        st.markdown("#### Demo Data")
        st.caption(
            "Load the built-in synthetic Linux auth.log, Windows Event Log CSV, and JSON "
            "application events. Deduplication prevents duplicate records on re-import."
        )
        if st.button("Load / Refresh Demo Data", type="primary"):
            results = load_demo_data(db)
            det = run_detection_on_db(db)
            imported = sum(r.imported_count for r in results)
            dups = sum(r.duplicate_count for r in results)
            st.success(
                f"Demo sync complete — Imported: {imported}, Duplicates skipped: {dups}, "
                f"New alerts created: {det['new_alerts_created']}."
            )
            st.rerun()

    with col2:
        st.markdown("#### Reset Rule Thresholds")
        st.caption("Restore all configurable detection thresholds back to factory defaults.")
        if st.button("Restore Default Rule Settings"):
            db.save_settings(DEFAULT_RULE_SETTINGS)
            st.success("Default detection thresholds restored.")

        st.markdown("---")
        st.markdown("#### Clear Local Database")
        st.warning(
            "This permanently removes all ingested logs, alerts, analyst notes, "
            "and history from the local SQLite database. Rule settings are preserved."
        )
        confirm = st.checkbox("I understand and want to delete all local SIEM data")
        if st.button("Clear All Data", disabled=not confirm):
            db.clear_all_data()
            st.success("All logs, alerts, notes, and history have been cleared.")
            st.rerun()
