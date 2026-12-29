"""Custom dark SOC CSS theme for Aegis Mini SIEM."""

from __future__ import annotations

import streamlit as st

SOC_CSS = """
<style>
/* Global canvas & typography */
.stApp {
    background-color: #12151B;
    color: #E6E9EF;
    font-family: "Inter", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
}

/* Sidebar styling */
section[data-testid="stSidebar"] {
    background-color: #161A21;
    border-right: 1px solid #2A313D;
}

section[data-testid="stSidebar"] .stRadio > label {
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #6E7787;
}

div[role="radiogroup"] label {
    padding: 0.45rem 0.65rem;
    border-radius: 0.2rem;
    margin-bottom: 0.15rem;
}

/* Reduce top chrome padding slightly */
.block-container {
    padding-top: 1.6rem;
    padding-bottom: 2rem;
    max-width: 1400px;
}

/* SOC Brand Header in sidebar */
.siem-brand {
    padding: 0.4rem 0 0.9rem 0;
    border-bottom: 1px solid #2A313D;
    margin-bottom: 1rem;
}

.siem-brand-title {
    font-size: 1.12rem;
    font-weight: 700;
    color: #E6E9EF;
    letter-spacing: 0.02em;
    margin: 0;
}

.siem-brand-sub {
    font-size: 0.72rem;
    color: #A63A4A;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    margin-top: 0.15rem;
}

/* Page header */
.soc-header {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    border-bottom: 1px solid #2A313D;
    padding-bottom: 0.65rem;
    margin-bottom: 1.2rem;
}

.soc-title {
    font-size: 1.5rem;
    font-weight: 700;
    color: #E6E9EF;
    margin: 0;
}

.soc-subtitle {
    font-size: 0.85rem;
    color: #9AA3B2;
    margin: 0;
}

/* KPI Metric Card */
.kpi-card {
    background-color: #181C24;
    border: 1px solid #2A313D;
    border-top: 2px solid #8B2635;
    border-radius: 0.25rem;
    padding: 0.9rem 1rem;
    margin-bottom: 0.6rem;
}

.kpi-label {
    font-size: 0.72rem;
    font-weight: 600;
    color: #9AA3B2;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 0.35rem;
}

.kpi-value {
    font-size: 1.7rem;
    font-weight: 700;
    color: #E6E9EF;
    line-height: 1.1;
    font-variant-numeric: tabular-nums;
}

.kpi-meta {
    font-size: 0.75rem;
    color: #6E7787;
    margin-top: 0.3rem;
}

/* Section panel */
.soc-panel {
    background-color: #181C24;
    border: 1px solid #2A313D;
    border-radius: 0.25rem;
    padding: 1rem 1.1rem;
    margin-bottom: 1rem;
}

/* Severity & Status Badges */
.badge {
    display: inline-block;
    padding: 0.16rem 0.5rem;
    border-radius: 0.2rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    white-space: nowrap;
}

.badge-critical { background: #361A1D; color: #E58D8D; border: 1px solid #7A2B31; }
.badge-high     { background: #332215; color: #E0A373; border: 1px solid #7A4823; }
.badge-medium   { background: #302814; color: #D9C173; border: 1px solid #756022; }
.badge-low      { background: #1F242D; color: #9AA3B2; border: 1px solid #39414E; }

.badge-open          { background: #361A1D; color: #E58D8D; border: 1px solid #7A2B31; }
.badge-investigating { background: #302814; color: #D9C173; border: 1px solid #756022; }
.badge-resolved      { background: #182922; color: #8ABFA5; border: 1px solid #2E5A46; }

/* Alert feed row */
.alert-item {
    background-color: #181C24;
    border: 1px solid #2A313D;
    border-radius: 0.25rem;
    padding: 0.75rem 0.9rem;
    margin-bottom: 0.55rem;
}

.alert-item-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
    margin-bottom: 0.3rem;
}

.alert-item-title {
    font-weight: 600;
    color: #E6E9EF;
    font-size: 0.92rem;
}

.alert-item-meta {
    font-size: 0.76rem;
    color: #9AA3B2;
}

.alert-item-desc {
    font-size: 0.82rem;
    color: #C4CBD6;
    margin-top: 0.3rem;
}

/* DataFrames & inputs */
div[data-testid="stDataFrame"] {
    border: 1px solid #2A313D;
    border-radius: 0.25rem;
    overflow: hidden;
}

.stButton > button {
    border-radius: 0.2rem;
    font-weight: 600;
}

/* Status indicator in sidebar */
.sidebar-status {
    background-color: #181C24;
    border: 1px solid #2A313D;
    border-radius: 0.25rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.78rem;
    color: #9AA3B2;
    margin-top: 1rem;
}
.status-dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background-color: #3D7A5F;
    margin-right: 0.45rem;
}
</style>
"""


def inject_soc_theme() -> None:
    """Inject the custom dark SOC CSS into the active Streamlit page."""
    st.markdown(SOC_CSS, unsafe_allow_html=True)
