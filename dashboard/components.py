"""Reusable safe UI components and Plotly theme helpers."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go
import streamlit as st

from core.security import escape_html


def render_page_header(title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="soc-header">
            <h1 class="soc-title">{escape_html(title)}</h1>
            <p class="soc-subtitle">{escape_html(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str,
    value: Any,
    meta: str = "",
    accent: str = "#8B2635",
) -> None:
    safe_label = escape_html(label)
    safe_val = escape_html(value)
    safe_meta = escape_html(meta)
    meta_html = f'<div class="kpi-meta">{safe_meta}</div>' if safe_meta else ""
    st.markdown(
        f"""
        <div class="kpi-card" style="border-top-color: {escape_html(accent)};">
            <div class="kpi-label">{safe_label}</div>
            <div class="kpi-value">{safe_val}</div>
            {meta_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    sev = (severity or "Low").strip()
    cls = f"badge-{sev.lower()}" if sev.lower() in {"critical", "high", "medium", "low"} else "badge-low"
    return f'<span class="badge {cls}">{escape_html(sev)}</span>'


def status_badge_html(status: str) -> str:
    st_val = (status or "Open").strip()
    cls = (
        f"badge-{st_val.lower()}"
        if st_val.lower() in {"open", "investigating", "resolved"}
        else "badge-open"
    )
    return f'<span class="badge {cls}">{escape_html(st_val)}</span>'


def render_alert_card(alert: dict[str, Any]) -> None:
    """Safely render a single alert summary card with escaped untrusted fields."""
    sev_html = severity_badge_html(str(alert.get("severity", "Low")))
    status_html = status_badge_html(str(alert.get("status", "Open")))
    alert_id = escape_html(alert.get("alert_id", ""))
    event_type = escape_html(alert.get("event_type", ""))
    ts = escape_html(alert.get("timestamp", ""))
    ip = escape_html(alert.get("ip_address", "N/A"))
    user = escape_html(alert.get("username") or "N/A")
    desc = escape_html(alert.get("description", ""))

    st.markdown(
        f"""
        <div class="alert-item">
            <div class="alert-item-top">
                <span class="alert-item-title">{event_type}</span>
                <span>{sev_html} &nbsp; {status_html}</span>
            </div>
            <div class="alert-item-meta">
                <strong>{alert_id}</strong> &nbsp;|&nbsp;
                {ts} UTC &nbsp;|&nbsp;
                IP: <code>{ip}</code> &nbsp;|&nbsp;
                User: <code>{user}</code>
            </div>
            <div class="alert-item-desc">{desc}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def apply_dark_plotly_layout(fig: go.Figure, height: int = 300) -> go.Figure:
    """Apply consistent dark SOC styling to Plotly figures."""
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#181C24",
        plot_bgcolor="#12151B",
        height=height,
        margin=dict(l=18, r=18, t=32, b=18),
        font=dict(color="#C4CBD6", size=12),
        legend=dict(bgcolor="rgba(0,0,0,0)", orientation="h", yanchor="bottom", y=1.02, x=0),
        xaxis=dict(gridcolor="#2A313D", zerolinecolor="#2A313D"),
        yaxis=dict(gridcolor="#2A313D", zerolinecolor="#2A313D"),
    )
    return fig
