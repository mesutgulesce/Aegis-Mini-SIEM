"""Unit tests for CSV and PDF report generation."""

from reports.csv_report import generate_alerts_csv, generate_logs_csv
from reports.pdf_report import generate_security_pdf


SAMPLE_ALERTS = [
    {
        "alert_id": "ALT-20261226-ABCD1234",
        "rule_id": "RULE-001",
        "timestamp": "2026-12-26T12:02:00",
        "severity": "High",
        "status": "Open",
        "event_type": "Brute Force Suspected",
        "ip_address": "203.0.113.45",
        "username": "root",
        "evidence_count": 8,
        "description": "=CMD|'/C calc'!A0 — Türkçe karakter testi: şğıİöüç",
    }
]

SAMPLE_LOGS = [
    {
        "id": 1,
        "timestamp": "2026-12-26T12:02:00",
        "source_type": "linux_auth",
        "source_file": "demo_linux_auth.log",
        "event_type": "failed_login",
        "event_id": None,
        "username": "root",
        "ip_address": "203.0.113.45",
        "hostname": "web-01",
        "status": "failure",
        "severity_hint": "Medium",
        "message": "+MALICIOUS_FORMULA()",
    }
]


def test_csv_reports_neutralize_formula_injection() -> None:
    alerts_csv = generate_alerts_csv(SAMPLE_ALERTS).decode("utf-8-sig")
    assert "'=CMD" in alerts_csv

    logs_csv = generate_logs_csv(SAMPLE_LOGS).decode("utf-8-sig")
    assert "'+MALICIOUS_FORMULA()" in logs_csv


def test_pdf_report_valid_bytes_with_unicode() -> None:
    pdf_bytes = generate_security_pdf(
        SAMPLE_ALERTS,
        total_logs=42,
        failed_logins=15,
        date_start="2026-12-26",
        date_end="2026-12-26",
    )
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000
