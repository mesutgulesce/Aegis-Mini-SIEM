"""Safe CSV report generator with CSV formula injection protection."""

from __future__ import annotations

import csv
import io
from typing import Any

from core.security import sanitize_csv_cell


ALERT_COLUMNS: tuple[str, ...] = (
    "alert_id",
    "rule_id",
    "timestamp",
    "severity",
    "status",
    "event_type",
    "ip_address",
    "username",
    "evidence_count",
    "description",
)

LOG_COLUMNS: tuple[str, ...] = (
    "id",
    "timestamp",
    "source_type",
    "source_file",
    "event_type",
    "event_id",
    "username",
    "ip_address",
    "hostname",
    "status",
    "severity_hint",
    "message",
)


def generate_alerts_csv(alerts: list[dict[str, Any]]) -> bytes:
    """Export alert records to UTF-8 CSV bytes with formula-injection neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(ALERT_COLUMNS)
    for alert in alerts:
        writer.writerow([sanitize_csv_cell(alert.get(col, "")) for col in ALERT_COLUMNS])
    return buf.getvalue().encode("utf-8-sig")


def generate_logs_csv(logs: list[dict[str, Any]]) -> bytes:
    """Export normalized log records to UTF-8 CSV bytes with formula-injection neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(LOG_COLUMNS)
    for log in logs:
        writer.writerow([sanitize_csv_cell(log.get(col, "")) for col in LOG_COLUMNS])
    return buf.getvalue().encode("utf-8-sig")
