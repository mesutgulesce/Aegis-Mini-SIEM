"""Collector for generic and Windows Event Log exported CSV files."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from collectors.base import (
    WINDOWS_EVENT_MAP,
    clean_optional_str,
    compute_log_hash,
    extract_first_ip,
    extract_windows_message_fields,
    infer_event_and_status,
    normalize_timestamp,
)
from core.models import ImportErrorDetail, NormalizedLog
from core.security import is_valid_ip, redact_sensitive_data

# Lower-cased header aliases mapped to canonical fields
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "timecreated", "time_created", "date and time", "datetime", "time", "date"),
    "event_id": ("event_id", "eventid", "event id", "id"),
    "event_type": ("event_type", "eventtype", "event type", "action", "task category", "category"),
    "username": ("username", "user", "targetusername", "account name", "account", "subjectusername"),
    "ip_address": ("ip_address", "ipaddress", "ip", "source ip", "source_ip", "source network address", "client_ip"),
    "hostname": ("hostname", "host", "computer", "machinename", "server"),
    "status": ("status", "result", "outcome", "keywords", "leveldisplayname", "level"),
    "message": ("message", "description", "details", "msg", "summary"),
    "source_type": ("source_type", "source", "provider", "providername", "channel", "log name", "logname"),
}


def _pick(row_lower: dict[str, str], canonical: str) -> str | None:
    for alias in _FIELD_ALIASES[canonical]:
        if alias in row_lower and row_lower[alias] not in (None, ""):
            return row_lower[alias].strip()
    return None


def _is_windows_csv(headers_lower: set[str]) -> bool:
    windows_markers = {
        "eventid",
        "event id",
        "timecreated",
        "targetusername",
        "date and time",
        "task category",
        "providername",
        "machinename",
        "leveldisplayname",
    }
    return bool(headers_lower & windows_markers)


def parse_csv_logs(
    text: str, source_file: str, origin: str = "real"
) -> tuple[list[NormalizedLog], list[ImportErrorDetail], int, str]:
    """Parse CSV content into NormalizedLog records.

    Returns (logs, errors, total_rows, detected_source_type).
    """
    logs: list[NormalizedLog] = []
    errors: list[ImportErrorDetail] = []

    sample = text[:4096]
    delimiter = ","
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        delimiter = dialect.delimiter
    except csv.Error:
        if sample.count(";") > sample.count(","):
            delimiter = ";"

    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    if not reader.fieldnames:
        return [], [ImportErrorDetail(1, "CSV file is missing a header row.")], 0, "csv"

    headers_lower = {h.strip().lower() for h in reader.fieldnames if h}
    if not (headers_lower & set(_FIELD_ALIASES["timestamp"])):
        return (
            [],
            [
                ImportErrorDetail(
                    1,
                    "CSV missing a timestamp column (expected e.g. 'timestamp', 'TimeCreated', or 'Date and Time').",
                )
            ],
            0,
            "csv",
        )

    detected_type = "windows_csv" if _is_windows_csv(headers_lower) else "csv"
    total_rows = 0

    for line_no, raw_row in enumerate(reader, start=2):
        # Skip completely empty lines inside CSV files
        if not raw_row or not any(str(v).strip() for v in raw_row.values() if v is not None):
            continue
        total_rows += 1
        row_lower = {
            (k.strip().lower() if k else ""): (str(v).strip() if v is not None else "")
            for k, v in raw_row.items()
        }

        raw_ts = _pick(row_lower, "timestamp")
        ts = normalize_timestamp(raw_ts)
        if not ts:
            errors.append(
                ImportErrorDetail(
                    line_no,
                    f"Invalid or missing timestamp: '{raw_ts or ''}'.",
                    json.dumps(raw_row, default=str)[:160],
                )
            )
            continue

        event_id = clean_optional_str(_pick(row_lower, "event_id"))
        raw_message = _pick(row_lower, "message") or ""
        raw_event_type = _pick(row_lower, "event_type")
        raw_status = _pick(row_lower, "status")
        username = clean_optional_str(_pick(row_lower, "username"))
        hostname = clean_optional_str(_pick(row_lower, "hostname"))
        raw_ip = clean_optional_str(_pick(row_lower, "ip_address"))
        ip_address = raw_ip if is_valid_ip(raw_ip) else None

        # Enrich missing username / IP from real Windows Security Event Log Message body
        if detected_type == "windows_csv" or (event_id and event_id in WINDOWS_EVENT_MAP):
            win_user, win_ip = extract_windows_message_fields(raw_message)
            if not username and win_user:
                username = win_user
            if not ip_address and win_ip:
                ip_address = win_ip
        if not ip_address:
            ip_address = extract_first_ip(raw_message)

        message = redact_sensitive_data(raw_message) if raw_message else f"{raw_event_type or 'event'} ({event_id or 'n/a'})"
        event_type, status, sev_hint = infer_event_and_status(
            raw_event_type, raw_status, event_id, message
        )

        # Preserve row-specific source_type if explicitly provided on generic CSV
        row_source = clean_optional_str(_pick(row_lower, "source_type"))
        final_source_type = detected_type
        if detected_type == "csv" and row_source and row_source.lower() in {"windows", "windows_event"}:
            final_source_type = "windows_csv"

        safe_raw = redact_sensitive_data(json.dumps(raw_row, ensure_ascii=False, default=str))
        log_hash = compute_log_hash(ts, final_source_type, event_type, username, ip_address, message)

        logs.append(
            NormalizedLog(
                timestamp=ts,
                source_type=final_source_type,
                source_file=source_file,
                event_type=event_type,
                event_id=event_id,
                username=username,
                ip_address=ip_address,
                hostname=hostname,
                status=status,
                severity_hint=sev_hint,
                origin=origin,
                message=message,
                raw_data=safe_raw,
                log_hash=log_hash,
            )
        )

    return logs, errors, total_rows, detected_type
