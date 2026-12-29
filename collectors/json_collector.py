"""Collector for generic and Windows Event Log exported JSON / JSONL files."""

from __future__ import annotations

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


def _get_ci(obj: dict[str, Any], *keys: str) -> Any:
    lower_map = {str(k).lower(): v for k, v in obj.items()}
    for key in keys:
        val = lower_map.get(key.lower())
        if val not in (None, ""):
            return val
    return None


def _extract_records(text: str) -> tuple[list[tuple[int, Any]], list[ImportErrorDetail]]:
    """Support JSON array, wrapper object, single object, and JSONL."""
    errors: list[ImportErrorDetail] = []
    stripped = text.strip()
    if not stripped:
        return [], [ImportErrorDetail(1, "JSON file is empty.")]

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [(idx + 1, item) for idx, item in enumerate(parsed)], errors
        if isinstance(parsed, dict):
            for container_key in ("events", "logs", "records", "data", "items"):
                if isinstance(parsed.get(container_key), list):
                    return [(idx + 1, item) for idx, item in enumerate(parsed[container_key])], errors
            return [(1, parsed)], errors
        return [], [ImportErrorDetail(1, "Top-level JSON value must be an object or array of objects.")]
    except json.JSONDecodeError:
        # Fallback: try JSON Lines (JSONL)
        records: list[tuple[int, Any]] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            s = line.strip()
            if not s:
                continue
            try:
                records.append((line_no, json.loads(s)))
            except json.JSONDecodeError as exc:
                errors.append(ImportErrorDetail(line_no, f"Invalid JSON syntax: {exc.msg}", s[:160]))
        if not records and not errors:
            errors.append(ImportErrorDetail(1, "No valid JSON records found."))
        return records, errors


def parse_json_logs(
    text: str, source_file: str, origin: str = "real"
) -> tuple[list[NormalizedLog], list[ImportErrorDetail], int, str]:
    """Parse JSON or JSONL content into NormalizedLog records.

    Returns (logs, errors, total_records, detected_source_type).
    """
    records, errors = _extract_records(text)
    logs: list[NormalizedLog] = []
    saw_windows = False

    for line_no, item in records:
        if not isinstance(item, dict):
            errors.append(
                ImportErrorDetail(line_no, "Each JSON record must be an object.", str(item)[:160])
            )
            continue

        raw_ts = _get_ci(
            item, "timestamp", "timecreated", "time_created", "@timestamp", "datetime", "time", "date"
        )
        ts = normalize_timestamp(raw_ts)
        if not ts:
            errors.append(
                ImportErrorDetail(
                    line_no,
                    f"Invalid or missing timestamp: '{raw_ts}'.",
                    json.dumps(item, ensure_ascii=False)[:160],
                )
            )
            continue

        event_id = clean_optional_str(_get_ci(item, "event_id", "eventid", "id"))
        raw_event_type = clean_optional_str(_get_ci(item, "event_type", "eventtype", "action", "event", "category"))
        raw_status = clean_optional_str(_get_ci(item, "status", "result", "outcome", "level", "leveldisplayname"))
        username = clean_optional_str(_get_ci(item, "username", "user", "targetusername", "account", "actor"))
        hostname = clean_optional_str(_get_ci(item, "hostname", "host", "computer", "machinename", "service"))
        raw_msg_val = _get_ci(item, "message", "description", "details", "msg")
        if isinstance(raw_msg_val, (dict, list)):
            raw_message = json.dumps(raw_msg_val, ensure_ascii=False)
        else:
            raw_message = str(raw_msg_val or "")
        raw_ip = clean_optional_str(
            _get_ci(item, "ip_address", "ipaddress", "ip", "source_ip", "src_ip", "client_ip", "remote_addr")
        )
        ip_address = raw_ip if is_valid_ip(raw_ip) else None

        row_source = (clean_optional_str(_get_ci(item, "source_type", "source", "provider", "providername", "logname")) or "").lower()
        is_win = (
            "windows" in row_source
            or "security" in row_source
            or (event_id is not None and event_id in WINDOWS_EVENT_MAP)
            or (event_id is not None and str(event_id).isdigit() and int(event_id) >= 1000)
        )
        if is_win:
            saw_windows = True
            win_user, win_ip = extract_windows_message_fields(raw_message)
            if not username and win_user:
                username = win_user
            if not ip_address and win_ip:
                ip_address = win_ip
        if not ip_address:
            ip_address = extract_first_ip(raw_message)
        source_type = "windows_json" if is_win else "json"

        message = redact_sensitive_data(raw_message) if raw_message else f"{raw_event_type or 'event'} by {username or 'unknown'}"
        event_type, status, sev_hint = infer_event_and_status(
            raw_event_type, raw_status, event_id, message
        )
        safe_raw = redact_sensitive_data(json.dumps(item, ensure_ascii=False))
        log_hash = compute_log_hash(ts, source_type, event_type, username, ip_address, message)

        logs.append(
            NormalizedLog(
                timestamp=ts,
                source_type=source_type,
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

    total = len(records) + len([e for e in errors if e.reason.startswith("Invalid JSON syntax")])
    detected_type = "windows_json" if saw_windows and logs and all(l.source_type == "windows_json" for l in logs) else "json"
    return logs, errors, total, detected_type
