"""Collector for Linux syslog / auth.log files (sshd, sudo, su, pam, useradd)."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from collectors.base import (
    compute_log_hash,
    extract_first_ip,
    normalize_timestamp,
)
from core.models import ImportErrorDetail, NormalizedLog
from core.security import is_valid_ip, redact_sensitive_data

# Standard RFC 3164 or ISO-8601 (with optional offset) syslog line
_SYSLOG_LINE_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<msg>.+)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_CONN_CLOSED_RE = re.compile(
    r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+)",
    re.IGNORECASE,
)
_PAM_FAIL_RE = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<ip>\S*))?.*?user=(?P<user>\S+)",
    re.IGNORECASE,
)
_SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*.*COMMAND=(?P<cmd>.+)$",
    re.IGNORECASE,
)
_USERADD_RE = re.compile(
    r"new user:\s*name=(?P<user>[^,\s]+)",
    re.IGNORECASE,
)


def parse_linux_auth_logs(
    text: str,
    source_file: str,
    default_year: int | None = None,
) -> tuple[list[NormalizedLog], list[ImportErrorDetail], int, str]:
    """Parse Linux auth.log lines into NormalizedLog objects."""
    logs: list[NormalizedLog] = []
    errors: list[ImportErrorDetail] = []
    year = default_year or datetime.now(timezone.utc).year
    total_lines = 0

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        total_lines += 1

        match = _SYSLOG_LINE_RE.match(line)
        if not match:
            errors.append(
                ImportErrorDetail(
                    line_no,
                    "Line does not match Linux syslog/auth.log format.",
                    line[:160],
                )
            )
            continue

        ts = normalize_timestamp(match.group("ts"), default_year=year)
        if not ts:
            errors.append(
                ImportErrorDetail(
                    line_no,
                    f"Unable to parse syslog timestamp '{match.group('ts')}'.",
                    line[:160],
                )
            )
            continue

        hostname = match.group("host")
        proc = match.group("proc").lower()
        msg = redact_sensitive_data(match.group("msg"))

        event_type = "system_event"
        status = "info"
        severity_hint = "Low"
        username: str | None = None
        ip_address: str | None = extract_first_ip(msg)

        if m := _SSH_FAILED_RE.search(msg):
            event_type = "failed_login"
            status = "failure"
            severity_hint = "Medium"
            username = m.group("user")
            candidate_ip = m.group("ip")
            ip_address = candidate_ip if is_valid_ip(candidate_ip) else ip_address
        elif m := _SSH_ACCEPTED_RE.search(msg):
            event_type = "successful_login"
            status = "success"
            severity_hint = "Low"
            username = m.group("user")
            candidate_ip = m.group("ip")
            ip_address = candidate_ip if is_valid_ip(candidate_ip) else ip_address
        elif m := _SSH_INVALID_USER_RE.search(msg):
            event_type = "failed_login"
            status = "failure"
            severity_hint = "Medium"
            username = m.group("user")
            candidate_ip = m.group("ip")
            ip_address = candidate_ip if is_valid_ip(candidate_ip) else ip_address
        elif m := _SSH_CONN_CLOSED_RE.search(msg):
            event_type = "connection_closed"
            status = "warning"
            severity_hint = "Low"
            username = m.group("user")
            candidate_ip = m.group("ip")
            ip_address = candidate_ip if is_valid_ip(candidate_ip) else ip_address
        elif m := _PAM_FAIL_RE.search(msg):
            event_type = "failed_login"
            status = "failure"
            severity_hint = "Medium"
            username = m.group("user")
            candidate_ip = m.group("ip")
            if candidate_ip and is_valid_ip(candidate_ip):
                ip_address = candidate_ip
        elif "sudo" in proc and (m := _SUDO_RE.search(msg)):
            event_type = "sudo_command"
            status = "info"
            severity_hint = "Low"
            username = m.group("user")
        elif "useradd" in proc and (m := _USERADD_RE.search(msg)):
            event_type = "account_created"
            status = "warning"
            severity_hint = "High"
            username = m.group("user")
        elif "failed" in msg.lower():
            event_type = "failed_login"
            status = "failure"
            severity_hint = "Medium"

        safe_raw = redact_sensitive_data(line)
        log_hash = compute_log_hash(ts, "linux_auth", event_type, username, ip_address, msg)

        logs.append(
            NormalizedLog(
                timestamp=ts,
                source_type="linux_auth",
                source_file=source_file,
                event_type=event_type,
                username=username,
                ip_address=ip_address,
                hostname=hostname,
                status=status,
                severity_hint=severity_hint,
                message=msg,
                raw_data=safe_raw,
                log_hash=log_hash,
            )
        )

    return logs, errors, total_lines, "linux_auth"
