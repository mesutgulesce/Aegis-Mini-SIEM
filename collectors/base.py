"""Shared normalization helpers for all log collectors."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from core.security import is_valid_ip, redact_sensitive_data

# Common Windows Security Event IDs mapped to normalized event types
WINDOWS_EVENT_MAP: dict[str, tuple[str, str, str]] = {
    # event_id: (event_type, status, severity_hint)
    "4624": ("successful_login", "success", "Low"),
    "4625": ("failed_login", "failure", "Medium"),
    "4634": ("logout", "info", "Low"),
    "4647": ("logout", "info", "Low"),
    "4648": ("explicit_credentials", "warning", "Medium"),
    "4672": ("privilege_assigned", "info", "Low"),
    "4720": ("account_created", "warning", "High"),
    "4722": ("account_enabled", "info", "Medium"),
    "4725": ("account_disabled", "info", "Medium"),
    "4726": ("account_deleted", "warning", "High"),
    "4732": ("group_member_added", "warning", "High"),
    "4740": ("account_locked", "failure", "High"),
    "1102": ("audit_log_cleared", "warning", "Critical"),
}

_SYSLOG_FORMATS = (
    "%Y %b %d %H:%M:%S",
    "%Y %b  %d %H:%M:%S",
)

_DATETIME_FORMATS = (
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%d.%m.%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
)

_IP_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MS_JSON_DATE_RE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_WIN_SOURCE_IP_RE = re.compile(
    r"(?im)(?:Source Network Address|Client Address)\s*:\s*([^\s\r\n]+)"
)
_WIN_ACCOUNT_NAME_RE = re.compile(
    r"(?im)^\s*Account Name\s*:\s*([^\r\n]+)"
)


def compute_log_hash(
    timestamp: str,
    source_type: str,
    event_type: str,
    username: str | None,
    ip_address: str | None,
    message: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication."""
    payload = "|".join(
        [
            timestamp.strip(),
            source_type.strip().lower(),
            event_type.strip().lower(),
            (username or "").strip().lower(),
            (ip_address or "").strip().lower(),
            re.sub(r"\s+", " ", message.strip()),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def normalize_timestamp(raw_value: Any, default_year: int | None = None) -> str | None:
    """Convert common timestamp strings or epoch numbers into ISO-8601 UTC format."""
    if raw_value is None:
        return None

    # Epoch seconds / milliseconds
    if isinstance(raw_value, (int, float)):
        ts = float(raw_value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        except (OSError, ValueError, OverflowError):
            return None

    text = str(raw_value).strip()
    if not text:
        return None

    # Handle Windows PowerShell 5.1 ConvertTo-Json format: /Date(1735312345678)/
    if m := _MS_JSON_DATE_RE.match(text):
        try:
            ms_epoch = int(m.group(1))
            return datetime.fromtimestamp(ms_epoch / 1000.0, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S"
            )
        except (OSError, ValueError, OverflowError):
            return None

    # Handle ISO strings with timezone offset like +03:00 or -05:00
    try:
        iso_candidate = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S")
    except ValueError:
        pass

    for fmt in _DATETIME_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            continue

    # Syslog format: "Dec 27 14:22:01"
    year = default_year or datetime.now(timezone.utc).year
    normalized_syslog = f"{year} {re.sub(r'\s+', ' ', text)}"
    for fmt in _SYSLOG_FORMATS:
        try:
            dt = datetime.strptime(normalized_syslog, fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            continue

    return None


def extract_first_ip(text: str | None) -> str | None:
    """Extract the first valid IPv4 address from text if present."""
    if not text:
        return None
    for match in _IP_EXTRACT_RE.findall(str(text)):
        if is_valid_ip(match):
            return match
    return None


def extract_windows_message_fields(message: str | None) -> tuple[str | None, str | None]:
    """Extract (username, ip_address) from multi-line Windows Security Event Log text.

    Windows 4624/4625 messages contain two 'Account Name:' lines (Subject first,
    then the target/new logon account). We prefer the last valid non-machine account
    name when multiple are present.
    """
    if not message:
        return None, None

    username: str | None = None
    ip_address: str | None = None

    # Extract Source Network Address / Client Address
    if ip_match := _WIN_SOURCE_IP_RE.search(message):
        candidate = ip_match.group(1).strip()
        if candidate not in {"-", "LOCAL", "::", ""}:
            if is_valid_ip(candidate):
                ip_address = candidate
    if not ip_address:
        ip_address = extract_first_ip(message)

    # Extract Account Name (prefer target/new logon account over Subject)
    candidates: list[str] = []
    for raw_user in _WIN_ACCOUNT_NAME_RE.findall(message):
        val = raw_user.strip()
        if not val or val in {"-", "N/A"}:
            continue
        candidates.append(val)

    if candidates:
        # Prefer the last candidate (typically Target/New Logon/Member),
        # avoiding empty or trailing '$' machine accounts when a human/service account exists
        non_machine = [c for c in candidates if not c.endswith("$")]
        username = (non_machine[-1] if non_machine else candidates[-1])[:256]

    return username, ip_address


def clean_optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"-", "none", "null", "n/a", "nan"}:
        return None
    return redact_sensitive_data(text)[:256]


def infer_event_and_status(
    event_type: str | None,
    status: str | None,
    event_id: str | None,
    message: str,
) -> tuple[str, str, str]:
    """Normalize event_type, status, and severity_hint."""
    if event_id and str(event_id).strip() in WINDOWS_EVENT_MAP:
        mapped_type, mapped_status, mapped_sev = WINDOWS_EVENT_MAP[str(event_id).strip()]
        return mapped_type, mapped_status, mapped_sev

    ev = (event_type or "").strip().lower().replace(" ", "_").replace("-", "_")
    st = (status or "").strip().lower()
    msg = (message or "").lower()

    if ev in {"failed_login", "login_failed", "logon_failure", "auth_failure", "invalid_user"}:
        return "failed_login", "failure", "Medium"
    if ev in {"successful_login", "login_success", "logon_success", "auth_success", "accepted"}:
        return "successful_login", "success", "Low"
    if ev in {"account_locked", "lockout"}:
        return "account_locked", "failure", "High"
    if ev in {"account_created", "user_created"}:
        return "account_created", "warning", "High"
    if ev in {"account_deleted", "user_deleted"}:
        return "account_deleted", "warning", "High"
    if ev in {"audit_log_cleared", "log_cleared"}:
        return "audit_log_cleared", "warning", "Critical"

    # Message heuristics fallback
    if any(k in msg for k in ("failed password", "logon failure", "authentication failure", "invalid user", "login failed")):
        return "failed_login", "failure", "Medium"
    if any(k in msg for k in ("accepted password", "accepted publickey", "logon success", "successful login", "logged in")):
        return "successful_login", "success", "Low"
    if "locked out" in msg:
        return "account_locked", "failure", "High"

    if st in {"fail", "failed", "failure", "error", "denied"}:
        return ev or "security_event", "failure", "Medium"
    if st in {"success", "ok", "passed", "accepted"}:
        return ev or "security_event", "success", "Low"
    if st in {"warning", "warn"}:
        return ev or "security_event", "warning", "Medium"

    return ev or "security_event", "info", "Low"
