"""Standardized data models for logs, alerts, imports, and incidents."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class NormalizedLog:
    """Canonical representation of an ingested security log event."""

    timestamp: str  # ISO-8601 UTC string: YYYY-MM-DDTHH:MM:SS
    source_type: str  # e.g., linux_auth, windows_csv, windows_json, csv, json
    source_file: str
    event_type: str  # e.g., failed_login, successful_login, sudo_command, account_locked, ...
    message: str
    raw_data: str
    log_hash: str
    event_id: str | None = None
    username: str | None = None
    ip_address: str | None = None
    hostname: str | None = None
    status: str = "info"  # failure, success, warning, info
    severity_hint: str = "Low"
    origin: str = "manual_import"  # "windows_live", "manual_import", or "demo"
    id: int | None = None


@dataclass(slots=True)
class DetectionAlert:
    """Security alert produced by an explainable detection rule."""

    alert_id: str
    rule_id: str
    event_type: str
    ip_address: str
    timestamp: str
    severity: str  # Critical, High, Medium, Low
    description: str
    fingerprint: str
    username: str | None = None
    status: str = "Open"  # Open, Investigating, Resolved
    related_log_ids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class ImportErrorDetail:
    """Structured error entry produced while parsing a log file."""

    line_number: int
    reason: str
    snippet: str = ""


@dataclass(slots=True)
class ImportResult:
    """Summary returned after ingesting a single log file."""

    filename: str
    source_type: str
    total_records: int = 0
    imported_count: int = 0
    duplicate_count: int = 0
    error_count: int = 0
    errors: list[ImportErrorDetail] = field(default_factory=list)
    fatal_error: str | None = None

    def to_error_dicts(self) -> list[dict[str, Any]]:
        return [
            {
                "line": err.line_number,
                "reason": err.reason,
                "snippet": err.snippet[:160],
            }
            for err in self.errors[:100]
        ]
