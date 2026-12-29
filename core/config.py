"""Central configuration and default thresholds for Aegis Mini SIEM."""

from __future__ import annotations

from pathlib import Path
from typing import Any

BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = BASE_DIR / "data"
RUNTIME_DIR: Path = DATA_DIR / "runtime"
DB_PATH: Path = RUNTIME_DIR / "aegis_siem.db"

APP_NAME: str = "Aegis Mini SIEM"
APP_VERSION: str = "1.0.0"

# Upload safety limits
ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".csv", ".json", ".jsonl", ".log", ".txt"})
MAX_UPLOAD_BYTES: int = 10 * 1024 * 1024  # 10 MB

# Standardized vocabularies
SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low")
SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}
SEVERITY_COLORS: dict[str, str] = {
    "Critical": "#C0392B",
    "High": "#C96A29",
    "Medium": "#B7922B",
    "Low": "#64748B",
}

INCIDENT_STATUSES: tuple[str, ...] = ("Open", "Investigating", "Resolved")
STATUS_COLORS: dict[str, str] = {
    "Open": "#C0392B",
    "Investigating": "#B7922B",
    "Resolved": "#3D7A5F",
}

# Standardized log origin categories
LOG_ORIGINS: tuple[str, ...] = ("windows_live", "manual_import", "demo")
ORIGIN_LABELS: dict[str, str] = {
    "windows_live": "Windows Live",
    "manual_import": "Manual Import",
    "demo": "Synthetic Demo",
}

# Real-time Windows Event Log monitoring defaults
WINDOWS_LOG_CHANNELS: tuple[str, ...] = ("Security", "System", "Application")
# Security-relevant Event IDs collected from the Windows Security channel
# (filters out extreme OS noise such as 4798 group enumeration and 5379 CredMan reads)
WINDOWS_SECURITY_EVENT_IDS: tuple[str, ...] = (
    "4624",
    "4625",
    "4634",
    "4647",
    "4648",
    "4672",
    "4720",
    "4722",
    "4725",
    "4726",
    "4732",
    "4740",
    "1102",
)
DEFAULT_POLL_INTERVAL_SECONDS: int = 7
DEFAULT_INITIAL_BACKFILL: int = 15

# Demo files shipped with the project
DEMO_FILES: tuple[tuple[str, str], ...] = (
    ("demo_linux_auth.log", "linux_auth"),
    ("demo_windows_events.csv", "windows_csv"),
    ("demo_app_events.json", "json"),
)

# Configurable threat detection defaults (persisted in SQLite settings table)
DEFAULT_RULE_SETTINGS: dict[str, Any] = {
    # Rule 1: Brute-force
    "brute_force_enabled": True,
    "brute_force_threshold": 5,
    "brute_force_window_minutes": 5,
    "brute_force_severity": "High",
    # Rule 2: Password spraying
    "password_spray_enabled": True,
    "password_spray_user_threshold": 4,
    "password_spray_window_minutes": 15,
    "password_spray_severity": "High",
    # Rule 3: Failed logins followed by successful login from same IP
    "suspicious_login_enabled": True,
    "suspicious_login_fail_threshold": 3,
    "suspicious_login_window_minutes": 15,
    "suspicious_login_severity": "Critical",
    # Rule 4: Off-hours successful login
    "off_hours_enabled": True,
    "off_hours_start": 22,  # 22:00 inclusive
    "off_hours_end": 6,     # 06:00 exclusive
    "off_hours_severity": "Medium",
    # Rule 5: Unusual / privileged account & Windows security event anomalies
    "unusual_activity_enabled": True,
    "privileged_accounts": [
        "root",
        "admin",
        "administrator",
        "sa",
        "svc_backup",
        "domainadmin",
    ],
    "privileged_fail_threshold": 3,
    "privileged_window_minutes": 30,
    "high_risk_event_ids": ["4720", "4726", "4732", "4740", "1102"],
    "unusual_activity_severity": "Critical",
}
