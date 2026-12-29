"""Unit tests for explainable threat detection rules and configurable thresholds."""

from pathlib import Path

from collectors.manager import load_demo_data
from core.config import DEFAULT_RULE_SETTINGS
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db
from detection.rules import (
    detect_brute_force,
    detect_off_hours_logins,
    detect_password_spraying,
    detect_suspicious_login_after_failures,
    detect_unusual_activity,
)


def _log(idx: int, ts: str, event_type: str, ip: str, user: str, status: str = "failure", event_id: str | None = None):
    return {
        "id": idx,
        "timestamp": ts,
        "event_type": event_type,
        "ip_address": ip,
        "username": user,
        "status": status,
        "event_id": event_id,
        "message": f"{event_type} for {user}",
    }


def test_brute_force_rule_and_threshold() -> None:
    logs = [_log(i, f"2026-12-26T12:00:{i*10:02d}", "failed_login", "203.0.113.10", "root") for i in range(5)]
    alerts = detect_brute_force(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-001"
    assert len(alerts[0].related_log_ids) == 5

    stricter = dict(DEFAULT_RULE_SETTINGS, brute_force_threshold=6)
    assert detect_brute_force(logs, stricter) == []


def test_password_spraying_rule() -> None:
    users = ["alice", "bob", "charlie", "david"]
    logs = [
        _log(i, f"2026-12-26T13:0{i}:00", "failed_login", "198.51.100.20", u)
        for i, u in enumerate(users)
    ]
    alerts = detect_password_spraying(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-002"


def test_suspicious_login_after_failures() -> None:
    logs = [
        _log(1, "2026-12-26T16:00:00", "failed_login", "192.0.2.77", "deploy"),
        _log(2, "2026-12-26T16:01:00", "failed_login", "192.0.2.77", "deploy"),
        _log(3, "2026-12-26T16:02:00", "failed_login", "192.0.2.77", "deploy"),
        _log(4, "2026-12-26T16:03:00", "successful_login", "192.0.2.77", "deploy", status="success"),
    ]
    alerts = detect_suspicious_login_after_failures(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"
    assert len(alerts[0].related_log_ids) == 4


def test_off_hours_login_rule() -> None:
    logs = [
        _log(1, "2026-12-26T02:30:00", "successful_login", "192.0.2.99", "admin", status="success"),
        _log(2, "2026-12-26T11:30:00", "successful_login", "10.0.0.5", "alice", status="success"),
    ]
    alerts = detect_off_hours_logins(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts) == 1
    assert alerts[0].username == "admin"


def test_unusual_activity_high_risk_event_id() -> None:
    logs = [
        _log(1, "2026-12-26T17:25:00", "audit_log_cleared", "10.0.20.99", "backup_temp", status="warning", event_id="1102"),
    ]
    alerts = detect_unusual_activity(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"


def test_demo_scenarios_trigger_all_rules(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "demo_det.db")
    load_demo_data(db)
    summary = run_detection_on_db(db)
    assert summary["new_alerts_created"] > 0
    for rule_id in ("RULE-001", "RULE-002", "RULE-003", "RULE-004", "RULE-005"):
        assert summary["by_rule"].get(rule_id, 0) >= 1, f"Expected alerts for {rule_id}"

    # Running detection a second time must not duplicate alerts
    summary2 = run_detection_on_db(db)
    assert summary2["new_alerts_created"] == 0


def test_parse_ts_handles_timezones_and_invalid_values() -> None:
    from datetime import timezone
    from detection.rules import _parse_ts

    dt_z = _parse_ts("2026-12-26T12:00:00Z")
    dt_plus = _parse_ts("2026-12-26T15:00:00+03:00")
    dt_minus = _parse_ts("2026-12-26T07:00:00-05:00")
    dt_frac = _parse_ts("2026-12-26T12:00:00.456789Z")

    assert dt_z is not None and dt_z.tzinfo == timezone.utc
    assert dt_plus == dt_z
    assert dt_minus == dt_z
    assert dt_frac is not None and dt_frac.replace(microsecond=0) == dt_z
    assert _parse_ts("not-a-timestamp") is None
    assert _parse_ts("") is None


def test_brute_force_mixed_timezones_and_no_duplicate_fingerprint() -> None:
    # Same 5-minute UTC burst represented in mixed timezone offsets
    logs = [
        _log(1, "2026-12-26T12:00:00Z", "failed_login", "203.0.113.50", "root"),
        _log(2, "2026-12-26T15:01:00+03:00", "failed_login", "203.0.113.50", "root"),
        _log(3, "2026-12-26T07:02:00-05:00", "failed_login", "203.0.113.50", "root"),
        _log(4, "2026-12-26T12:03:00Z", "failed_login", "203.0.113.50", "root"),
        _log(5, "2026-12-26T15:04:00+03:00", "failed_login", "203.0.113.50", "root"),
    ]
    alerts_mixed = detect_brute_force(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts_mixed) == 1
    assert alerts_mixed[0].timestamp == "2026-12-26T12:04:00"

    # Identical burst strictly in Z must produce the exact same fingerprint & alert_id
    logs_utc = [
        _log(i + 1, f"2026-12-26T12:0{i}:00Z", "failed_login", "203.0.113.50", "root")
        for i in range(5)
    ]
    alerts_utc = detect_brute_force(logs_utc, DEFAULT_RULE_SETTINGS)
    assert len(alerts_utc) == 1
    assert alerts_utc[0].fingerprint == alerts_mixed[0].fingerprint
    assert alerts_utc[0].alert_id == alerts_mixed[0].alert_id


def test_brute_force_ignores_bad_timestamp_without_crashing() -> None:
    logs = [
        _log(1, "corrupted-ts", "failed_login", "203.0.113.9", "root"),
        *[_log(i + 2, f"2026-12-26T12:00:{i*10:02d}Z", "failed_login", "203.0.113.9", "root") for i in range(5)],
    ]
    alerts = detect_brute_force(logs, DEFAULT_RULE_SETTINGS)
    assert len(alerts) == 1


def test_password_spraying_case_and_whitespace_normalization() -> None:
    # Same account with different case/spaces must NOT count as distinct users
    logs = [
        _log(1, "2026-12-26T13:00:00Z", "failed_login", "198.51.100.30", "Alice"),
        _log(2, "2026-12-26T13:01:00Z", "failed_login", "198.51.100.30", " alice "),
        _log(3, "2026-12-26T13:02:00Z", "failed_login", "198.51.100.30", "ALICE"),
        _log(4, "2026-12-26T13:03:00Z", "failed_login", "198.51.100.30", "bob"),
    ]
    assert detect_password_spraying(logs, DEFAULT_RULE_SETTINGS) == []


def test_suspicious_login_no_false_positive_for_different_user_same_ip() -> None:
    # NAT/office IP: alice fails 3 times, bob succeeds 1 minute later -> must NOT alert on bob
    logs = [
        _log(1, "2026-12-26T16:00:00Z", "failed_login", "10.0.10.1", "alice"),
        _log(2, "2026-12-26T16:01:00Z", "failed_login", "10.0.10.1", "alice"),
        _log(3, "2026-12-26T16:02:00Z", "failed_login", "10.0.10.1", "alice"),
        _log(4, "2026-12-26T16:03:00Z", "successful_login", "10.0.10.1", "bob", status="success"),
    ]
    assert detect_suspicious_login_after_failures(logs, DEFAULT_RULE_SETTINGS) == []


def test_suspicious_login_window_expiry_no_false_positive() -> None:
    # 3 failures 40 minutes prior to success (window is 15 min) -> must NOT alert
    logs = [
        _log(1, "2026-12-26T15:00:00Z", "failed_login", "192.0.2.77", "deploy"),
        _log(2, "2026-12-26T15:01:00Z", "failed_login", "192.0.2.77", "deploy"),
        _log(3, "2026-12-26T15:02:00Z", "failed_login", "192.0.2.77", "deploy"),
        _log(4, "2026-12-26T15:45:00Z", "successful_login", "192.0.2.77", "deploy", status="success"),
    ]
    assert detect_suspicious_login_after_failures(logs, DEFAULT_RULE_SETTINGS) == []


def test_unusual_activity_respects_removed_event_id() -> None:
    custom_settings = dict(DEFAULT_RULE_SETTINGS, high_risk_event_ids=["1102"])
    logs = [
        _log(1, "2026-12-26T11:23:00Z", "account_locked", "203.0.113.88", "bob", status="failure", event_id="4740"),
    ]
    assert detect_unusual_activity(logs, custom_settings) == []
