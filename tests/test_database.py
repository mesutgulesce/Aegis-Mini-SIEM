"""Unit tests for SQLite persistence, parameterized safety, and incident workflow."""

from pathlib import Path

from core.models import DetectionAlert, NormalizedLog
from database.db import SIEMDatabase


def test_incident_workflow_and_history(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "db_test.db")
    db.insert_logs(
        [
            NormalizedLog(
                timestamp="2026-12-26T12:00:00",
                source_type="linux_auth",
                source_file="test.log",
                event_type="failed_login",
                username="root",
                ip_address="203.0.113.5",
                status="failure",
                message="Failed password",
                raw_data="raw line",
                log_hash="hash_001",
            )
        ]
    )
    logs = db.get_logs()
    assert len(logs) == 1

    alert = DetectionAlert(
        alert_id="ALT-20261226-TEST0001",
        rule_id="RULE-001",
        event_type="Brute Force Suspected",
        ip_address="203.0.113.5",
        username="root",
        timestamp="2026-12-26T12:00:00",
        severity="High",
        description="Test brute force alert",
        fingerprint="fp_001",
        related_log_ids=[logs[0]["id"]],
    )
    assert db.upsert_alerts([alert]) == 1
    assert db.upsert_alerts([alert]) == 0  # Deduplicated

    assert db.update_alert_status(alert.alert_id, "Investigating", actor="Analyst A")
    assert db.add_incident_note(alert.alert_id, "Checking firewall logs.", author="Analyst A")
    assert db.update_alert_status(alert.alert_id, "Resolved", actor="Analyst A")

    updated = db.get_alert_by_id(alert.alert_id)
    assert updated is not None and updated["status"] == "Resolved"
    assert len(db.get_alert_logs(alert.alert_id)) == 1
    assert len(db.get_incident_notes(alert.alert_id)) == 1
    assert len(db.get_incident_history(alert.alert_id)) == 4


def test_sql_injection_search_is_safe(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "sqli.db")
    malicious = "' OR 1=1; DROP TABLE logs; --"
    assert db.get_logs(search=malicious) == []
    assert db.get_alerts(search=malicious) == []
    # Table must still exist and function
    assert db.get_dashboard_stats()["total_logs"] == 0


def test_settings_persistence_and_clear(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "settings.db")
    db.save_settings({"brute_force_threshold": 12})
    assert db.get_settings()["brute_force_threshold"] == 12
    db.clear_all_data()
    assert db.get_settings()["brute_force_threshold"] == 12
