"""Tests for real Windows Event Log CSV/JSON export formats and origin separation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from collectors.base import extract_windows_message_fields, normalize_timestamp
from collectors.manager import ingest_bytes, load_demo_data
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db


REAL_4625_MSG = """An account failed to log on.

Subject:
\tSecurity ID:\t\tS-1-0-0
\tAccount Name:\t\t-
\tAccount Domain:\t\t-

Account For Which Logon Failed:
\tSecurity ID:\t\tS-1-0-0
\tAccount Name:\t\ttest_user
\tAccount Domain:\t\tCORP

Network Information:
\tWorkstation Name:\tREMOTE-PC
\tSource Network Address:\t198.51.100.77
\tSource Port:\t\t54321
"""

REAL_4624_MSG = """An account was successfully logged on.

Subject:
\tAccount Name:\t\tWIN-PC$
\tAccount Domain:\t\tWORKGROUP

New Logon:
\tAccount Name:\t\ttest_user
\tAccount Domain:\t\tWIN-PC

Network Information:
\tSource Network Address:\t198.51.100.77
\tSource Port:\t\t54330
"""


def test_normalize_powershell_ms_json_date() -> None:
    # 2026-12-26T12:00:00Z in epoch milliseconds
    ts = normalize_timestamp("/Date(1798286400000)/")
    assert ts == "2026-12-26T12:00:00"
    ts_offset = normalize_timestamp("/Date(1798286400000+0300)/")
    assert ts_offset == "2026-12-26T12:00:00"
    # Turkish/European Event Viewer format
    assert normalize_timestamp("26.12.2026 14:30:05") == "2026-12-26T14:30:05"


def test_extract_windows_message_fields_prefers_target_account() -> None:
    user_fail, ip_fail = extract_windows_message_fields(REAL_4625_MSG)
    assert user_fail == "test_user"
    assert ip_fail == "198.51.100.77"

    user_ok, ip_ok = extract_windows_message_fields(REAL_4624_MSG)
    assert user_ok == "test_user"
    assert ip_ok == "198.51.100.77"

    # Missing/dash fields should return None safely
    user_none, ip_none = extract_windows_message_fields("Account Name: -\nSource Network Address: -")
    assert user_none is None
    assert ip_none is None


def test_real_windows_json_all_event_ids_and_detection(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "win_real.db")
    base_ms = 1798286400000  # 2026-12-26T12:00:00Z

    events = [
        # 5x 4625 failed logins -> triggers RULE-001 (Brute Force)
        *[
            {
                "TimeCreated": f"/Date({base_ms + i * 20000})/",
                "Id": 4625,
                "ProviderName": "Microsoft-Windows-Security-Auditing",
                "LevelDisplayName": "Information",
                "MachineName": "LAPTOP-TEST",
                "Message": REAL_4625_MSG,
            }
            for i in range(5)
        ],
        # Followed by 4624 success -> triggers RULE-003 (Suspicious Login After Failures)
        {
            "TimeCreated": f"/Date({base_ms + 150000})/",
            "Id": 4624,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": "Information",
            "MachineName": "LAPTOP-TEST",
            "Message": REAL_4624_MSG,
        },
        # High-risk Event IDs -> trigger RULE-005
        {
            "TimeCreated": f"/Date({base_ms + 200000})/",
            "Id": 4720,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": "Information",
            "MachineName": "LAPTOP-TEST",
            "Message": "A user account was created.\nTarget Account:\n\tAccount Name:\tnew_local",
        },
        {
            "TimeCreated": f"/Date({base_ms + 210000})/",
            "Id": 4726,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": "Information",
            "MachineName": "LAPTOP-TEST",
            "Message": "A user account was deleted.\nTarget Account:\n\tAccount Name:\tnew_local",
        },
        {
            "TimeCreated": f"/Date({base_ms + 220000})/",
            "Id": 4732,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": "Information",
            "MachineName": "LAPTOP-TEST",
            "Message": "A member was added to a security-enabled local group.\nMember:\n\tAccount Name:\tnew_local",
        },
        {
            "TimeCreated": f"/Date({base_ms + 230000})/",
            "Id": 4740,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": "Information",
            "MachineName": "LAPTOP-TEST",
            "Message": "A user account was locked out.\nAccount That Was Locked Out:\n\tAccount Name:\ttest_user",
        },
        {
            "TimeCreated": f"/Date({base_ms + 240000})/",
            "Id": 1102,
            "ProviderName": "Microsoft-Windows-Eventlog",
            "LevelDisplayName": "Information",
            "MachineName": "LAPTOP-TEST",
            "Message": "The audit log was cleared.",
        },
        # Sparse/missing message event must not crash
        {
            "TimeCreated": f"/Date({base_ms + 250000})/",
            "Id": 4624,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": None,
            "MachineName": None,
            "Message": None,
        },
    ]

    res = ingest_bytes(
        db,
        "windows_security_export.json",
        json.dumps(events).encode("utf-8"),
        format_hint="auto",
    )
    assert res.fatal_error is None
    assert res.imported_count == len(events)
    assert res.error_count == 0
    assert res.source_type == "windows_json"

    real_logs = db.get_logs(origin="manual_import")
    assert len(real_logs) == len(events)
    assert all(l["origin"] == "manual_import" for l in real_logs)

    summary = run_detection_on_db(db)
    assert summary["by_rule"].get("RULE-001", 0) >= 1
    assert summary["by_rule"].get("RULE-003", 0) >= 1
    assert summary["by_rule"].get("RULE-005", 0) >= 5  # 4720, 4726, 4732, 4740, 1102


def test_real_windows_csv_export_and_demo_separation(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "mixed.db")
    load_demo_data(db)

    csv_content = (
        '"TimeCreated","Id","ProviderName","LevelDisplayName","MachineName","Message"\n'
        '"26.12.2026 14:30:05","4625","Microsoft-Windows-Security-Auditing","Information","MY-PC","'
        + REAL_4625_MSG.replace('"', '""')
        + '"\n'
    )
    res = ingest_bytes(
        db,
        "windows_security_export.csv",
        csv_content.encode("utf-8"),
        format_hint="auto",
    )
    assert res.fatal_error is None
    assert res.imported_count == 1
    assert res.error_count == 0
    assert res.source_type == "windows_csv"

    demo_logs = db.get_logs(origin="demo")
    real_logs = db.get_logs(origin="manual_import")
    assert len(demo_logs) > 0
    assert len(real_logs) == 1
    assert real_logs[0]["username"] == "test_user"
    assert real_logs[0]["ip_address"] == "198.51.100.77"
    assert real_logs[0]["event_id"] == "4625"


def test_legacy_db_migrates_origin_column(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute(
        """
        CREATE TABLE logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            log_hash TEXT NOT NULL UNIQUE,
            timestamp TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_file TEXT NOT NULL,
            event_type TEXT NOT NULL,
            event_id TEXT,
            username TEXT,
            ip_address TEXT,
            hostname TEXT,
            status TEXT NOT NULL,
            severity_hint TEXT NOT NULL DEFAULT 'Low',
            message TEXT NOT NULL,
            raw_data TEXT NOT NULL,
            imported_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO logs (log_hash, timestamp, source_type, source_file, event_type, status, message, raw_data, imported_at) "
        "VALUES ('h1', '2026-12-26T10:00:00', 'windows_csv', 'demo_windows_events.csv', 'failed_login', 'failure', 'm', 'r', '2026-12-26T10:00:00')"
    )
    conn.execute(
        "INSERT INTO logs (log_hash, timestamp, source_type, source_file, event_type, status, message, raw_data, imported_at) "
        "VALUES ('h2', '2026-12-26T10:01:00', 'windows_csv', 'my_real_export.csv', 'failed_login', 'failure', 'm', 'r', '2026-12-26T10:01:00')"
    )
    conn.commit()
    conn.close()

    migrated = SIEMDatabase(db_file)
    assert len(migrated.get_logs(origin="demo")) == 1
    assert len(migrated.get_logs(origin="manual_import")) == 1
