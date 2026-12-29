"""Unit tests for log collectors, deduplication, and demo data loading."""

from pathlib import Path

from collectors.csv_collector import parse_csv_logs
from collectors.json_collector import parse_json_logs
from collectors.linux_auth_collector import parse_linux_auth_logs
from collectors.manager import ingest_bytes, load_demo_data
from database.db import SIEMDatabase


def test_parse_linux_auth_logs_and_errors() -> None:
    sample = "\n".join(
        [
            "Dec 26 12:00:01 web-01 sshd[101]: Failed password for root from 203.0.113.45 port 40100 ssh2",
            "Dec 26 12:01:02 web-01 sshd[102]: Accepted publickey for alice from 10.0.10.21 port 51000 ssh2",
            "INVALID GARBAGE LINE WITHOUT SYSLOG HEADER",
        ]
    )
    logs, errors, total, fmt = parse_linux_auth_logs(sample, "test.log", default_year=2026)
    assert fmt == "linux_auth"
    assert total == 3
    assert len(logs) == 2
    assert len(errors) == 1
    assert logs[0].event_type == "failed_login"
    assert logs[0].username == "root"
    assert logs[0].ip_address == "203.0.113.45"
    assert logs[1].event_type == "successful_login"


def test_parse_windows_csv_logs() -> None:
    csv_text = (
        "TimeCreated,EventID,TargetUserName,IpAddress,Computer,LevelDisplayName,Message\n"
        "2026-12-26 11:20:00,4625,administrator,203.0.113.88,DC-01,Audit Failure,Logon failed\n"
        "bad-date,4624,jdoe,10.0.20.11,WS-01,Information,Bad timestamp row\n"
    )
    logs, errors, total, fmt = parse_csv_logs(csv_text, "win.csv")
    assert fmt == "windows_csv"
    assert total == 2
    assert len(logs) == 1
    assert len(errors) == 1
    assert logs[0].event_type == "failed_login"
    assert logs[0].event_id == "4625"


def test_parse_json_and_jsonl_and_redaction() -> None:
    json_text = '[{"timestamp":"2026-12-26T10:00:00Z","event_type":"failed_login","username":"api","ip_address":"192.0.2.10","message":"token=mysecret123"}]'
    logs, errors, total, fmt = parse_json_logs(json_text, "events.json")
    assert total == 1 and len(logs) == 1 and len(errors) == 0
    assert "mysecret123" not in logs[0].message
    assert "[REDACTED]" in logs[0].message

    jsonl_text = (
        '{"timestamp":"2026-12-26T10:00:00Z","event_type":"successful_login","username":"bob"}\n'
        '{broken json line\n'
    )
    logs2, errors2, _, _ = parse_json_logs(jsonl_text, "events.jsonl")
    assert len(logs2) == 1
    assert len(errors2) == 1


def test_deduplication_on_reimport(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "test.db")
    content = b"Dec 26 12:00:01 web-01 sshd[101]: Failed password for root from 203.0.113.45 port 40100 ssh2\n"
    r1 = ingest_bytes(db, "auth.log", content, format_hint="linux_auth")
    r2 = ingest_bytes(db, "auth.log", content, format_hint="linux_auth")
    assert r1.imported_count == 1 and r1.duplicate_count == 0
    assert r2.imported_count == 0 and r2.duplicate_count == 1


def test_load_demo_data_end_to_end(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "demo.db")
    results = load_demo_data(db)
    assert len(results) == 3
    for res in results:
        assert res.fatal_error is None
        assert res.imported_count > 0
        assert res.error_count == 0

    # Second load should import 0 new records due to deduplication
    results_again = load_demo_data(db)
    assert sum(r.imported_count for r in results_again) == 0
    assert sum(r.duplicate_count for r in results_again) > 0


def test_linux_auth_iso_offset_and_invalid_ip_safety() -> None:
    sample = "\n".join(
        [
            "2026-12-26T15:00:00+03:00 web-01 sshd[101]: Failed password for root from 203.0.113.45 port 40100 ssh2",
            "2026-12-26T15:01:00+03:00 web-01 sshd[102]: Failed password for root from not-a-real-ip port 40101 ssh2",
        ]
    )
    logs, errors, total, _ = parse_linux_auth_logs(sample, "iso_auth.log")
    assert total == 2
    assert len(errors) == 0
    assert len(logs) == 2
    assert logs[0].timestamp == "2026-12-26T12:00:00"
    assert logs[0].ip_address == "203.0.113.45"
    assert logs[1].ip_address is None


def test_csv_skips_blank_lines() -> None:
    csv_text = (
        "timestamp,event_type,username,ip_address,status,message\n"
        "2026-12-26 10:00:00,failed_login,alice,192.0.2.10,failure,Bad pass\n"
        "     ,     ,     ,     ,     ,     \n"
        "2026-12-26 10:01:00,successful_login,alice,192.0.2.10,success,OK\n"
    )
    logs, errors, total, _ = parse_csv_logs(csv_text, "blanks.csv")
    assert total == 2
    assert len(logs) == 2
    assert len(errors) == 0
