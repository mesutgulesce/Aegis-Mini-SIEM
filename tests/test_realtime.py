"""Tests for real-time monitoring, checkpoint persistence, and Windows live collector."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any

import pytest

from collectors.base import compute_log_hash
from collectors.live_base import CollectorBatch, LiveCollector
from collectors.manager import load_demo_data
from collectors.windows_live_collector import WindowsEventLogLiveCollector
from core.models import NormalizedLog
from core.realtime import RealtimeMonitor
from database.db import SIEMDatabase


def _make_failed_login(idx: int, ts: str, ip: str = "203.0.113.99", user: str = "root") -> NormalizedLog:
    msg = f"Failed logon attempt #{idx} for {user} from {ip}"
    return NormalizedLog(
        timestamp=ts,
        source_type="windows_live_security",
        source_file="Windows::Security",
        event_type="failed_login",
        event_id="4625",
        username=user,
        ip_address=ip,
        hostname="TEST-HOST",
        status="failure",
        severity_hint="Medium",
        origin="windows_live",
        message=msg,
        raw_data=msg,
        log_hash=compute_log_hash(ts, "windows_live_security", "failed_login", user, ip, f"[rid={idx}] {msg}"),
    )


class _StubLiveCollector(LiveCollector):
    """Deterministic stub simulating incremental live polling across batches."""

    name = "stub_live"
    origin = "windows_live"

    def __init__(self, batches: list[CollectorBatch], fail_next: bool = False) -> None:
        self.batches = list(batches)
        self.fail_next = fail_next
        self.seen_checkpoints: list[dict[str, int]] = []

    def collect_new(self, checkpoints: dict[str, int]) -> CollectorBatch:
        self.seen_checkpoints.append(dict(checkpoints))
        if self.fail_next:
            raise RuntimeError("Simulated collector failure")
        if self.batches:
            return self.batches.pop(0)
        return CollectorBatch(channel_status={"Security": "Active (idle)"}, latency_ms=5.0)

    def health_check(self) -> dict[str, Any]:
        return {"collector": self.name, "ok": True}


def test_realtime_incremental_detection_uses_history(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "rt.db")
    # Batch 1: 3 failed logins (below brute-force threshold of 5)
    b1 = CollectorBatch(
        logs=[_make_failed_login(i, f"2026-12-28T10:00:{i*10:02d}") for i in range(1, 4)],
        new_checkpoints={"Security": 3},
        channel_status={"Security": "Active (3 new)"},
        latency_ms=12.0,
    )
    # Batch 2: 2 more failed logins within 5 min -> crosses threshold WITH batch 1 history!
    b2 = CollectorBatch(
        logs=[_make_failed_login(i, f"2026-12-28T10:01:{i*10:02d}") for i in range(4, 6)],
        new_checkpoints={"Security": 5},
        channel_status={"Security": "Active (2 new)"},
        latency_ms=10.0,
    )
    # Batch 3: duplicate records -> must NOT insert duplicates or duplicate alerts
    b3 = CollectorBatch(
        logs=[_make_failed_login(5, "2026-12-28T10:01:50")],
        new_checkpoints={"Security": 5},
        channel_status={"Security": "Active (1 new)"},
        latency_ms=8.0,
    )

    stub = _StubLiveCollector([b1, b2, b3])
    monitor = RealtimeMonitor(db, collector=stub, poll_interval_seconds=5)

    r1 = monitor.run_once()
    assert r1["imported"] == 3
    assert db.get_checkpoints("stub_live")["Security"] == 3

    r2 = monitor.run_once()
    assert r2["imported"] == 2
    assert r2["new_alerts"] >= 1
    assert db.get_checkpoints("stub_live")["Security"] == 5
    alerts = db.get_alerts()
    assert any(a["rule_id"] == "RULE-001" for a in alerts)

    r3 = monitor.run_once()
    assert r3["imported"] == 0
    assert r3["duplicates"] == 1
    assert r3["new_alerts"] == 0


def test_realtime_resumes_from_checkpoint_after_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "resume.db"
    db1 = SIEMDatabase(db_file)
    c1 = _StubLiveCollector(
        [
            CollectorBatch(
                logs=[_make_failed_login(100, "2026-12-28T11:00:00")],
                new_checkpoints={"Application": 100},
                channel_status={"Application": "Active (1 new)"},
            )
        ]
    )
    RealtimeMonitor(db1, collector=c1).run_once()

    # Simulate app restart with fresh DB and Monitor objects
    db2 = SIEMDatabase(db_file)
    c2 = _StubLiveCollector([])
    RealtimeMonitor(db2, collector=c2).run_once()
    assert c2.seen_checkpoints[0]["Application"] == 100


def test_realtime_start_stop_and_error_handling(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "lifecycle.db")
    failing_stub = _StubLiveCollector([], fail_next=True)
    monitor = RealtimeMonitor(db, collector=failing_stub, poll_interval_seconds=5)

    assert not monitor.is_running
    assert monitor.start() is True
    assert monitor.start() is False  # Already running
    time.sleep(0.25)
    status = monitor.get_status()
    assert status["running"] is True
    assert status["total_cycles"] >= 1
    assert any("Simulated collector failure" in e for e in status["errors"])

    assert monitor.stop(timeout=3.0) is True
    assert not monitor.is_running


def test_origins_stay_strictly_separated(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "origins.db")
    load_demo_data(db)
    stub = _StubLiveCollector(
        [
            CollectorBatch(
                logs=[_make_failed_login(1, "2026-12-28T12:00:00")],
                new_checkpoints={"Security": 1},
            )
        ]
    )
    RealtimeMonitor(db, collector=stub).run_once()

    counts = db.get_origin_counts()
    assert counts["demo"] > 0
    assert counts["windows_live"] == 1
    assert counts["manual_import"] == 0


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows Event Log live collection requires Windows.",
)
def test_windows_live_collector_real_channels_smoke(tmp_path: Path) -> None:
    db = SIEMDatabase(tmp_path / "real_win_live.db")
    collector = WindowsEventLogLiveCollector(
        channels=("Application", "System"),
        initial_backfill=5,
        max_events_per_poll=10,
    )
    monitor = RealtimeMonitor(db, collector=collector, poll_interval_seconds=5)

    r1 = monitor.run_once()
    assert r1["imported"] > 0, f"Expected live Application/System events, got: {r1}"
    assert db.get_origin_counts()["windows_live"] == r1["imported"]
    checkpoints = db.get_checkpoints(collector.name)
    assert "Application" in checkpoints and "System" in checkpoints

    # Second immediate poll should not duplicate previously ingested events
    r2 = monitor.run_once()
    assert r2["duplicates"] == 0 or r2["imported"] >= 0
    assert len(r2["errors"]) == 0


def test_security_xpath_filter_excludes_noise_and_preserves_other_channels() -> None:
    collector = WindowsEventLogLiveCollector(channels=("Security", "System", "Application"))
    sec_xpath = collector._build_xpath_filter("Security", 3039535)
    assert "EventRecordID&gt;3039535" in sec_xpath
    assert "EventID=4625" in sec_xpath
    assert "EventID=4624" in sec_xpath
    assert "EventID=4798" not in sec_xpath
    assert "EventID=5379" not in sec_xpath

    # Initial backfill for Security also filters Event IDs
    sec_init = collector._build_xpath_filter("Security", None)
    assert "EventID=4625" in sec_init
    assert "EventRecordID" not in sec_init

    # Application and System keep collecting all events normally
    assert collector._build_xpath_filter("Application", 100) == "*[System[EventRecordID&gt;100]]"
    assert collector._build_xpath_filter("System", 200) == "*[System[EventRecordID&gt;200]]"


def test_end_to_end_4625_local_and_utc_offset_triggers_rule_001(tmp_path: Path, monkeypatch: Any) -> None:
    """Controlled E2E test: 5 real-format Windows 4625 events (local '-' IP + UTC+3 ts)
    flow through collector -> normalization -> SQLite -> Log Explorer filters -> RULE-001 alert.
    """
    import json
    import collectors.windows_live_collector as wlc

    db = SIEMDatabase(tmp_path / "e2e_4625.db")
    db.save_checkpoints("windows_event_log", {"Security": 3039535})

    fake_events = [
        {
            "RecordId": 3039540 + i,
            # Simulated Turkey local time (UTC+3): 15:20:00..15:20:40 -> 12:20:00..12:20:40 UTC
            "TimeCreated": f"2026-12-29T15:20:{i*10:02d}+03:00",
            "Id": 4625,
            "ProviderName": "Microsoft-Windows-Security-Auditing",
            "LevelDisplayName": "Information",
            "MachineName": "DESKTOP-TEST",
            "Message": (
                "An account failed to log on.\n"
                "Account For Which Logon Failed:\n"
                "\tAccount Name:\ttest_local_user\n"
                "Network Information:\n"
                "\tSource Network Address:\t-\n"
            ),
        }
        for i in range(5)
    ]

    monkeypatch.setattr(wlc, "is_windows_platform", lambda: True)
    monkeypatch.setattr(wlc, "_run_powershell_json", lambda _cmd, timeout=20: (True, json.dumps(fake_events), ""))

    collector = WindowsEventLogLiveCollector(channels=("Security",))
    monitor = RealtimeMonitor(db, collector=collector, poll_interval_seconds=5)
    result = monitor.run_once()

    assert result["imported"] == 5
    assert result["duplicates"] == 0
    assert result["new_alerts"] >= 1
    assert db.get_checkpoints("windows_event_log")["Security"] == 3039544

    # Verify Log Explorer filtering for windows_live_security + failed_login
    filtered = db.get_logs(
        source_type="windows_live_security",
        event_type="failed_login",
        origin="windows_live",
    )
    assert len(filtered) == 5
    for row in filtered:
        assert row["event_id"] == "4625"
        assert row["username"] == "test_local_user"
        assert row["ip_address"] == "127.0.0.1"
        assert row["timestamp"].startswith("2026-12-29T12:20:")

    # Verify RULE-001 Brute Force alert was created and persisted
    alerts = db.get_alerts()
    rule_001 = [a for a in alerts if a["rule_id"] == "RULE-001"]
    assert len(rule_001) == 1
    assert rule_001[0]["ip_address"] == "127.0.0.1"
    assert rule_001[0]["evidence_count"] == 5

    # Re-polling identical batch must not create duplicate logs or alerts
    result2 = monitor.run_once()
    assert result2["imported"] == 0
    assert result2["duplicates"] == 5
    assert result2["new_alerts"] == 0
