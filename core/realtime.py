"""Background real-time monitoring coordinator for Aegis Mini SIEM.

Runs a lightweight daemon thread that periodically polls registered live
collectors, persists checkpoints and normalized events to SQLite, and
triggers the existing rule-based detection engine with full historical context.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from collectors.live_base import LiveCollector
from collectors.windows_live_collector import WindowsEventLogLiveCollector, is_windows_admin
from core.config import DEFAULT_POLL_INTERVAL_SECONDS, WINDOWS_LOG_CHANNELS
from database.db import SIEMDatabase
from detection.engine import run_detection_on_db


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


class RealtimeMonitor:
    """Thread-safe lifecycle and telemetry manager for live log collectors."""

    def __init__(
        self,
        db: SIEMDatabase,
        collector: LiveCollector | None = None,
        *,
        poll_interval_seconds: int = DEFAULT_POLL_INTERVAL_SECONDS,
    ) -> None:
        self.db = db
        self.collector: LiveCollector = collector or WindowsEventLogLiveCollector(
            channels=WINDOWS_LOG_CHANNELS
        )
        self.poll_interval_seconds = max(5, min(int(poll_interval_seconds), 60))

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.RLock()

        self._running = False
        self._started_at: str | None = None
        self._last_poll_time: str | None = None
        self._last_success_time: str | None = None
        self._last_latency_ms: float = 0.0
        self._total_cycles: int = 0
        self._total_collected: int = 0
        self._total_duplicates: int = 0
        self._new_alerts_last_cycle: int = 0
        self._total_new_alerts: int = 0
        self._channel_status: dict[str, str] = {}
        self._errors: list[str] = []

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return bool(self._running and self._thread is not None and self._thread.is_alive())

    def configure(self, *, poll_interval_seconds: int | None = None, channels: list[str] | None = None) -> None:
        with self._state_lock:
            if poll_interval_seconds is not None:
                self.poll_interval_seconds = max(5, min(int(poll_interval_seconds), 60))
            if channels is not None and isinstance(self.collector, WindowsEventLogLiveCollector):
                self.collector.set_channels(channels)

    def start(self) -> bool:
        """Start the background monitoring thread. Returns True if newly started."""
        with self._state_lock:
            if self._running and self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event.clear()
            self._running = True
            self._started_at = _utc_now_str()
            self._thread = threading.Thread(
                target=self._loop,
                name="aegis-realtime-monitor",
                daemon=True,
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = 5.0) -> bool:
        """Signal the background monitor to stop gracefully."""
        with self._state_lock:
            if not self._running and self._thread is None:
                return False
            self._stop_event.set()
            thread = self._thread
            self._running = False

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

        with self._state_lock:
            self._thread = None
        return True

    def run_once(self) -> dict[str, Any]:
        """Execute a single synchronous collect -> persist -> detect cycle."""
        now = _utc_now_str()
        checkpoints = self.db.get_checkpoints(self.collector.name)

        try:
            batch = self.collector.collect_new(checkpoints)
        except Exception as exc:
            with self._state_lock:
                self._last_poll_time = now
                self._total_cycles += 1
                self._errors = [f"Collector failure: {exc}"]
            return {"imported": 0, "duplicates": 0, "new_alerts": 0, "errors": [str(exc)]}

        imported, duplicates = self.db.insert_logs(batch.logs)
        if batch.new_checkpoints:
            self.db.save_checkpoints(self.collector.name, batch.new_checkpoints)

        new_alerts = 0
        if imported > 0:
            # Always evaluate against full SQLite history so multi-event rules work across polls
            det_result = run_detection_on_db(self.db)
            new_alerts = int(det_result.get("new_alerts_created", 0))

        with self._state_lock:
            self._last_poll_time = now
            self._total_cycles += 1
            self._last_latency_ms = batch.latency_ms
            self._total_collected += imported
            self._total_duplicates += duplicates
            self._new_alerts_last_cycle = new_alerts
            self._total_new_alerts += new_alerts
            self._channel_status = dict(batch.channel_status)
            self._errors = list(batch.errors)
            if not batch.errors or any(
                "Active" in status for status in batch.channel_status.values()
            ):
                self._last_success_time = now

        return {
            "imported": imported,
            "duplicates": duplicates,
            "new_alerts": new_alerts,
            "latency_ms": batch.latency_ms,
            "channel_status": dict(batch.channel_status),
            "errors": list(batch.errors),
        }

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self.run_once()
            self._stop_event.wait(timeout=self.poll_interval_seconds)

    def get_status(self) -> dict[str, Any]:
        checkpoints = self.db.get_checkpoints(self.collector.name)
        origin_counts = self.db.get_origin_counts()
        with self._state_lock:
            return {
                "running": bool(self._running and self._thread is not None and self._thread.is_alive()),
                "collector_name": self.collector.name,
                "is_admin": is_windows_admin(),
                "poll_interval_seconds": self.poll_interval_seconds,
                "started_at": self._started_at,
                "last_poll_time": self._last_poll_time,
                "last_success_time": self._last_success_time,
                "last_latency_ms": self._last_latency_ms,
                "total_cycles": self._total_cycles,
                "total_collected_session": self._total_collected,
                "total_live_logs_db": origin_counts.get("windows_live", 0),
                "total_duplicates_session": self._total_duplicates,
                "new_alerts_last_cycle": self._new_alerts_last_cycle,
                "total_new_alerts_session": self._total_new_alerts,
                "channel_status": dict(self._channel_status),
                "checkpoints": checkpoints,
                "errors": list(self._errors),
                "channels": list(getattr(self.collector, "channels", WINDOWS_LOG_CHANNELS)),
            }


# Process-wide singleton so Streamlit reruns reuse the same background thread
_MONITOR_LOCK = threading.Lock()
_MONITOR_INSTANCE: RealtimeMonitor | None = None


def get_realtime_monitor(db: SIEMDatabase) -> RealtimeMonitor:
    """Return the singleton RealtimeMonitor bound to the given database path."""
    global _MONITOR_INSTANCE
    with _MONITOR_LOCK:
        if _MONITOR_INSTANCE is None or _MONITOR_INSTANCE.db.db_path != db.db_path:
            _MONITOR_INSTANCE = RealtimeMonitor(db)
        return _MONITOR_INSTANCE
