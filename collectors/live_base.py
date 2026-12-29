"""Extensible abstract interface for real-time log collectors.

Future collectors (e.g., Linux Syslog UDP/TCP, Linux auth.log tailer,
application log watchers) only need to subclass `LiveCollector` and emit
standardized `NormalizedLog` records without changing the detection engine.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from core.models import NormalizedLog


@dataclass(slots=True)
class CollectorBatch:
    """Result of a single polling cycle from a live collector."""

    logs: list[NormalizedLog] = field(default_factory=list)
    new_checkpoints: dict[str, int] = field(default_factory=dict)
    channel_status: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    latency_ms: float = 0.0


class LiveCollector(ABC):
    """Base contract for any real-time/incremental log source collector."""

    name: str
    origin: str

    @abstractmethod
    def collect_new(self, checkpoints: dict[str, int]) -> CollectorBatch:
        """Collect only new log records beyond the given per-channel checkpoints.

        Must be strictly read-only and never raise uncaught exceptions for
        expected permission or empty-channel errors.
        """

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Return lightweight diagnostic information about source availability."""
