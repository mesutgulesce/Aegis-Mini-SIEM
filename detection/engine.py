"""Threat detection engine orchestrating all configurable rules."""

from __future__ import annotations

from typing import Any, Callable

from core.config import SEVERITY_ORDER
from core.models import DetectionAlert
from database.db import SIEMDatabase
from detection.rules import (
    detect_brute_force,
    detect_off_hours_logins,
    detect_password_spraying,
    detect_suspicious_login_after_failures,
    detect_unusual_activity,
)

RuleFn = Callable[[list[dict[str, Any]], dict[str, Any]], list[DetectionAlert]]

RULE_REGISTRY: tuple[tuple[str, str, RuleFn], ...] = (
    ("RULE-001", "Brute Force Detection", detect_brute_force),
    ("RULE-002", "Password Spraying Detection", detect_password_spraying),
    ("RULE-003", "Suspicious Login After Failures", detect_suspicious_login_after_failures),
    ("RULE-004", "Off-Hours Login Detection", detect_off_hours_logins),
    ("RULE-005", "Unusual / Privileged Activity", detect_unusual_activity),
)


def evaluate_rules(
    logs: list[dict[str, Any]], settings: dict[str, Any]
) -> list[DetectionAlert]:
    """Run all enabled rules against the provided normalized log dicts."""
    alerts: list[DetectionAlert] = []
    for _rule_id, _name, fn in RULE_REGISTRY:
        alerts.extend(fn(logs, settings))

    alerts.sort(
        key=lambda a: (SEVERITY_ORDER.get(a.severity, 99), a.timestamp),
        reverse=False,
    )
    return alerts


def run_detection_on_db(db: SIEMDatabase) -> dict[str, Any]:
    """Execute the detection engine on all logs stored in SQLite."""
    settings = db.get_settings()
    logs = db.get_all_logs_for_detection()
    alerts = evaluate_rules(logs, settings)
    created = db.upsert_alerts(alerts)

    by_rule: dict[str, int] = {}
    for alert in alerts:
        by_rule[alert.rule_id] = by_rule.get(alert.rule_id, 0) + 1

    return {
        "logs_scanned": len(logs),
        "alerts_evaluated": len(alerts),
        "new_alerts_created": created,
        "by_rule": by_rule,
    }
