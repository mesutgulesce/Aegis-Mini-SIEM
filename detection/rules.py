"""Explainable, configurable rule-based threat detection rules."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from core.models import DetectionAlert


def _parse_ts(ts: str | None) -> datetime | None:
    """Parse ISO-8601/space timestamps into timezone-aware UTC datetime objects.

    Supports trailing 'Z', explicit timezone offsets (e.g. +03:00, -05:00),
    fractional seconds, and naive timestamps (assumed UTC).
    Returns None if the timestamp cannot be parsed.
    """
    if not ts:
        return None
    text = str(ts).strip()
    if not text:
        return None

    iso_candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _utc_minute_bucket(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M")


def _parse_and_sort(events: list[dict[str, Any]]) -> list[tuple[datetime, dict[str, Any]]]:
    """Attach UTC datetime to events, skip unparseable entries, and sort chronologically."""
    parsed: list[tuple[datetime, dict[str, Any]]] = []
    for ev in events:
        dt = _parse_ts(ev.get("timestamp"))
        if dt is not None:
            parsed.append((dt, ev))
    parsed.sort(key=lambda item: (item[0], int(item[1].get("id") or 0)))
    return parsed


def _make_alert_id(rule_id: str, ts: str, fingerprint: str) -> str:
    date_part = ts[:10].replace("-", "")
    short_hash = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:8].upper()
    return f"ALT-{date_part}-{short_hash}"


def _make_fingerprint(rule_id: str, key: str, window_bucket: str) -> str:
    return hashlib.sha256(f"{rule_id}|{key}|{window_bucket}".encode("utf-8")).hexdigest()


def _is_failed_login(log: dict[str, Any]) -> bool:
    return log.get("event_type") == "failed_login" or (
        log.get("status") == "failure" and log.get("event_type") != "account_locked"
    )


def _is_successful_login(log: dict[str, Any]) -> bool:
    return log.get("event_type") == "successful_login"


def detect_brute_force(
    logs: list[dict[str, Any]], settings: dict[str, Any]
) -> list[DetectionAlert]:
    """Rule 1: >= N failed logins from the same IP within W minutes."""
    if not settings.get("brute_force_enabled", True):
        return []

    threshold = max(2, int(settings.get("brute_force_threshold", 5)))
    window_min = max(1, int(settings.get("brute_force_window_minutes", 5)))
    severity = str(settings.get("brute_force_severity", "High"))
    window = timedelta(minutes=window_min)

    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for log in logs:
        if _is_failed_login(log) and log.get("ip_address"):
            by_ip[str(log["ip_address"])].append(log)

    alerts: list[DetectionAlert] = []
    for ip, raw_events in by_ip.items():
        events = _parse_and_sort(raw_events)
        i = 0
        while i < len(events):
            start_dt = events[i][0]
            cluster = [events[i]]
            j = i + 1
            while j < len(events) and events[j][0] - start_dt <= window:
                cluster.append(events[j])
                j += 1

            if len(cluster) >= threshold:
                cluster_logs = [item[1] for item in cluster]
                users = sorted({str(e["username"]).strip() for e in cluster_logs if e.get("username")})
                last_ts = _utc_iso(cluster[-1][0])
                bucket = _utc_minute_bucket(start_dt)
                fp = _make_fingerprint("RULE-001", ip.strip().lower(), bucket)
                user_text = ", ".join(users[:5]) if users else "unknown"
                if len(users) > 5:
                    user_text += f" (+{len(users) - 5} more)"

                alerts.append(
                    DetectionAlert(
                        alert_id=_make_alert_id("RULE-001", last_ts, fp),
                        rule_id="RULE-001",
                        event_type="Brute Force Suspected",
                        ip_address=ip,
                        username=users[0] if len(users) == 1 else ", ".join(users[:3]) or None,
                        timestamp=last_ts,
                        severity=severity,
                        description=(
                            f"Detected {len(cluster_logs)} failed login attempts from IP {ip} "
                            f"within {window_min} minutes (threshold: {threshold}). "
                            f"Targeted account(s): {user_text}."
                        ),
                        fingerprint=fp,
                        related_log_ids=[int(e["id"]) for e in cluster_logs if e.get("id") is not None],
                    )
                )
                i = j  # Advance past this burst to avoid duplicate overlapping alerts
            else:
                i += 1
    return alerts


def detect_password_spraying(
    logs: list[dict[str, Any]], settings: dict[str, Any]
) -> list[DetectionAlert]:
    """Rule 2: >= M distinct usernames failed from the same IP within W minutes."""
    if not settings.get("password_spray_enabled", True):
        return []

    user_threshold = max(2, int(settings.get("password_spray_user_threshold", 4)))
    window_min = max(1, int(settings.get("password_spray_window_minutes", 15)))
    severity = str(settings.get("password_spray_severity", "High"))
    window = timedelta(minutes=window_min)

    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for log in logs:
        if _is_failed_login(log) and log.get("ip_address") and log.get("username"):
            by_ip[str(log["ip_address"])].append(log)

    alerts: list[DetectionAlert] = []
    for ip, raw_events in by_ip.items():
        events = _parse_and_sort(raw_events)
        i = 0
        while i < len(events):
            start_dt = events[i][0]
            cluster = [events[i]]
            j = i + 1
            while j < len(events) and events[j][0] - start_dt <= window:
                cluster.append(events[j])
                j += 1

            cluster_logs = [item[1] for item in cluster]
            distinct_users = sorted(
                {str(e["username"]).strip().lower() for e in cluster_logs if str(e.get("username") or "").strip()}
            )
            if len(distinct_users) >= user_threshold:
                last_ts = _utc_iso(cluster[-1][0])
                bucket = _utc_minute_bucket(start_dt)
                fp = _make_fingerprint("RULE-002", ip.strip().lower(), bucket)
                users_preview = ", ".join(distinct_users[:6])
                if len(distinct_users) > 6:
                    users_preview += f" (+{len(distinct_users) - 6} more)"

                alerts.append(
                    DetectionAlert(
                        alert_id=_make_alert_id("RULE-002", last_ts, fp),
                        rule_id="RULE-002",
                        event_type="Password Spraying Suspected",
                        ip_address=ip,
                        username=f"{len(distinct_users)} accounts",
                        timestamp=last_ts,
                        severity=severity,
                        description=(
                            f"IP {ip} targeted {len(distinct_users)} distinct user accounts with "
                            f"{len(cluster_logs)} failed logins within {window_min} minutes "
                            f"(threshold: {user_threshold} accounts). Targets: {users_preview}."
                        ),
                        fingerprint=fp,
                        related_log_ids=[int(e["id"]) for e in cluster_logs if e.get("id") is not None],
                    )
                )
                i = j
            else:
                i += 1
    return alerts


def detect_suspicious_login_after_failures(
    logs: list[dict[str, Any]], settings: dict[str, Any]
) -> list[DetectionAlert]:
    """Rule 3: Multiple failed logins followed by a successful login from the same IP."""
    if not settings.get("suspicious_login_enabled", True):
        return []

    fail_threshold = max(1, int(settings.get("suspicious_login_fail_threshold", 3)))
    window_min = max(1, int(settings.get("suspicious_login_window_minutes", 15)))
    severity = str(settings.get("suspicious_login_severity", "Critical"))
    window = timedelta(minutes=window_min)

    by_ip_user: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for log in logs:
        if log.get("ip_address") and (_is_failed_login(log) or _is_successful_login(log)):
            ip_key = str(log["ip_address"]).strip()
            user_key = str(log.get("username") or "").strip().lower()
            by_ip_user[(ip_key, user_key)].append(log)

    alerts: list[DetectionAlert] = []
    for (ip, user_lower), raw_events in by_ip_user.items():
        events = _parse_and_sort(raw_events)
        recent_fails: list[tuple[datetime, dict[str, Any]]] = []
        for ev_dt, ev in events:
            # Prune expired failures outside the detection window
            recent_fails = [
                (f_dt, f_ev) for f_dt, f_ev in recent_fails if timedelta(0) <= (ev_dt - f_dt) <= window
            ]
            if _is_failed_login(ev):
                recent_fails.append((ev_dt, ev))
            elif _is_successful_login(ev):
                if len(recent_fails) >= fail_threshold:
                    username = str(ev.get("username") or "unknown").strip() or "unknown"
                    ev_ts = _utc_iso(ev_dt)
                    fp = _make_fingerprint("RULE-003", f"{ip.lower()}|{user_lower}", ev_ts)
                    related = [f_ev for _, f_ev in recent_fails] + [ev]
                    alerts.append(
                        DetectionAlert(
                            alert_id=_make_alert_id("RULE-003", ev_ts, fp),
                            rule_id="RULE-003",
                            event_type="Suspicious Login After Failures",
                            ip_address=ip,
                            username=username,
                            timestamp=ev_ts,
                            severity=severity,
                            description=(
                                f"Successful login for '{username}' from IP {ip} occurred after "
                                f"{len(recent_fails)} failed login attempt(s) within {window_min} minutes. "
                                f"Possible credential compromise."
                            ),
                            fingerprint=fp,
                            related_log_ids=[int(r["id"]) for r in related if r.get("id") is not None],
                        )
                    )
                    recent_fails.clear()
    return alerts


def detect_off_hours_logins(
    logs: list[dict[str, Any]], settings: dict[str, Any]
) -> list[DetectionAlert]:
    """Rule 4: Successful login outside normal business hours."""
    if not settings.get("off_hours_enabled", True):
        return []

    start_hour = int(settings.get("off_hours_start", 22)) % 24
    end_hour = int(settings.get("off_hours_end", 6)) % 24
    severity = str(settings.get("off_hours_severity", "Medium"))

    def _is_off_hours(hour: int) -> bool:
        if start_hour > end_hour:
            return hour >= start_hour or hour < end_hour
        if start_hour < end_hour:
            return start_hour <= hour < end_hour
        return False

    alerts: list[DetectionAlert] = []
    for log in logs:
        if not _is_successful_login(log):
            continue
        dt = _parse_ts(log.get("timestamp"))
        if dt is None or not _is_off_hours(dt.hour):
            continue

        utc_ts = _utc_iso(dt)
        ip = str(log.get("ip_address") or "N/A").strip() or "N/A"
        user = str(log.get("username") or "unknown").strip() or "unknown"
        fp = _make_fingerprint("RULE-004", f"{ip.lower()}|{user.lower()}", utc_ts)
        alerts.append(
            DetectionAlert(
                alert_id=_make_alert_id("RULE-004", utc_ts, fp),
                rule_id="RULE-004",
                event_type="Off-Hours Login",
                ip_address=ip,
                username=user,
                timestamp=utc_ts,
                severity=severity,
                description=(
                    f"Successful login by '{user}' from {ip} at {utc_ts} UTC, "
                    f"outside configured business hours ({end_hour:02d}:00–{start_hour:02d}:00)."
                ),
                fingerprint=fp,
                related_log_ids=[int(log["id"])] if log.get("id") is not None else [],
            )
        )
    return alerts


def detect_unusual_activity(
    logs: list[dict[str, Any]], settings: dict[str, Any]
) -> list[DetectionAlert]:
    """Rule 5: High-risk security events and repeated privileged account failures."""
    if not settings.get("unusual_activity_enabled", True):
        return []

    privileged = {
        str(a).strip().lower()
        for a in settings.get("privileged_accounts", ["root", "admin", "administrator"])
    }
    high_risk_ids = {
        str(eid).strip()
        for eid in settings.get("high_risk_event_ids", ["4720", "4726", "4732", "4740", "1102"])
    }
    priv_fail_threshold = max(2, int(settings.get("privileged_fail_threshold", 3)))
    priv_window_min = max(1, int(settings.get("privileged_window_minutes", 30)))
    default_severity = str(settings.get("unusual_activity_severity", "Critical"))
    window = timedelta(minutes=priv_window_min)

    alerts: list[DetectionAlert] = []
    priv_fails: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for log in logs:
        dt = _parse_ts(log.get("timestamp"))
        if dt is None:
            continue
        utc_ts = _utc_iso(dt)
        ev_id = str(log.get("event_id") or "").strip()
        ev_type = str(log.get("event_type") or "")
        ip = str(log.get("ip_address") or "N/A").strip() or "N/A"
        user = str(log.get("username") or "unknown").strip() or "unknown"

        # 5a. High-risk security / Windows Event IDs
        # Respect configured high_risk_event_ids when a numeric Event ID is present
        is_high_risk_event = False
        if ev_id:
            is_high_risk_event = ev_id in high_risk_ids
        else:
            is_high_risk_event = ev_type in {
                "account_locked",
                "account_created",
                "account_deleted",
                "group_member_added",
                "audit_log_cleared",
            }

        if is_high_risk_event:
            sev = "Critical" if ev_id == "1102" or ev_type == "audit_log_cleared" else "High"
            fp = _make_fingerprint(
                "RULE-005A", f"{ev_id or ev_type}|{user.lower()}|{ip.lower()}", utc_ts
            )
            label = ev_type.replace("_", " ").title()
            alerts.append(
                DetectionAlert(
                    alert_id=_make_alert_id("RULE-005A", utc_ts, fp),
                    rule_id="RULE-005",
                    event_type=f"Unusual Activity: {label}",
                    ip_address=ip,
                    username=user if user != "unknown" else None,
                    timestamp=utc_ts,
                    severity=sev,
                    description=(
                        f"High-risk security event '{label}' (Event ID: {ev_id or 'N/A'}) "
                        f"involving account '{user}' from {ip}. Message: {str(log.get('message', ''))[:200]}"
                    ),
                    fingerprint=fp,
                    related_log_ids=[int(log["id"])] if log.get("id") is not None else [],
                )
            )

        # 5b. Collect failed logins against privileged accounts
        if _is_failed_login(log) and user.lower() in privileged:
            priv_fails[(ip, user.lower())].append(log)

    for (ip, user_lower), raw_events in priv_fails.items():
        events = _parse_and_sort(raw_events)
        i = 0
        while i < len(events):
            start_dt = events[i][0]
            cluster = [events[i]]
            j = i + 1
            while j < len(events) and events[j][0] - start_dt <= window:
                cluster.append(events[j])
                j += 1
            if len(cluster) >= priv_fail_threshold:
                cluster_logs = [item[1] for item in cluster]
                last_ts = _utc_iso(cluster[-1][0])
                bucket = _utc_minute_bucket(start_dt)
                fp = _make_fingerprint("RULE-005B", f"{ip.lower()}|{user_lower}", bucket)
                alerts.append(
                    DetectionAlert(
                        alert_id=_make_alert_id("RULE-005B", last_ts, fp),
                        rule_id="RULE-005",
                        event_type="Privileged Account Targeted",
                        ip_address=ip,
                        username=user_lower,
                        timestamp=last_ts,
                        severity=default_severity,
                        description=(
                            f"Privileged account '{user_lower}' experienced {len(cluster_logs)} failed "
                            f"login attempts from {ip} within {priv_window_min} minutes "
                            f"(threshold: {priv_fail_threshold})."
                        ),
                        fingerprint=fp,
                        related_log_ids=[int(e["id"]) for e in cluster_logs if e.get("id") is not None],
                    )
                )
                i = j
            else:
                i += 1

    return alerts
