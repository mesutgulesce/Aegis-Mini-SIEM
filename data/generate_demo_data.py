"""Deterministic synthetic log generator for Aegis Mini SIEM demos and testing.

All IP addresses belong to RFC 5737 documentation ranges (192.0.2.x, 198.51.100.x,
203.0.113.x) or RFC 1918 private ranges (10.0.x.x). No real targets or credentials exist.
"""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent


def generate_linux_auth(base_day: datetime) -> str:
    """Create a realistic Linux auth.log covering normal and attack scenarios."""
    lines: list[str] = []

    def add(ts: datetime, host: str, proc: str, msg: str) -> None:
        lines.append(f"{ts.strftime('%b %d %H:%M:%S')} {host} {proc}: {msg}")

    # 1. Normal daytime logins
    normal_events = [
        (9, 12, "alice", "10.0.10.21", "web-01"),
        (9, 45, "bob", "10.0.10.34", "web-01"),
        (10, 18, "charlie", "10.0.10.42", "db-01"),
        (11, 5, "diana", "10.0.10.19", "app-01"),
        (13, 22, "alice", "10.0.10.21", "app-01"),
        (14, 40, "evan", "10.0.10.55", "web-01"),
        (15, 11, "bob", "10.0.10.34", "db-01"),
    ]
    for h, m, user, ip, host in normal_events:
        ts = base_day.replace(hour=h, minute=m, second=10)
        add(ts, host, "sshd[2100]", f"Accepted publickey for {user} from {ip} port 51234 ssh2")

    # Normal sudo command
    add(
        base_day.replace(hour=10, minute=30, second=5),
        "web-01",
        "sudo",
        "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
    )

    # 2. Off-hours suspicious login by admin (02:34 AM)
    add(
        base_day.replace(hour=2, minute=34, second=11),
        "db-01",
        "sshd[1120]",
        "Accepted password for admin from 192.0.2.99 port 49812 ssh2",
    )

    # 3. Brute-force attack against root from 203.0.113.45 (8 failures in ~2 min)
    bf_start = base_day.replace(hour=12, minute=10, second=0)
    for i in range(8):
        ts = bf_start + timedelta(seconds=i * 15)
        add(
            ts,
            "web-01",
            f"sshd[{3100 + i}]",
            f"Failed password for root from 203.0.113.45 port {40100 + i} ssh2",
        )

    # 4. Password spraying from 198.51.100.22 across 6 distinct accounts
    spray_start = base_day.replace(hour=13, minute=40, second=0)
    spray_users = ["alice", "bob", "charlie", "david", "emma", "finance"]
    for i, user in enumerate(spray_users):
        ts = spray_start + timedelta(minutes=i)
        add(
            ts,
            "app-01",
            f"sshd[{4200 + i}]",
            f"Failed password for {user} from 198.51.100.22 port {52100 + i} ssh2",
        )

    # 5. Failed logins followed by successful login from 192.0.2.77
    combo_start = base_day.replace(hour=16, minute=5, second=0)
    for i in range(4):
        ts = combo_start + timedelta(seconds=i * 40)
        add(
            ts,
            "app-01",
            f"sshd[{5300 + i}]",
            f"Failed password for deploy from 192.0.2.77 port {44000 + i} ssh2",
        )
    add(
        combo_start + timedelta(minutes=4),
        "app-01",
        "sshd[5310]",
        "Accepted password for deploy from 192.0.2.77 port 44010 ssh2",
    )

    # 6. Unusual local account creation
    add(
        base_day.replace(hour=16, minute=14, second=22),
        "app-01",
        "useradd[5400]",
        "new user: name=temp_support, UID=1015, GID=1015, home=/home/temp_support, shell=/bin/bash",
    )

    return "\n".join(lines) + "\n"


def generate_windows_csv(base_day: datetime) -> str:
    """Create a Windows Security Event Log CSV export."""
    rows: list[list[str]] = [
        [
            "TimeCreated",
            "EventID",
            "Task Category",
            "TargetUserName",
            "IpAddress",
            "Computer",
            "LevelDisplayName",
            "Message",
        ]
    ]

    def add(ts: datetime, event_id: str, cat: str, user: str, ip: str, host: str, level: str, msg: str) -> None:
        rows.append([ts.strftime("%Y-%m-%d %H:%M:%S"), event_id, cat, user, ip, host, level, msg])

    # Normal Windows logons (4624)
    for h, m, user, ip in [
        (8, 55, "jdoe", "10.0.20.11"),
        (9, 10, "msmith", "10.0.20.15"),
        (10, 42, "hr_manager", "10.0.20.30"),
        (14, 15, "jdoe", "10.0.20.11"),
    ]:
        add(
            base_day.replace(hour=h, minute=m, second=12),
            "4624",
            "Logon",
            user,
            ip,
            "WIN-WS01.corp.local",
            "Information",
            f"An account was successfully logged on. Account Name: {user}",
        )

    # Brute force against administrator from 203.0.113.88 (6 x 4625)
    win_bf = base_day.replace(hour=11, minute=20, second=0)
    for i in range(6):
        add(
            win_bf + timedelta(seconds=i * 25),
            "4625",
            "Logon",
            "administrator",
            "203.0.113.88",
            "DC-01.corp.local",
            "Audit Failure",
            "An account failed to log on. Bad user name or password.",
        )

    # Account lockout after brute force (4740)
    add(
        win_bf + timedelta(minutes=3),
        "4740",
        "User Account Management",
        "administrator",
        "203.0.113.88",
        "DC-01.corp.local",
        "Warning",
        "A user account was locked out.",
    )

    # Suspicious login after failures (3 x 4625 then 4624) from 198.51.100.55
    win_combo = base_day.replace(hour=15, minute=0, second=0)
    for i in range(3):
        add(
            win_combo + timedelta(seconds=i * 35),
            "4625",
            "Logon",
            "svc_report",
            "198.51.100.55",
            "FILE-01.corp.local",
            "Audit Failure",
            "An account failed to log on.",
        )
    add(
        win_combo + timedelta(minutes=3),
        "4624",
        "Logon",
        "svc_report",
        "198.51.100.55",
        "FILE-01.corp.local",
        "Information",
        "An account was successfully logged on after repeated failures.",
    )

    # High-risk Windows admin changes
    add(
        base_day.replace(hour=17, minute=10, second=0),
        "4720",
        "User Account Management",
        "backup_temp",
        "10.0.20.99",
        "DC-01.corp.local",
        "Warning",
        "A user account was created.",
    )
    add(
        base_day.replace(hour=17, minute=12, second=30),
        "4732",
        "Security Group Management",
        "backup_temp",
        "10.0.20.99",
        "DC-01.corp.local",
        "Warning",
        "A member was added to a security-enabled local group (Administrators).",
    )
    add(
        base_day.replace(hour=17, minute=25, second=45),
        "1102",
        "Log clear",
        "backup_temp",
        "10.0.20.99",
        "DC-01.corp.local",
        "Critical",
        "The audit log was cleared.",
    )

    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerows(rows)
    return buf.getvalue()


def generate_app_json(base_day: datetime) -> str:
    """Create structured JSON logs for VPN and web portal events."""
    events: list[dict[str, object]] = []

    def add(ts: datetime, ev_type: str, user: str, ip: str, host: str, status: str, msg: str) -> None:
        events.append(
            {
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source_type": "json",
                "event_type": ev_type,
                "username": user,
                "ip_address": ip,
                "hostname": host,
                "status": status,
                "message": msg,
            }
        )

    # Normal VPN/Portal logins
    for h, m, user, ip in [
        (9, 2, "sarah", "10.0.50.12"),
        (10, 5, "tom", "10.0.50.18"),
        (13, 55, "linda", "10.0.50.25"),
        (14, 30, "sarah", "10.0.50.12"),
    ]:
        add(
            base_day.replace(hour=h, minute=m, second=0),
            "successful_login",
            user,
            ip,
            "vpn-gw-01",
            "success",
            f"VPN session established for {user}.",
        )

    # Off-hours VPN login (03:12 AM)
    add(
        base_day.replace(hour=3, minute=12, second=45),
        "successful_login",
        "ops_lead",
        "198.51.100.14",
        "vpn-gw-01",
        "success",
        "Remote VPN login outside normal business hours.",
    )

    # Password spraying via web portal from 203.0.113.120
    spray_ts = base_day.replace(hour=14, minute=0, second=0)
    for i, user in enumerate(["mark", "nina", "omar", "paula", "quinn"]):
        add(
            spray_ts + timedelta(seconds=i * 50),
            "failed_login",
            user,
            "203.0.113.120",
            "portal-01",
            "failure",
            f"Web portal authentication failed for {user}.",
        )

    # Example containing a secret-like string (should be redacted on ingestion)
    add(
        base_day.replace(hour=15, minute=45, second=18),
        "failed_login",
        "api_client",
        "192.0.2.44",
        "api-gw-01",
        "failure",
        "Invalid credentials submitted with token=demo_secret_token_do_not_store.",
    )

    return json.dumps(events, indent=2) + "\n"


def generate_all(output_dir: Path = DATA_DIR) -> None:
    """Write all three synthetic demo log files anchored to a coherent recent date."""
    output_dir.mkdir(parents=True, exist_ok=True)
    # Anchor to 2026-12-26 (day before local 2026-12-27) so timestamps stay coherent and deterministic
    base_day = datetime(2026, 12, 26, 0, 0, 0)

    (output_dir / "demo_linux_auth.log").write_text(generate_linux_auth(base_day), encoding="utf-8")
    (output_dir / "demo_windows_events.csv").write_text(generate_windows_csv(base_day), encoding="utf-8")
    (output_dir / "demo_app_events.json").write_text(generate_app_json(base_day), encoding="utf-8")


if __name__ == "__main__":
    generate_all()
    print(f"Synthetic demo logs written to {DATA_DIR}")
