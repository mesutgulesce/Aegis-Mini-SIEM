"""SQLite persistence layer with strictly parameterized queries."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from core.config import DB_PATH, DEFAULT_RULE_SETTINGS, DEMO_FILES, INCIDENT_STATUSES, LOG_ORIGINS
from core.models import DetectionAlert, ImportResult, NormalizedLog


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


class SIEMDatabase:
    """Thread-safe SQLite persistence layer for ingestion, alerts, checkpoints, and settings."""

    def __init__(self, db_path: str | Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_db(self) -> None:
        """Create required tables and indexes if they do not exist."""
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS logs (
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
                    origin TEXT NOT NULL DEFAULT 'manual_import',
                    message TEXT NOT NULL,
                    raw_data TEXT NOT NULL,
                    imported_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
                CREATE INDEX IF NOT EXISTS idx_logs_ip ON logs(ip_address);
                CREATE INDEX IF NOT EXISTS idx_logs_event_type ON logs(event_type);
                CREATE INDEX IF NOT EXISTS idx_logs_status ON logs(status);
                CREATE INDEX IF NOT EXISTS idx_logs_username ON logs(username);

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    username TEXT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Open',
                    description TEXT NOT NULL,
                    evidence_count INTEGER NOT NULL DEFAULT 0,
                    fingerprint TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
                CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip_address);

                CREATE TABLE IF NOT EXISTS alert_logs (
                    alert_id TEXT NOT NULL,
                    log_id INTEGER NOT NULL,
                    PRIMARY KEY (alert_id, log_id),
                    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE,
                    FOREIGN KEY (log_id) REFERENCES logs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS incident_notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    author TEXT NOT NULL,
                    note TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS incident_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    old_value TEXT,
                    new_value TEXT,
                    actor TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS import_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    total_records INTEGER NOT NULL,
                    imported_count INTEGER NOT NULL,
                    duplicate_count INTEGER NOT NULL,
                    error_count INTEGER NOT NULL,
                    errors_json TEXT NOT NULL,
                    imported_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS collector_checkpoints (
                    collector_name TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    last_record_id INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (collector_name, channel)
                );
                """
            )
            # Safe schema migration for existing DBs created before 'origin' column existed
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(logs)").fetchall()}
            if "origin" not in cols:
                conn.execute("ALTER TABLE logs ADD COLUMN origin TEXT NOT NULL DEFAULT 'manual_import'")
                demo_names = [name for name, _ in DEMO_FILES]
                if demo_names:
                    placeholders = ",".join("?" for _ in demo_names)
                    conn.execute(
                        f"UPDATE logs SET origin = 'demo' WHERE source_file IN ({placeholders})",
                        demo_names,
                    )
            else:
                conn.execute("UPDATE logs SET origin = 'manual_import' WHERE origin = 'real'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_origin ON logs(origin)")

            now = _utc_now_iso()
            for key, value in DEFAULT_RULE_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, json.dumps(value), now),
                )

    # ------------------------------------------------------------------
    # Log ingestion & queries
    # ------------------------------------------------------------------
    def insert_logs(self, logs: list[NormalizedLog]) -> tuple[int, int]:
        """Insert normalized logs while ignoring duplicates by log_hash.

        Returns (inserted_count, duplicate_count).
        """
        if not logs:
            return 0, 0

        now = _utc_now_iso()
        inserted = 0
        duplicates = 0
        with self._connect() as conn:
            for log in logs:
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO logs (
                        log_hash, timestamp, source_type, source_file,
                        event_type, event_id, username, ip_address, hostname,
                        status, severity_hint, origin, message, raw_data, imported_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        log.log_hash,
                        log.timestamp,
                        log.source_type,
                        log.source_file,
                        log.event_type,
                        log.event_id,
                        log.username,
                        log.ip_address,
                        log.hostname,
                        log.status,
                        log.severity_hint,
                        log.origin,
                        log.message,
                        log.raw_data,
                        now,
                    ),
                )
                if cursor.rowcount == 1:
                    inserted += 1
                else:
                    duplicates += 1
        return inserted, duplicates

    def record_import_history(self, result: ImportResult) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO import_history (
                    filename, source_type, total_records, imported_count,
                    duplicate_count, error_count, errors_json, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.filename,
                    result.source_type,
                    result.total_records,
                    result.imported_count,
                    result.duplicate_count,
                    result.error_count,
                    json.dumps(result.to_error_dicts()),
                    _utc_now_iso(),
                ),
            )

    def get_import_history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM import_history ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_logs(
        self,
        *,
        search: str = "",
        source_type: str | None = None,
        status: str | None = None,
        event_type: str | None = None,
        origin: str | None = None,
        ip_address: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if search:
            like = f"%{search}%"
            clauses.append(
                "(message LIKE ? OR COALESCE(username,'') LIKE ? OR COALESCE(ip_address,'') LIKE ? "
                "OR event_type LIKE ? OR COALESCE(hostname,'') LIKE ? OR source_file LIKE ?)"
            )
            params.extend([like, like, like, like, like, like])

        if source_type and source_type != "All":
            clauses.append("source_type = ?")
            params.append(source_type)

        if status and status != "All":
            clauses.append("status = ?")
            params.append(status)

        if event_type and event_type != "All":
            clauses.append("event_type = ?")
            params.append(event_type)

        if origin and origin != "All":
            clauses.append("origin = ?")
            params.append(origin)

        if ip_address:
            clauses.append("ip_address = ?")
            params.append(ip_address)

        if start_time:
            clauses.append("timestamp >= ?")
            params.append(start_time)

        if end_time:
            clauses.append("timestamp <= ?")
            params.append(end_time)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM logs {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?"
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]

    def get_all_logs_for_detection(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM logs ORDER BY timestamp ASC, id ASC"
            ).fetchall()
            return [dict(row) for row in rows]

    def get_distinct_log_values(self, column: str) -> list[str]:
        allowed = {"source_type", "status", "event_type", "origin"}
        if column not in allowed:
            raise ValueError(f"Unsupported column: {column}")
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT DISTINCT {column} FROM logs WHERE {column} IS NOT NULL ORDER BY {column}"
            ).fetchall()
            return [str(r[0]) for r in rows]

    # ------------------------------------------------------------------
    # Alert & incident management
    # ------------------------------------------------------------------
    def upsert_alerts(self, alerts: list[DetectionAlert]) -> int:
        """Persist new alerts deduplicated by fingerprint.

        Returns the number of newly created alerts.
        """
        if not alerts:
            return 0

        now = _utc_now_iso()
        created = 0
        with self._connect() as conn:
            for alert in alerts:
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        alert_id, rule_id, event_type, ip_address, username,
                        timestamp, severity, status, description,
                        evidence_count, fingerprint, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.alert_id,
                        alert.rule_id,
                        alert.event_type,
                        alert.ip_address,
                        alert.username,
                        alert.timestamp,
                        alert.severity,
                        alert.status,
                        alert.description,
                        len(alert.related_log_ids),
                        alert.fingerprint,
                        now,
                        now,
                    ),
                )
                if cursor.rowcount == 1:
                    created += 1
                    for log_id in alert.related_log_ids:
                        conn.execute(
                            "INSERT OR IGNORE INTO alert_logs (alert_id, log_id) VALUES (?, ?)",
                            (alert.alert_id, int(log_id)),
                        )
                    conn.execute(
                        """
                        INSERT INTO incident_history (alert_id, action, old_value, new_value, actor, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (alert.alert_id, "created", None, alert.status, "Detection Engine", now),
                    )
        return created

    def get_alerts(
        self,
        *,
        search: str = "",
        severity: str | None = None,
        status: str | None = None,
        event_type: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if search:
            like = f"%{search}%"
            clauses.append(
                "(alert_id LIKE ? OR event_type LIKE ? OR ip_address LIKE ? "
                "OR COALESCE(username,'') LIKE ? OR description LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        if severity and severity != "All":
            clauses.append("severity = ?")
            params.append(severity)

        if status and status != "All":
            clauses.append("status = ?")
            params.append(status)

        if event_type and event_type != "All":
            clauses.append("event_type = ?")
            params.append(event_type)

        if start_time:
            clauses.append("timestamp >= ?")
            params.append(start_time)

        if end_time:
            clauses.append("timestamp <= ?")
            params.append(end_time)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where_sql} ORDER BY timestamp DESC, alert_id DESC LIMIT ?"
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]

    def get_alert_by_id(self, alert_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_alert_logs(self, alert_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT l.* FROM logs l
                INNER JOIN alert_logs al ON al.log_id = l.id
                WHERE al.alert_id = ?
                ORDER BY l.timestamp ASC, l.id ASC
                """,
                (alert_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def update_alert_status(
        self, alert_id: str, new_status: str, actor: str = "SOC Analyst"
    ) -> bool:
        if new_status not in INCIDENT_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Must be one of {INCIDENT_STATUSES}.")

        now = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT status FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if not row:
                return False
            old_status = row["status"]
            if old_status == new_status:
                return True

            conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
                (new_status, now, alert_id),
            )
            safe_actor = (actor or "").strip() or "SOC Analyst"
            conn.execute(
                """
                INSERT INTO incident_history (alert_id, action, old_value, new_value, actor, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (alert_id, "status_changed", old_status, new_status, safe_actor, now),
            )
        return True

    def add_incident_note(
        self, alert_id: str, note: str, author: str = "SOC Analyst"
    ) -> bool:
        cleaned = (note or "").strip()
        if not cleaned:
            return False
        now = _utc_now_iso()
        with self._connect() as conn:
            exists = conn.execute(
                "SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if not exists:
                return False
            conn.execute(
                """
                INSERT INTO incident_notes (alert_id, author, note, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (alert_id, author.strip() or "SOC Analyst", cleaned[:2000], now),
            )
            conn.execute(
                "UPDATE alerts SET updated_at = ? WHERE alert_id = ?",
                (now, alert_id),
            )
            conn.execute(
                """
                INSERT INTO incident_history (alert_id, action, old_value, new_value, actor, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    "note_added",
                    None,
                    cleaned[:120],
                    author.strip() or "SOC Analyst",
                    now,
                ),
            )
        return True

    def get_incident_notes(self, alert_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC",
                (alert_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_incident_history(self, alert_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_history WHERE alert_id = ? ORDER BY created_at DESC, id DESC",
                (alert_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # Settings & KPI stats
    # ------------------------------------------------------------------
    def get_settings(self) -> dict[str, Any]:
        settings = dict(DEFAULT_RULE_SETTINGS)
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            for row in rows:
                try:
                    settings[row["key"]] = json.loads(row["value"])
                except json.JSONDecodeError:
                    settings[row["key"]] = row["value"]
        return settings

    def save_settings(self, updates: dict[str, Any]) -> None:
        now = _utc_now_iso()
        with self._connect() as conn:
            for key, value in updates.items():
                if key not in DEFAULT_RULE_SETTINGS:
                    continue
                conn.execute(
                    """
                    INSERT INTO settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (key, json.dumps(value), now),
                )

    # ------------------------------------------------------------------
    # Real-time collector checkpoints & origin stats
    # ------------------------------------------------------------------
    def get_checkpoints(self, collector_name: str) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT channel, last_record_id FROM collector_checkpoints WHERE collector_name = ?",
                (collector_name,),
            ).fetchall()
            return {str(row["channel"]): int(row["last_record_id"]) for row in rows}

    def save_checkpoints(self, collector_name: str, checkpoints: dict[str, int]) -> None:
        if not checkpoints:
            return
        now = _utc_now_iso()
        with self._connect() as conn:
            for channel, record_id in checkpoints.items():
                conn.execute(
                    """
                    INSERT INTO collector_checkpoints (collector_name, channel, last_record_id, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(collector_name, channel)
                    DO UPDATE SET
                        last_record_id = MAX(last_record_id, excluded.last_record_id),
                        updated_at = excluded.updated_at
                    """,
                    (collector_name, str(channel), int(record_id), now),
                )

    def get_origin_counts(self) -> dict[str, int]:
        counts = {origin: 0 for origin in LOG_ORIGINS}
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT origin, COUNT(*) AS cnt FROM logs GROUP BY origin"
            ).fetchall()
            for row in rows:
                counts[str(row["origin"])] = int(row["cnt"])
        return counts

    def get_dashboard_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_logs = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            failed_logins = conn.execute(
                "SELECT COUNT(*) FROM logs WHERE event_type = 'failed_login' OR status = 'failure'"
            ).fetchone()[0]
            suspicious_ips = conn.execute(
                "SELECT COUNT(DISTINCT ip_address) FROM alerts WHERE ip_address IS NOT NULL AND ip_address != 'N/A'"
            ).fetchone()[0]

            severity_counts = {s: 0 for s in ("Critical", "High", "Medium", "Low")}
            for row in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall():
                if row["severity"] in severity_counts:
                    severity_counts[row["severity"]] = int(row["cnt"])

            status_counts = {s: 0 for s in INCIDENT_STATUSES}
            for row in conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status"
            ).fetchall():
                if row["status"] in status_counts:
                    status_counts[row["status"]] = int(row["cnt"])

            date_bounds = conn.execute(
                "SELECT MIN(timestamp) AS min_ts, MAX(timestamp) AS max_ts FROM logs"
            ).fetchone()

            origin_counts = {origin: 0 for origin in LOG_ORIGINS}
            for row in conn.execute(
                "SELECT origin, COUNT(*) AS cnt FROM logs GROUP BY origin"
            ).fetchall():
                origin_counts[str(row["origin"])] = int(row["cnt"])

        return {
            "total_logs": int(total_logs),
            "total_alerts": int(total_alerts),
            "failed_logins": int(failed_logins),
            "suspicious_ips": int(suspicious_ips),
            "severity_counts": severity_counts,
            "status_counts": status_counts,
            "origin_counts": origin_counts,
            "min_timestamp": date_bounds["min_ts"],
            "max_timestamp": date_bounds["max_ts"],
        }

    def clear_all_data(self) -> None:
        """Delete logs, alerts, notes, history, checkpoints, and import logs while preserving settings."""
        with self._connect() as conn:
            conn.executescript(
                """
                DELETE FROM alert_logs;
                DELETE FROM incident_notes;
                DELETE FROM incident_history;
                DELETE FROM alerts;
                DELETE FROM logs;
                DELETE FROM import_history;
                DELETE FROM collector_checkpoints;
                """
            )
