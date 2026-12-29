"""Ingestion manager coordinating validation, parsing, storage, and demo loading."""

from __future__ import annotations

from pathlib import Path

from collectors.csv_collector import parse_csv_logs
from collectors.json_collector import parse_json_logs
from collectors.linux_auth_collector import parse_linux_auth_logs
from core.config import DATA_DIR, DEMO_FILES
from core.models import ImportResult
from core.security import normalize_filename, validate_upload
from database.db import SIEMDatabase


def detect_log_format(filename: str, text: str) -> str:
    """Detect the appropriate parser for an uploaded file."""
    ext = Path(filename).suffix.lower()
    if ext == ".csv":
        return "csv"
    if ext in {".json", ".jsonl"}:
        return "json"
    if ext in {".log", ".txt"}:
        first = text.lstrip()[:1]
        if first in {"{", "["}:
            return "json"
        return "linux_auth"
    return "linux_auth"


def ingest_bytes(
    db: SIEMDatabase,
    filename: str,
    content_bytes: bytes,
    format_hint: str = "auto",
    origin: str = "manual_import",
) -> ImportResult:
    """Validate, parse, deduplicate, and store an uploaded log file."""
    safe_name = normalize_filename(filename)
    valid, error_msg, text = validate_upload(safe_name, content_bytes)
    if not valid:
        result = ImportResult(
            filename=safe_name,
            source_type="unknown",
            fatal_error=error_msg,
            error_count=1,
        )
        return result

    fmt = detect_log_format(safe_name, text) if format_hint == "auto" else format_hint

    if fmt in {"csv", "windows_csv"}:
        logs, errors, total, detected = parse_csv_logs(text, safe_name, origin=origin)
    elif fmt in {"json", "windows_json"}:
        logs, errors, total, detected = parse_json_logs(text, safe_name, origin=origin)
    elif fmt == "linux_auth":
        logs, errors, total, detected = parse_linux_auth_logs(text, safe_name)
        for log in logs:
            log.origin = origin
    else:
        return ImportResult(
            filename=safe_name,
            source_type=fmt,
            fatal_error=f"Unsupported log format '{fmt}'.",
            error_count=1,
        )

    imported, duplicates = db.insert_logs(logs)
    result = ImportResult(
        filename=safe_name,
        source_type=detected,
        total_records=total,
        imported_count=imported,
        duplicate_count=duplicates,
        error_count=len(errors),
        errors=errors,
    )
    db.record_import_history(result)
    return result


def load_demo_data(db: SIEMDatabase) -> list[ImportResult]:
    """Load all bundled synthetic demo log files into the database."""
    results: list[ImportResult] = []
    for filename, fmt in DEMO_FILES:
        file_path = DATA_DIR / filename
        if not file_path.exists():
            results.append(
                ImportResult(
                    filename=filename,
                    source_type=fmt,
                    fatal_error=f"Demo file not found: {file_path}",
                    error_count=1,
                )
            )
            continue
        results.append(
            ingest_bytes(db, filename, file_path.read_bytes(), format_hint=fmt, origin="demo")
        )
    return results
