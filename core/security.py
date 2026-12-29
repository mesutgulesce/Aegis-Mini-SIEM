"""Security utilities: input validation, sanitization, redaction, and safe output helpers."""

from __future__ import annotations

import html
import ipaddress
import re
from pathlib import Path
from typing import Any

from core.config import ALLOWED_EXTENSIONS, MAX_UPLOAD_BYTES

# Patterns that should never be stored verbatim in raw log messages
_SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"""(?i)(password|passwd|pwd|secret|api[_-]?key|token|bearer)\s*[:=]\s*(?:"[^"]*"|'[^']*')"""
        ),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|token|bearer)\s*[:=]\s*([^\s,;\"'&]+)"),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"(?i)(authorization\s*:\s*bearer\s+)([^\s\"']+)"),
        r"\1[REDACTED]",
    ),
)

_CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def escape_html(value: Any) -> str:
    """Safely escape untrusted log/user values before embedding in HTML."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV/Excel formula injection (CWE-1236)."""
    if value is None:
        return ""
    text = str(value).replace("\r\n", " ").replace("\r", " ")
    if text and (text[0] in _CSV_FORMULA_PREFIXES or text.lstrip(" ")[:1] in _CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def redact_sensitive_data(text: str) -> str:
    """Redact common credential/token patterns from log messages."""
    if not text:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", str(text))
    for pattern, replacement in _SENSITIVE_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def is_valid_ip(value: str | None) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def normalize_filename(filename: str) -> str:
    """Strip directory traversal components and return safe base filename."""
    cleaned = Path(filename or "upload.log").name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", cleaned)
    return cleaned[:120] or "upload.log"


def validate_upload(
    filename: str,
    content_bytes: bytes,
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> tuple[bool, str, str]:
    """Validate uploaded log file extension, size, and UTF-8 text content.

    Returns (is_valid, error_message, decoded_text).
    """
    safe_name = normalize_filename(filename)
    ext = Path(safe_name).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        return False, f"Unsupported file extension '{ext or '(none)'}'. Allowed: {allowed}.", ""

    if not content_bytes:
        return False, "Uploaded file is empty.", ""

    if len(content_bytes) > max_bytes:
        mb = max_bytes / (1024 * 1024)
        return False, f"File exceeds maximum allowed size of {mb:.1f} MB.", ""

    if b"\x00" in content_bytes[:4096]:
        return False, "Binary content detected. Only plain-text UTF-8 log files are allowed.", ""

    try:
        text = content_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = content_bytes.decode("latin-1")
        except UnicodeDecodeError:
            return False, "Unable to decode file as UTF-8 or Latin-1 text.", ""

    if not text.strip():
        return False, "File contains only whitespace.", ""

    return True, "", text


def sanitize_search_query(query: str | None, max_len: int = 120) -> str:
    """Trim and bound user search queries."""
    if not query:
        return ""
    return _CONTROL_CHARS_RE.sub("", query.strip())[:max_len]
