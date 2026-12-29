"""Unit tests for core security utilities."""

from core.security import (
    escape_html,
    is_valid_ip,
    normalize_filename,
    redact_sensitive_data,
    sanitize_csv_cell,
    validate_upload,
)


def test_escape_html_blocks_xss() -> None:
    payload = '<script>alert("xss")</script>'
    escaped = escape_html(payload)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped


def test_sanitize_csv_cell_neutralizes_formulas() -> None:
    assert sanitize_csv_cell("=SUM(A1:A10)").startswith("'=")
    assert sanitize_csv_cell("  =SUM(A1:A10)").startswith("'")
    assert sanitize_csv_cell("+cmd|' /C calc'!A0").startswith("'+")
    assert sanitize_csv_cell("-2+3").startswith("'-")
    assert sanitize_csv_cell("@HYPERLINK(1)").startswith("'@")
    assert sanitize_csv_cell("normal text") == "normal text"


def test_redact_sensitive_data() -> None:
    raw = 'Auth failed user=alice password=SuperSecret! token=abc123xyz secret="quoted pass 123"'
    redacted = redact_sensitive_data(raw)
    assert "SuperSecret!" not in redacted
    assert "abc123xyz" not in redacted
    assert "quoted pass 123" not in redacted
    assert "[REDACTED]" in redacted


def test_validate_upload_checks() -> None:
    ok, err, _ = validate_upload("malware.exe", b"MZ\x90\x00")
    assert not ok and "extension" in err.lower()

    ok, err, _ = validate_upload("empty.csv", b"")
    assert not ok and "empty" in err.lower()

    ok, err, _ = validate_upload("binary.log", b"abc\x00def")
    assert not ok and "binary" in err.lower()

    ok, err, _ = validate_upload("huge.log", b"a" * 200, max_bytes=100)
    assert not ok and "size" in err.lower()

    ok, err, text = validate_upload("auth.log", b"Dec 26 10:00:00 host sshd: test")
    assert ok and err == "" and "sshd" in text


def test_normalize_filename_strips_traversal() -> None:
    assert normalize_filename("../../etc/passwd") == "passwd"


def test_is_valid_ip() -> None:
    assert is_valid_ip("192.0.2.1")
    assert is_valid_ip("2001:db8::1")
    assert not is_valid_ip("999.999.999.999")
    assert not is_valid_ip("not-an-ip")
