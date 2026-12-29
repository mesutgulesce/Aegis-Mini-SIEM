"""Read-only Windows Event Log live collector (Security, System, Application).

Uses Windows built-in PowerShell `Get-WinEvent -FilterXml` with EventRecordID
checkpointing so zero extra third-party Python packages are required.
Never modifies, clears, or changes Windows audit policies.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import Any

from collectors.base import (
    WINDOWS_EVENT_MAP,
    clean_optional_str,
    compute_log_hash,
    extract_first_ip,
    extract_windows_message_fields,
    infer_event_and_status,
    normalize_timestamp,
)
from collectors.live_base import CollectorBatch, LiveCollector
from core.config import (
    DEFAULT_INITIAL_BACKFILL,
    WINDOWS_LOG_CHANNELS,
    WINDOWS_SECURITY_EVENT_IDS,
)
from core.models import NormalizedLog
from core.security import redact_sensitive_data

# Map Windows Event Log LevelDisplayName values to normalized (status, severity_hint)
_LEVEL_MAP: dict[str, tuple[str, str]] = {
    "critical": ("warning", "Critical"),
    "error": ("failure", "High"),
    "warning": ("warning", "Medium"),
    "information": ("info", "Low"),
    "verbose": ("info", "Low"),
}

_ALLOWED_CHANNELS = frozenset(WINDOWS_LOG_CHANNELS)


def is_windows_platform() -> bool:
    return sys.platform == "win32"


def is_windows_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    if not is_windows_platform():
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_powershell_json(script: str, timeout: int = 20) -> tuple[bool, str, str]:
    """Execute a read-only PowerShell script silently and return (ok, stdout, stderr)."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if is_windows_platform() else 0
    full_script = (
        "$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
        + script
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", full_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creation_flags,
        )
        return proc.returncode == 0, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return False, "", f"PowerShell query timed out after {timeout}s."
    except FileNotFoundError:
        return False, "", "powershell.exe not found on this system."
    except OSError as exc:
        return False, "", str(exc)


class WindowsEventLogLiveCollector(LiveCollector):
    """Incrementally collects new records from Windows Event Log channels."""

    name = "windows_event_log"
    origin = "windows_live"

    def __init__(
        self,
        channels: tuple[str, ...] = WINDOWS_LOG_CHANNELS,
        *,
        initial_backfill: int = DEFAULT_INITIAL_BACKFILL,
        max_events_per_poll: int = 250,
        security_event_ids: tuple[str, ...] = WINDOWS_SECURITY_EVENT_IDS,
    ) -> None:
        safe_channels = tuple(ch for ch in channels if ch in _ALLOWED_CHANNELS)
        self.channels = safe_channels or ("Application", "System")
        self.initial_backfill = max(1, min(int(initial_backfill), 200))
        self.max_events_per_poll = max(1, min(int(max_events_per_poll), 500))
        self.security_event_ids = tuple(
            str(eid).strip() for eid in security_event_ids if str(eid).strip().isdigit()
        )

    def set_channels(self, channels: list[str] | tuple[str, ...]) -> None:
        safe = tuple(ch for ch in channels if ch in _ALLOWED_CHANNELS)
        if safe:
            self.channels = safe

    def health_check(self) -> dict[str, Any]:
        return {
            "collector": self.name,
            "platform": sys.platform,
            "supported": is_windows_platform(),
            "is_admin": is_windows_admin(),
            "channels": list(self.channels),
        }

    def collect_new(self, checkpoints: dict[str, int]) -> CollectorBatch:
        started = time.perf_counter()
        batch = CollectorBatch()

        if not is_windows_platform():
            batch.errors.append("Windows Event Log live collector is only supported on Windows.")
            for ch in self.channels:
                batch.channel_status[ch] = "Unsupported OS"
            batch.latency_ms = (time.perf_counter() - started) * 1000.0
            return batch

        for channel in self.channels:
            last_id = checkpoints.get(channel)
            logs, max_record_id, status_text, err_msg = self._poll_channel(channel, last_id)
            batch.channel_status[channel] = status_text
            if err_msg:
                batch.errors.append(f"[{channel}] {err_msg}")
            if max_record_id is not None and (last_id is None or max_record_id > last_id):
                batch.new_checkpoints[channel] = max_record_id
            batch.logs.extend(logs)

        batch.latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
        return batch

    def _build_xpath_filter(self, channel: str, last_record_id: int | None) -> str:
        """Build a read-only Windows Event Log XPath query.

        For the Security channel, restricts collection to security-relevant Event IDs
        (e.g. 4624/4625/4720/4740/1102) so high-volume background noise (4798/5379)
        cannot stall the collector behind hours of backlog.
        """
        clauses: list[str] = []
        if last_record_id is not None:
            clauses.append(f"EventRecordID&gt;{int(last_record_id)}")
        if channel == "Security" and self.security_event_ids:
            eid_expr = " or ".join(f"EventID={eid}" for eid in self.security_event_ids)
            clauses.append(f"({eid_expr})")
        if not clauses:
            return "*"
        return f"*[System[{' and '.join(clauses)}]]"

    def _poll_channel(
        self, channel: str, last_record_id: int | None
    ) -> tuple[list[NormalizedLog], int | None, str, str | None]:
        # Channel name is strictly validated against _ALLOWED_CHANNELS (no injection risk)
        xpath = self._build_xpath_filter(channel, last_record_id)
        if last_record_id is None and channel != "Security":
            ps_cmd = (
                f"try {{ "
                f"$ev = @(Get-WinEvent -LogName '{channel}' -MaxEvents {self.initial_backfill} -ErrorAction Stop | "
                f"Select-Object RecordId, @{{Name='TimeCreated';Expression={{$_.TimeCreated.ToUniversalTime().ToString('o')}}}}, "
                f"Id, ProviderName, LevelDisplayName, MachineName, Message); "
                f"if ($ev.Count -gt 0) {{ ConvertTo-Json -InputObject $ev -Depth 3 -Compress }} else {{ '[]' }} "
                f"}} catch [System.UnauthorizedAccessException] {{ "
                f"[Console]::Error.WriteLine('UNAUTHORIZED'); exit 2 "
                f"}} catch [System.Exception] {{ "
                f"if ($_.Exception.Message -match 'No events were found') {{ '[]' }} "
                f"elseif ($_.Exception.Message -match 'unauthorized|access is denied') {{ [Console]::Error.WriteLine('UNAUTHORIZED'); exit 2 }} "
                f"else {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }} "
                f"}}"
            )
        else:
            xml_query = (
                f"<QueryList><Query Id=\"0\" Path=\"{channel}\">"
                f"<Select Path=\"{channel}\">{xpath}</Select>"
                f"</Query></QueryList>"
            )
            max_ev = self.initial_backfill if last_record_id is None else self.max_events_per_poll
            order_flag = "" if last_record_id is None else "-Oldest "
            ps_cmd = (
                f"try {{ "
                f"$xml = '{xml_query}'; "
                f"$ev = @(Get-WinEvent -FilterXml $xml -MaxEvents {max_ev} {order_flag}-ErrorAction Stop | "
                f"Select-Object RecordId, @{{Name='TimeCreated';Expression={{$_.TimeCreated.ToUniversalTime().ToString('o')}}}}, "
                f"Id, ProviderName, LevelDisplayName, MachineName, Message); "
                f"if ($ev.Count -gt 0) {{ ConvertTo-Json -InputObject $ev -Depth 3 -Compress }} else {{ '[]' }} "
                f"}} catch [System.UnauthorizedAccessException] {{ "
                f"[Console]::Error.WriteLine('UNAUTHORIZED'); exit 2 "
                f"}} catch [System.Exception] {{ "
                f"if ($_.Exception.Message -match 'No events were found') {{ '[]' }} "
                f"elseif ($_.Exception.Message -match 'unauthorized|access is denied') {{ [Console]::Error.WriteLine('UNAUTHORIZED'); exit 2 }} "
                f"else {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }} "
                f"}}"
            )

        ok, stdout, stderr = _run_powershell_json(ps_cmd)
        if not ok:
            if "UNAUTHORIZED" in stderr or "unauthorized" in stderr.lower() or "access is denied" in stderr.lower():
                return [], None, "Requires Admin", "Administrator privileges required to read this channel."
            return [], None, "Error", stderr or "Failed to query Windows Event Log."

        if not stdout:
            return [], None, "Active (no new events)", None

        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            return [], None, "Parse Error", f"Invalid JSON from PowerShell: {exc.msg}"

        items = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
        logs: list[NormalizedLog] = []
        max_id: int | None = None

        for item in items:
            if not isinstance(item, dict):
                continue
            record_id_raw = item.get("RecordId")
            try:
                rec_id = int(record_id_raw) if record_id_raw is not None else None
            except (TypeError, ValueError):
                rec_id = None
            if rec_id is not None and (max_id is None or rec_id > max_id):
                max_id = rec_id

            ts = normalize_timestamp(item.get("TimeCreated"))
            if not ts:
                continue

            event_id = clean_optional_str(item.get("Id"))
            provider = clean_optional_str(item.get("ProviderName")) or channel
            level = (clean_optional_str(item.get("LevelDisplayName")) or "Information").lower()
            hostname = clean_optional_str(item.get("MachineName")) or os.environ.get("COMPUTERNAME")
            raw_message = str(item.get("Message") or "").strip()
            message = redact_sensitive_data(raw_message) if raw_message else f"{provider} event {event_id or 'n/a'}"

            username: str | None = None
            ip_address: str | None = None
            if channel.lower() == "security" or (event_id and event_id in WINDOWS_EVENT_MAP):
                username, ip_address = extract_windows_message_fields(raw_message)
                event_type, status, sev_hint = infer_event_and_status(None, level, event_id, message)
                # Local console/lock-screen 4625 logons often omit Source Network Address ('-').
                # Normalize missing IP on local 4625 events to 127.0.0.1 so RULE-001 can correlate them.
                if event_type == "failed_login" and not ip_address:
                    ip_address = "127.0.0.1"
            else:
                ip_address = extract_first_ip(raw_message)
                status, sev_hint = _LEVEL_MAP.get(level, ("info", "Low"))
                event_type = f"windows_{channel.lower()}_event"

            source_type = f"windows_live_{channel.lower()}"
            # Include RecordId in raw_data/hash key for rock-solid per-channel uniqueness
            hash_msg = f"[rid={rec_id}] {message}" if rec_id is not None else message
            log_hash = compute_log_hash(ts, source_type, event_type, username, ip_address, hash_msg)
            safe_raw = redact_sensitive_data(json.dumps(item, ensure_ascii=False, default=str))

            logs.append(
                NormalizedLog(
                    timestamp=ts,
                    source_type=source_type,
                    source_file=f"Windows::{channel}",
                    event_type=event_type,
                    event_id=event_id,
                    username=username,
                    ip_address=ip_address,
                    hostname=hostname,
                    status=status,
                    severity_hint=sev_hint,
                    origin=self.origin,
                    message=message[:1000],
                    raw_data=safe_raw[:4000],
                    log_hash=log_hash,
                )
            )

        status_label = f"Active ({len(logs)} new)" if logs else "Active (idle)"
        return logs, max_id, status_label, None
