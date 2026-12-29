# Aegis Mini SIEM

A local, rule-based **Security Information and Event Management (SIEM)** and **SOC dashboard** application built with Python, Streamlit, SQLite, Pandas, and Plotly.

Aegis Mini SIEM ingests authentication and security logs from multiple formats, monitors local Windows Event Log channels in real time, normalizes events into a unified UTC schema, evaluates configurable detection rules, and supports basic incident triage and reporting. It runs entirely offline on `127.0.0.1` with no paid APIs or external cloud dependencies.

> **Disclaimer:** This project is built strictly for defensive security analysis, education, and portfolio demonstration. It does not include offensive tooling, scanning, or unauthorized access capabilities.

---

## Key Features

### Multi-Source Log Ingestion (`collectors/`)
- **CSV & Windows Event Log CSV exports** — supports generic headers and exported Windows Security Event Log columns (`TimeCreated`, `EventID`, `Id`, `ProviderName`, `TargetUserName`, `IpAddress`, `MachineName`, `LevelDisplayName`, `Message`).
- **JSON & JSONL** — supports JSON arrays, single objects, wrapper keys (`events`, `logs`, `records`, `data`, `items`), JSON Lines, and PowerShell 5.1 `ConvertTo-Json` `/Date(...)/` timestamps.
- **Linux `auth.log` / syslog** — parses RFC 3164 and ISO-8601 (with timezone offsets) entries for `sshd`, `sudo`, `pam`, and `useradd`.
- **Canonical normalization** — converts all events to the `NormalizedLog` model with UTC ISO-8601 timestamps and parses multi-line Windows Security `Message` bodies for target account names and source network addresses.
- **Deduplication & error reporting** — generates a deterministic SHA-256 `log_hash` per event (enforced by a SQLite `UNIQUE` constraint) and reports malformed lines with line numbers and reasons without crashing.
- **One-click demo dataset** — loads three bundled synthetic log files using RFC 5737 documentation IP ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).

### Real-Time Windows Event Log Monitoring (`core/realtime.py`, `collectors/windows_live_collector.py`)
- Monitors local **`Security`**, **`System`**, and **`Application`** channels using read-only PowerShell `Get-WinEvent -FilterXml` queries (no extra Python packages such as `pywin32` required).
- **Noise filtering on `Security`** — uses an XPath `EventID` filter (`4624`, `4625`, `4634`, `4647`, `4648`, `4672`, `4720`, `4722`, `4725`, `4726`, `4732`, `4740`, `1102`) to skip high-volume background OS noise such as `4798` and `5379`.
- **Incremental checkpointing** — persists per-channel `EventRecordID` checkpoints in SQLite (`collector_checkpoints`) so the collector fetches only new events and resumes where it left off after a restart.
- **Non-blocking background worker** — runs a daemon thread with configurable polling interval (`5–60` seconds, default `7` seconds). Dashboard telemetry refreshes via Streamlit fragments without freezing the UI.
- **Extensible collector interface** — `collectors/live_base.py` defines an abstract `LiveCollector` contract so additional live sources (e.g., Linux Syslog, `auth.log` tailer) can be added without modifying the detection engine.
- **Permission handling** — `Application` and `System` channels work under a standard user account; the `Security` channel requires an Administrator PowerShell session. When unprivileged, the app reports `Requires Admin` without crashing.

### Explainable Rule-Based Threat Detection (`detection/`)
All rules evaluate normalized UTC logs with full SQLite historical context so multi-event attacks spanning polling cycles are detected accurately. Thresholds are configurable from the UI and persisted in SQLite (`settings`).

| Rule ID | Name | Default Trigger | Default Severity |
| --- | --- | --- | --- |
| `RULE-001` | Brute Force Detection | `>= 5` failed logins from the same IP within `5` minutes | `High` |
| `RULE-002` | Password Spraying Detection | `>= 4` distinct usernames failed from the same IP within `15` minutes | `High` |
| `RULE-003` | Suspicious Login After Failures | `>= 3` failed logins followed by a successful login for the same IP and username within `15` minutes | `Critical` |
| `RULE-004` | Off-Hours Login Detection | Successful login between `22:00` and `06:00` UTC | `Medium` |
| `RULE-005` | Unusual / Privileged Activity | High-risk Event IDs (`4720`, `4726`, `4732`, `4740`, `1102`) or `>= 3` failed logins against privileged accounts within `30` minutes | `Critical` / `High` |

Alerts include a unique ID (`ALT-YYYYMMDD-XXXXXXXX`), UTC-normalized deduplication fingerprint, severity (`Critical`, `High`, `Medium`, `Low`), status, explanation, and linked evidence logs (`alert_logs`). For local/lock-screen Windows `4625` events where `Source Network Address` is `-`, the collector normalizes the IP to `127.0.0.1` so `RULE-001` can correlate repeated local failures.

### SOC Dashboard (`dashboard/`)
Dark matte anthracite interface with burgundy accent (`#8B2635`) and seven navigation views:
- **Overview** — KPI metrics, events-over-time chart, severity distribution, top active IP addresses, and recent security alerts.
- **Real-Time Monitoring** — start/stop/single-poll controls, channel status and `RecordId` checkpoints, collector latency, origin counts, live events, and recent alerts.
- **Log Explorer** — file upload, demo data loader, filtering by `Origin`, `Source Type`, `Status`, `Event Type`, free-text search, raw event inspector, and import history.
- **Threat Detection** — rule threshold configuration, manual engine execution, and rule-based alert breakdown.
- **Incidents** — alert search/filtering, workflow status transitions (`Open` -> `Investigating` -> `Resolved`), analyst notes, audit history (`incident_history`), and linked evidence records.
- **Reports** — date-range scoped summary, PDF report generation (`fpdf2`), and formula-safe CSV exports.
- **Settings** — database size and counts, demo data refresh, rule reset, and confirmed local database clear.

---

## Log Origin Separation

Every stored record is tagged with one of three origins so live, uploaded, and synthetic data never mix silently:

- **`windows_live`** (`Windows Live`) — events collected by the background Windows Event Log collector.
- **`manual_import`** (`Manual Import`) — files uploaded by the user through **Log Explorer**.
- **`demo`** (`Synthetic Demo`) — bundled synthetic datasets loaded via **Load Demo Data**.

---

## Project Structure

```text
Aegis-Mini-SIEM/
├── app.py                        # Streamlit entry point and sidebar navigation
├── requirements.txt              # Python dependencies
├── .gitignore
├── .streamlit/
│   └── config.toml               # Localhost binding, XSRF/CORS, matte dark theme
├── core/
│   ├── __init__.py
│   ├── config.py                 # Paths, vocabularies, default rules, Security Event IDs
│   ├── models.py                 # NormalizedLog, DetectionAlert, ImportResult models
│   ├── realtime.py               # Thread-safe background monitor (RealtimeMonitor)
│   └── security.py               # XSS escaping, CSV injection safety, redaction, upload checks
├── database/
│   ├── __init__.py
│   └── db.py                     # Thread-safe parameterized SQLite layer and migrations
├── collectors/
│   ├── __init__.py
│   ├── base.py                   # UTC timestamp normalization, hashing, Windows parsing
│   ├── live_base.py              # Abstract LiveCollector interface
│   ├── windows_live_collector.py # Read-only Windows Security/System/Application collector
│   ├── csv_collector.py          # Generic and Windows Event Log CSV parser
│   ├── json_collector.py         # JSON, JSONL, and Windows JSON export parser
│   ├── linux_auth_collector.py   # Linux auth.log / syslog parser
│   └── manager.py                # Upload validation, routing, and demo data loader
├── detection/
│   ├── __init__.py
│   ├── rules.py                  # Five explainable, UTC-aware detection rules
│   └── engine.py                 # Rule evaluation and persistence orchestrator
├── reports/
│   ├── __init__.py
│   ├── csv_report.py             # Formula-safe CSV export generator
│   └── pdf_report.py             # Executive and analyst PDF report generator
├── dashboard/
│   ├── __init__.py
│   ├── styles.py                 # Matte dark SOC CSS theme
│   ├── components.py             # Safe HTML rendering helpers and Plotly styling
│   └── views/
│       ├── __init__.py
│       ├── overview.py
│       ├── realtime.py
│       ├── log_explorer.py
│       ├── threat_detection.py
│       ├── incidents.py
│       ├── reports.py
│       └── settings.py
├── data/
│   ├── generate_demo_data.py     # Deterministic synthetic log generator
│   ├── demo_linux_auth.log
│   ├── demo_windows_events.csv
│   └── demo_app_events.json
└── tests/
    ├── __init__.py
    ├── test_security.py
    ├── test_collectors.py
    ├── test_detection.py
    ├── test_database.py
    ├── test_reports.py
    ├── test_realtime.py
    └── test_windows_real_logs.py
```

---

## Setup and Usage (Windows PowerShell)

### 1. Create a Virtual Environment and Install Dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell Execution Policy blocks `Activate.ps1`, you can install and run using the direct `.venv\Scripts\` executables:

```powershell
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Launch the Application

```powershell
streamlit run app.py
```

Or without activating the virtual environment:

```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

The app binds to `http://127.0.0.1:8501`.

> **Tip:** To monitor the Windows **`Security`** channel live, open PowerShell **as Administrator** before launching Streamlit. Standard PowerShell is sufficient for `Application`, `System`, manual imports, and demo data.

### 3. Regenerate Synthetic Demo Data (Optional)

```powershell
.\.venv\Scripts\python.exe data/generate_demo_data.py
```

### 4. Run the Test Suite

```powershell
pytest -v
```

Or directly:

```powershell
.\.venv\Scripts\pytest.exe -v
```

---

## Exporting Real Windows Security Event Logs (Optional)

To test manual import without changing any Windows audit policy or security settings, run this read-only command in an **Administrator PowerShell** window:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4726,4732,4740,1102} -MaxEvents 500 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, MachineName, Message | Export-Csv -Path "$env:USERPROFILE\Desktop\windows_security_export.csv" -NoTypeInformation -Encoding UTF8
```

To export as JSON instead, replace `Export-Csv ...` with:

```powershell
ConvertTo-Json -Depth 3 | Out-File "$env:USERPROFILE\Desktop\windows_security_export.json" -Encoding UTF8
```

Upload the exported file in **Log Explorer -> Import Log Files**. It is tagged automatically as `origin = manual_import`.

> **Privacy Note:** Never commit real Windows exports or local SQLite databases. `*.db*`, `data/runtime/`, `exports/`, `*.evtx`, and `windows_security_export.*` are excluded in `.gitignore`.

---

## Security Design

- **Parameterized SQL:** All SQLite queries use `?` parameter binding; dynamic column selectors enforce a strict allowlist.
- **Upload Validation:** Restricts uploads to `.csv`, `.json`, `.jsonl`, `.log`, and `.txt` up to 10 MB, rejects binary content (`\x00`), and strips directory traversal characters from filenames.
- **XSS Mitigation:** Untrusted log and analyst text is escaped with `html.escape()` before rendering in HTML cards.
- **CSV Injection Protection (CWE-1236):** Neutralizes cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (including leading-space variants) by prefixing `'`.
- **Credential Redaction:** Masks common secret patterns (`password`, `passwd`, `pwd`, `secret`, `api_key`, `token`, `bearer`, including quoted values with spaces) as `[REDACTED]` prior to storage.
- **Localhost Isolation:** `.streamlit/config.toml` binds strictly to `127.0.0.1` with XSRF protection and restricted CORS origins.
- **Concurrent DB Safety:** SQLite uses `WAL` mode, `PRAGMA busy_timeout = 5000`, and a `threading.RLock()` to coordinate the background collector thread and Streamlit UI.

---

## Known Limitations

- Single-user local tool; does not implement user authentication or RBAC.
- Real-time monitoring uses controlled polling (`5–60` seconds) via `powershell.exe` rather than push event subscriptions.
- When new live events arrive, the detection engine scans the stored SQLite log history; very large databases (hundreds of thousands of rows) would benefit from windowed queries.
- PDF reports use `fpdf2`'s built-in Latin-1 (`Helvetica`) font, transliterating unsupported Unicode characters.
- No audio or desktop toast notifications are implemented for new alerts (alerts update visually in the dashboard).
- Streamlit `1.69.0` emits non-fatal deprecation warnings for `use_container_width`.
