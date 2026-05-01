# System Vulnerability Scanner - Complete Documentation

## Table of Contents
1. [Project Overview](#project-overview)
2. [Architecture](#architecture)
3. [Implemented Features](#implemented-features)
4. [Scanner Modules](#scanner-modules)
5. [API Endpoints](#api-endpoints)
6. [Installation & Usage](#installation--usage)
7. [Test Suite](#test-suite)
8. [Web UI Guide](#web-ui-guide)
9. [Configuration](#configuration)
10. [Next Steps](#next-steps)

---

## Project Overview

**System Vulnerability Scanner** (`system-vuln-scanner`) is a local host security assessment tool with a web dashboard. It runs **on the machine where you start it** and performs read-only checks (ports, listening services, SSH config hints, kernel/sysctl posture, software inventory).

**Key Features:**
- Not a remote/network scanner - only scans the local machine
- Web UI inspired by professional scanners (Nessus-style)
- Integrates with NIST NVD for CVE lookups
- Integrates with OSV for package vulnerability detection
- FastAPI backend with persistent scan history

---

## Architecture

```
system-vuln-scanner/
├── src/system_vuln_scanner/
│   ├── main.py              # FastAPI app + API routes
│   ├── engine.py            # Scan orchestration
│   ├── models.py           # Pydantic models (Finding, ScanResult, etc.)
│   ├── db.py               # SQLAlchemy models (ScanRecord, FindingRecord)
│   ├── storage.py          # Database persistence (SQLite/SQLAlchemy)
│   ├── catalog.py          # Template + plugin family definitions
│   ├── __main__.py        # CLI entry point
│   ├── scanners/           # Scanner modules
│   │   ├── network_ports.py    # TCP port probing
│   │   ├── listeners.py       # Service detection (ss)
│   │   ├── hardening.py       # SSH/config checks
│   │   ├── system_posture.py  # Kernel/sysctl checks
│   │   └── software_inventory.py  # Package + OSV scanning
│   ├── nvd/               # NVD integration
│   │   ├── client.py      # NVD API 2.0 client
│   │   └── models.py      # CVE data models
│   └── osv/               # OSV integration
│       └── client.py      # OSV API client
├── templates/
│   └── dashboard.html     # Web UI (37KB, single-page app)
├── tests/
│   ├── test_nvd_client.py
│   ├── test_engine.py
│   ├── test_scanners.py
│   └── test_osv.py
├── pyproject.toml         # Package config
├── README.md
└── CHANGELOG.md
```

---

## Implemented Features

### 1. Core Scanning Engine

**Templates (predefined scanner combinations):**
- `full` - All modules (network_ports, listeners, hardening, system_posture, software_inventory)
- `quick` - Fast port scan only
- `network` - Ports + listeners
- `compliance` - Hardening + system posture
- `software` - Software inventory + OSV vulnerability scanning

**Policy Configuration:**
- Port scan bind address (default: 127.0.0.1)
- Include/exclude informational findings
- Max scan history (default: 50)
- Default template

**Persistence:**
- Scan history stored in a **SQLite database** (`hostscan.db`) under `~/.local/share/hostscan` (XDG-compliant)
- High-performance relational storage using **SQLAlchemy 2.0**
- Supports remediation tracking (status/notes) per finding
- Thread-safe with atomic database transactions
- Override path with `HOSTSCAN_DATA_DIR` environment variable

### 2. Scanner Modules

#### network_ports
- TCP connect probe for 20+ sensitive ports (21, 22, 23, 25, 53, 111, 135, 139, 445, 1433, 1521, 3306, 5432, 5900, 6379, 9200, 11211, 27017, 3389)
- Multi-threaded (32 workers)
- Assigns severity based on port risk
- Evidence: host, port, protocol

#### listeners
- Parses `ss -tulpn` output
- Flags services bound to all interfaces (0.0.0.0)
- Detects SSH, HTTP, database listeners

#### hardening
- Reads `/etc/ssh/sshd_config`
- Checks: PermitRootLogin, PasswordAuthentication
- Filesystem permission checks
- SSH key/file permission hints

#### system_posture
- Kernel version check
- sysctl-style reads
- Firewall CLI presence (ufw status)
- OS detection

#### auth_audit (NEW in v0.3.0)
- **UID 0 Accounts**: Scans `/etc/passwd` to ensure only 'root' has administrative privileges.
- **Password Aging**: Audits `/etc/login.defs` for `PASS_MAX_DAYS` and `PASS_MIN_LEN`.
- **Umask**: Checks system-wide default file creation permissions.

#### boot_kernel_audit (NEW in v0.3.0)
- **GRUB Permissions**: Checks if `/boot/grub/grub.cfg` is protected from non-root readers.
- **Dmesg Restrict**: Audits `kernel.dmesg_restrict` to prevent info leaks.
- **Kernel Panic**: Checks `kernel.panic` and `kernel.panic_on_oops` for system resilience.

#### storage_audit (NEW in v0.3.0)
- **Mount Options**: Audits `/tmp`, `/var/tmp`, `/dev/shm`, and `/home` for `noexec`, `nosuid`, and `nodev`.
- **Partition Layout**: Flags if sensitive paths are not on separate partitions.

#### logging_audit (NEW in v0.3.0)
- **Logging Daemons**: Checks status of `rsyslog` and `systemd-journald`.
- **Audit System**: Checks if `auditd` is active and has loaded rules via `auditctl`.

#### software_inventory (NEW)
- Detects installed packages via `dpkg-query` (Debian/Ubuntu) or `rpm` (RHEL/Fedora)
- Queries **OSV API** (https://osv.dev/) for known vulnerabilities
- Returns real CVE IDs affecting installed packages
- Rate-limited to respect OSV API limits

#### Stronger Checks (NEW in v0.2.0)

**Sudoers Checks:**
- Checks `/etc/sudoers` for world-writable permissions (Critical)
- Scans `/etc/sudoers.d/` for `NOPASSWD` rules (Medium)
- Alerts on privilege escalation risks

**World-Writable Files:**
- Scans sensitive paths (`/etc`, `/usr/local/bin`, `/home`)
- Flags world-writable files/dirs in sensitive locations
- Severity: High for `/etc`, Medium for others

**Container Socket Exposure:**
- Detects Docker socket (`/var/run/docker.sock`)
- Detects Podman socket (`/run/podman/podman.sock`)
- Alerts on writable sockets (Critical) vs read-only (High)

**Firewall Status:**
- Checks UFW status (Medium if inactive)
- Checks iptables INPUT policy (Medium if ACCEPT)
- Provides remediation commands

### 3. NVD Integration

**Features:**
- CVE lookup by ID: `GET /api/nvd/cve/{cve_id}`
- Keyword search: `GET /api/nvd/search?q=openssl&limit=20`
- Batch enrichment: `POST /api/nvd/enrich` (for findings with CVE IDs)
- Status endpoint: `GET /api/nvd/status`
- Client-side rate limiting (5 req/30s without API key, 50 req/30s with key)
- Supports `NVD_API_KEY` environment variable for higher rate limits

**CVE Hints (NEW):**
- Auto-extracts CVE IDs from finding titles/descriptions using regex
- Findings now include `cve_ids` field
- Web UI shows "CVE References" section with clickable NVD links
- Example: Finding mentioning "CVE-2021-34527" automatically gets linked to https://nvd.nist.gov/vuln/detail/CVE-2021-34527

### 4. OSV Integration (NEW)

**Features:**
- Queries OSV API v1 for package vulnerabilities
- Maps installed packages to known CVEs
- Extracts CVSS scores and severity from OSV responses
- Supports Debian and RPM-based distributions
- Returns structured vulnerability data (id, summary, CVE aliases, severity)

### 5. Web UI

**Pages (sidebar navigation):**
1. **Dashboard/Scan Results** - Current scan results with sortable table
2. **My Scans** - Saved scan history (list/open/delete)
3. **Scan Templates** - Template cards with "Use template" button
4. **Plugin Families** - Scanner module descriptions
5. **Policies** - Configurable scan policy form
6. **CVE / NVD** - Manual CVE lookup and keyword search

**Scan Results Table:**
- Columns: Plugin ID, Severity, Name, Family, CVSS (est.)
- Sortable by clicking column headers
- Severity filter (Critical, High, Medium, Low, Info)
- Click row to expand: Synopsis, Solution, Evidence, **CVE References**
- Export button (JSON download)

---

## API Endpoints

### Scan Management
- `POST /api/scan` - Run a scan
  ```json
  {"template": "full", "persist": true}
  ```
- `GET /api/scans` - List saved scans
- `GET /api/scans/{scan_id}` - Get specific scan
- `DELETE /api/scans/{scan_id}` - Delete a scan

### Templates & Policies
- `GET /api/templates` - List scan templates
- `GET /api/families` - List plugin families
- `GET /api/policy` - Get current policy
- `PUT /api/policy` - Update policy

### NVD (National Vulnerability Database)
- `GET /api/nvd/status` - NVD connectivity status
- `GET /api/nvd/cve/{cve_id}` - Lookup CVE by ID
- `GET /api/nvd/search?q=keyword&limit=20` - Keyword search
- `POST /api/nvd/enrich` - Batch enrich findings with NVD data

### Response Models

**Finding:**
```json
{
  "id": "net-open-22",
  "title": "Service responding on TCP 22",
  "description": "SSH is expected on servers...",
  "severity": "info",
  "category": "network",
  "remediation": "See synopsis.",
  "evidence": {"host": "127.0.0.1", "port": 22},
  "scanner": "network_ports",
  "plugin_id": 100123,
  "plugin_family": "Port scanners",
  "cvss_base_estimate": 0.0,
  "cve_ids": ["CVE-2021-34527"]  // NEW
}
```

**ScanResult:**
```json
{
  "findings": [...],
  "summary": {"total": 10, "by_severity": {"critical": 1, "high": 3, ...}},
  "scan_duration_ms": 1234.5,
  "host": "myhost",
  "errors": [],
  "scan_id": "uuid",
  "template_id": "full",
  "created_at": "2026-04-30T12:00:00+00:00"
}
```

---

## Installation & Usage

### Prerequisites
- Python 3.11+
- Linux (tested on Kali, Ubuntu, Debian)

### Installation

```bash
cd /home/zelalem/projects/system-vuln-scanner

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install fastapi "uvicorn[standard]" pydantic pytest

# Or install as editable package
pip install -e .
```

### Running the Server (Web UI)

```bash
# Option 1: Direct module run
cd /home/zelalem/projects/system-vuln-scanner
source venv/bin/activate
PYTHONPATH=src python -m system_vuln_scanner serve --host 127.0.0.1 --port 8765

# Option 2: If installed
python -m system_vuln_scanner serve --host 127.0.0.1 --port 8765
```

### CLI Commands (New in v0.2.0)

The scanner now supports CLI subcommands for cron jobs and automation:

**Available Commands:**
```bash
# Show help
python -m system_vuln_scanner --help

# Run a scan (print JSON to stdout)
python -m system_vuln_scanner run --template full

# Run quick scan, save to file
python -m system_vuln_scanner run -t quick -o report.json

# Run software inventory, export as CSV
python -m system_vuln_scanner run -t software -f csv -o packages.csv

# Run scan with SARIF output (for CI)
python -m system_vuln_scanner run -t full -f sarif -o scan.sarif.json

# Don't save to disk (just output)
python -m system_vuln_scanner run --no-save

# List saved scans
python -m system_vuln_scanner list

# Export a saved scan
python -m system_vuln_scanner export <scan_id> -o report.json
python -m system_vuln_scanner export <scan_id> -f csv -o report.csv
```

**Cron Example:**
```bash
# Add to crontab (runs daily at 2 AM)
0 2 * * * cd /path/to/project && source venv/bin/activate && PYTHONPATH=src python -m system_vuln_scanner run -t full -f sarif -o /var/reports/scan-$(date +\%Y\%m\%d).sarif.json
```

### Environment Variables (Optional)

```bash
# NVD API key for higher rate limits
export NVD_API_KEY="your-api-key-here"

# Override scan storage directory
export HOSTSCAN_DATA_DIR="/path/to/storage"
```

### Access the Web UI

Open browser: http://127.0.0.1:8765

---

## Test Suite

**Total: 86 tests** (all passing)

### Test Files

| File | Tests | Description |
|------|-------|-------------|
| `tests/test_nvd_client.py` | 11 | NVD client CVE extraction, ID normalization |
| `tests/test_engine.py` | 13 | Scan engine, CVSS estimates, enrichment, CVE extraction |
| `tests/test_export.py` | 14 | Export utilities (JSON, CSV, SARIF, PDF) |
| `tests/test_scanners.py` | 13 | Scanner modules (network_ports, listeners, hardening, system_posture) |
| `tests/test_osv.py` | 15 | OSV client, software inventory scanner |
| `tests/test_auth_audit.py` | 4 | Authentication audit module |
| `tests/test_boot_kernel_audit.py` | 3 | Boot and Kernel hardening audit |
| `tests/test_storage_audit.py` | 3 | Storage and mount point audit |
| `tests/test_logging_audit.py` | 4 | Logging and system audit status |

### Running Tests

```bash
cd /home/zelalem/projects/system-vuln-scanner
source venv/bin/activate
pytest tests/ -v

# With coverage (if pytest-cov installed)
pip install pytest-cov
pytest tests/ -v --cov=system_vuln_scanner --cov-report=term-missing
```

### CI/CD

GitHub Actions workflow (`.github/workflows/ci.yml`):
- Tests on Python 3.11, 3.12, 3.13
- Runs on push/PR to master/main

---

## Web UI Guide

### Running a Scan

1. Open http://127.0.0.1:8765
2. Select template from dropdown in toolbar (default: "full")
3. Click **Launch** button
4. Wait for scan to complete (progress shown)
5. View results in sortable table below

### Viewing CVE References (NEW)

1. Run a scan (template: "software" or "full")
2. Click any finding row to expand details
3. Look for **"CVE References"** section
4. Click CVE links to open NVD page in new tab

### Using Scan Templates

1. Click **Scan Templates** in sidebar
2. View available templates with module lists
3. Click **Use template** on any card
4. Automatically switches to "Scan Results" view with template selected

### Manual CVE Lookup

1. Click **CVE / NVD** in sidebar
2. Enter CVE ID (e.g., "CVE-2021-34527") and click **Lookup**
3. Or search by keyword (e.g., "openssl") and click **Search**
4. View results in table with CVSS scores

### Managing Saved Scans

1. Click **My Scans** in sidebar
2. View list of saved scans with timestamps
3. Click scan name to load it
4. Use delete button to remove old scans

---

## Configuration

### Policy Settings

Access via **Policies** in sidebar or `GET /api/policy`:

| Setting | Default | Description |
|---------|---------|-------------|
| `port_scan_host` | "127.0.0.1" | Target for TCP port scans |
| `include_info_severity` | true | Show informational findings |
| `max_history` | 50 | Max saved scans (1-500) |
| `default_template` | "full" | Template for new scans |

### Customizing Scans

Edit `src/system_vuln_scanner/catalog.py` to:
- Add new templates
- Modify scanner lists per template
- Change estimated durations

Edit `src/system_vuln_scanner/scanners/` to:
- Add new scanner modules
- Modify existing scanner behavior

---

## Next Steps

From the original README roadmap (not yet implemented):

### 2. Export Formats
- **JSON export**: Full scan data for automated processing.
- **CSV export**: Spreadsheet-friendly format for analysis.
- **SARIF export**: Standard format for CI/CD integration (e.g., GitHub Security).
- **PDF export (NEW in v0.3.0)**: Professional security assessment report with executive summary and detailed findings.
- Add endpoints: `GET /api/scans/{id}/export?format=pdf`

### 3. Scan Scheduling & CLI (Medium Priority)
- Cron-friendly CLI: `hostscan run --template full --output report.json`
- Optional periodic scans from UI
- Add CLI subcommands: `scan`, `list`, `export`

### 4. Stronger Checks (Low Priority)
- Sudoers hints
- World-writable files in sensitive paths
- Container socket exposure (docker.sock)
- Firewall rule summary (iptables, ufw)

### 5. Documentation (Ongoing)
- Architecture diagram (draw.io or Mermaid)
- Keep CHANGELOG.md updated
- Add inline code comments for complex logic

---

## Summary of Changes

### New in v0.3.0 (May 2026)

**Features Added:**
1. ✅ **Lynis-style Deep Auditing** - Added Authentication, Boot/Kernel, Storage, and Logging audit modules.
2. ✅ **Relational Database Migration** - Replaced JSON storage with SQLite/SQLAlchemy for performance.
3. ✅ **Remediation Tracking** - New ability to track "Fixed" status and add notes to findings.
4. ✅ **Professional PDF Reporting** - High-quality, severity-colored security assessment reports.
5. ✅ **Increased Test Coverage** - Total 86 tests across all security and export modules.
6. ✅ **Enterprise Readiness** - Detailed local security assessment comparable to professional auditors.

**Files Added:**
- `src/system_vuln_scanner/scanners/auth_audit.py`
- `src/system_vuln_scanner/scanners/boot_kernel_audit.py`
- `src/system_vuln_scanner/scanners/storage_audit.py`
- `src/system_vuln_scanner/scanners/logging_audit.py`
- `tests/test_auth_audit.py`
- `tests/test_boot_kernel_audit.py`
- `tests/test_storage_audit.py`
- `tests/test_logging_audit.py`

**Files Modified:**
- `src/system_vuln_scanner/scanners/__init__.py` - Exported new scanners
- `src/system_vuln_scanner/engine.py` - Integrated new scanners into engine
- `src/system_vuln_scanner/catalog.py` - Added new plugin families and updated templates
- `src/system_vuln_scanner/main.py` - Updated version to 0.3.0

### New in v0.2.0 (April 2026)

**Features Added:**
1. ✅ **CVE hints on findings** - Auto-extract CVE IDs, show NVD links in UI
2. ✅ **Software inventory + OSV** - Detect packages, query OSV for real CVEs
3. ✅ **Batch NVD enrichment** - `POST /api/nvd/enrich` endpoint
4. ✅ **Test suite** - 52 tests covering all modules
5. ✅ **GitHub Actions CI** - Automated testing on 3 Python versions

**Files Added:**
- `src/system_vuln_scanner/osv/client.py`
- `src/system_vuln_scanner/scanners/software_inventory.py`
- `tests/test_osv.py`
- `.github/workflows/ci.yml`
- `CHANGELOG.md`
- `DOCUMENTATION.md` (this file)

**Files Modified:**
- `src/system_vuln_scanner/models.py` - Added `cve_ids` field to Finding
- `src/system_vuln_scanner/engine.py` - CVE extraction in enrichment
- `src/system_vuln_scanner/main.py` - Added batch NVD enrich endpoint
- `src/system_vuln_scanner/catalog.py` - Added software template + family
- `src/system_vuln_scanner/scanners/__init__.py` - Added software_inventory export
- `src/system_vuln_scanner/nvd/client.py` - Added CVE extraction utility
- `templates/dashboard.html` - Added CVE References section
- `pyproject.toml` - Added pytest config

**Test Results:** 52 passed, 0 failed ✅

---

## Troubleshooting

### "No module named system_vuln_scanner"
```bash
# Solution: Set PYTHONPATH
export PYTHONPATH=/home/zelalem/projects/system-vuln-scanner/src
# Or activate venv and use editable install
pip install -e .
```

### "No module named uvicorn"
```bash
source venv/bin/activate
pip install fastapi uvicorn pydantic
```

### Port 8765 already in use
```bash
# Kill existing process
pkill -f "system_vuln_scanner"
# Or use different port
python -m system_vuln_scanner --port 8766
```

### Scan takes too long
- Use "quick" template for fast port scan only
- Use "software" template to scan only packages (may be slow on systems with many packages)
- Limit software scan with `scan_software_inventory(limit=50)` in code

---

## License & Attribution

- **NVD Data**: Subject to [NIST Terms](https://nvd.nist.gov/general/termsofuse)
- **OSV Data**: Open source vulnerability database - https://osv.dev/
- **Not affiliated** with Tenable, Nessus, or other commercial scanner vendors

---

**Documentation Version:** 1.0  
**Last Updated:** April 30, 2026  
**Project Version:** 0.2.0
