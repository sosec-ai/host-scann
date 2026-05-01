# Changelog

## [0.3.0] - 2026-05-01

### Added
- **Lynis-style Deep Auditing**: Three new scanner modules for enterprise-grade host assessment.
- **Authentication Audit**: Scans for unauthorized UID 0 accounts, password aging policies in `login.defs`, and default `umask` settings.
- **Boot & Kernel Hardening**: Audits GRUB configuration permissions, `dmesg_restrict` status, and kernel panic/resilience behavior.
- **Storage Audit**: Checks mount options (`noexec`, `nosuid`, `nodev`) for sensitive paths like `/tmp` and `/home`.
- **Audit & Logging**: Audits central logging services (`rsyslog`, `journald`) and the Linux Auditing System (`auditd`) for active rules.
- **Relational Database Storage**: Migrated from JSON files to **SQLite with SQLAlchemy**. This provides massive performance gains for large scan histories and enables advanced querying.
- **Remediation Tracking**: New ability to "Mark as Fixed" or add notes to individual findings (stored in the database).
- **Professional PDF Reporting**: Generate high-quality, severity-colored security assessment reports via UI and CLI.
- **New Plugin Families**: "Authentication", "Kernel/Boot", "Storage", and "Logging/Audit" added to the console.
- **Enhanced "Full audit" & "Compliance" templates**: Now include all new deep-audit modules.

### Changed
- Updated "Host hardening" template to include boot, auth, and storage audit modules.
- Improved `catalog.py` with detailed descriptions for new audit families.

### Fixed
- Verified all new modules with 10 additional unit tests.

## [0.2.0] - 2026-04-30

### Added
- **Software inventory scanner**: Detects installed packages (dpkg/rpm) and queries OSV API for real CVEs
- **OSV client module**: `src/system_vuln_scanner/osv/client.py` for OSV API integration
- **CVE hints on findings**: Auto-extracts CVE IDs from scan results, shows NVD links in UI
- **Batch NVD enrichment endpoint**: `POST /api/nvd/enrich` for bulk CVE lookups
- **New "Software" scan template**: Dedicated template for package vulnerability scanning
- **Comprehensive test suite**: 52 tests covering NVD client, engine, scanners, and OSV integration
- **GitHub Actions CI**: Automated testing on Python 3.11, 3.12, 3.13

### Changed
- Updated "Full audit" template to include software inventory scanner
- Enhanced findings model with `cve_ids` field
- Updated plugin families to include Software inventory

### Fixed
- Test suite now properly validates all new functionality

## [0.1.0] - 2026-04-27

### Added
- Initial release with core scanning (ports, listeners, hardening, system posture)
- NVD integration for CVE lookup
- Web UI with scan results, templates, policies
- Scan persistence with XDG-compliant storage
