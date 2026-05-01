"""Audit and Logging auditing (Lynis-style)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity


def _check_service_active(service_name: str) -> bool:
    """Check if a systemd service is active."""
    if not shutil.which("systemctl"):
        return False
    try:
        result = subprocess.run(
            ["systemctl", "is-active", service_name],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result.stdout.strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        return False


def _check_logging_services() -> list[Finding]:
    """Check for central logging services."""
    findings: list[Finding] = []

    rsyslog_active = _check_service_active("rsyslog")
    journald_active = _check_service_active("systemd-journald")

    if not rsyslog_active and not journald_active:
        findings.append(
            Finding(
                id="logging-no-active-daemon",
                title="No active logging daemon found",
                description="Neither rsyslog nor systemd-journald appears to be active. System events may not be recorded.",
                severity=Severity.HIGH,
                category="logging",
                remediation="Ensure a logging daemon like rsyslog or systemd-journald is installed and running.",
                evidence={"rsyslog": rsyslog_active, "journald": journald_active},
                scanner="logging_audit",
            )
        )
    elif not rsyslog_active:
        # Many enterprise environments prefer rsyslog for remote logging
        findings.append(
            Finding(
                id="logging-rsyslog-inactive",
                title="rsyslog is not active",
                description="rsyslog is often preferred in enterprise environments for its advanced filtering and remote logging capabilities.",
                severity=Severity.LOW,
                category="logging",
                remediation="Consider installing and enabling rsyslog if centralized logging is required.",
                evidence={"rsyslog_active": False},
                scanner="logging_audit",
            )
        )

    return findings


def _check_auditd() -> list[Finding]:
    """Check for Linux Auditing System (auditd)."""
    findings: list[Finding] = []

    auditd_active = _check_service_active("auditd")

    if not auditd_active:
        findings.append(
            Finding(
                id="logging-auditd-inactive",
                title="auditd is not active",
                description="The Linux Auditing System (auditd) is not running. Detailed security auditing of system calls and file access is disabled.",
                severity=Severity.MEDIUM,
                category="logging",
                remediation="Install and enable auditd: sudo apt install auditd && sudo systemctl enable --now auditd",
                evidence={"auditd_active": False},
                scanner="logging_audit",
            )
        )
    else:
        # Check if any rules are loaded
        if shutil.which("auditctl"):
            try:
                result = subprocess.run(
                    ["auditctl", "-l"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if "No rules" in result.stdout or not result.stdout.strip():
                    findings.append(
                        Finding(
                            id="logging-auditd-no-rules",
                            title="auditd has no rules loaded",
                            description="auditd is running but has no security rules defined. It is not currently auditing any specific events.",
                            severity=Severity.MEDIUM,
                            category="logging",
                            remediation="Configure audit rules in /etc/audit/rules.d/audit.rules to monitor sensitive files and events.",
                            evidence={"rules_output": result.stdout.strip()},
                            scanner="logging_audit",
                        )
                    )
            except (OSError, subprocess.TimeoutExpired):
                pass

    return findings


def scan_logging_audit() -> list[Finding]:
    """Run all logging and audit checks."""
    findings: list[Finding] = []
    findings.extend(_check_logging_services())
    findings.extend(_check_auditd())
    return findings
