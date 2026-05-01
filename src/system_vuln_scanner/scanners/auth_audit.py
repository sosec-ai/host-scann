"""User and Authentication auditing (Lynis-style)."""

from __future__ import annotations

import os
import re
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity

_PASSWD = Path("/etc/passwd")
_LOGIN_DEFS = Path("/etc/login.defs")


def _check_uid_zero() -> list[Finding]:
    """Find accounts with UID 0 (root-equivalent)."""
    findings: list[Finding] = []
    if not _PASSWD.is_file():
        return []

    try:
        content = _PASSWD.read_text(encoding="utf-8", errors="replace")
        zero_uids: list[str] = []
        for line in content.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2] == "0":
                zero_uids.append(parts[0])

        if len(zero_uids) > 1:
            findings.append(
                Finding(
                    id="auth-multiple-uid-zero",
                    title="Multiple UID 0 accounts found",
                    description=f"Found {len(zero_uids)} accounts with UID 0: {', '.join(zero_uids)}. Only 'root' should have UID 0.",
                    severity=Severity.CRITICAL,
                    category="authentication",
                    remediation="Audit accounts with UID 0 and remove any unauthorized administrative users.",
                    evidence={"accounts": zero_uids},
                    scanner="auth_audit",
                )
            )
    except OSError:
        pass

    return findings


def _check_password_aging() -> list[Finding]:
    """Check /etc/login.defs for password aging policies."""
    findings: list[Finding] = []
    if not _LOGIN_DEFS.is_file():
        return []

    try:
        content = _LOGIN_DEFS.read_text(encoding="utf-8", errors="replace")

        # Check PASS_MAX_DAYS
        m_max = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", content, re.M)
        if m_max:
            days = int(m_max.group(1))
            if days > 90 or days < 1:
                findings.append(
                    Finding(
                        id="auth-password-max-days",
                        title="Loose password expiration policy",
                        description=f"PASS_MAX_DAYS is set to {days}. Enterprise standards usually require <= 90 days.",
                        severity=Severity.MEDIUM,
                        category="authentication",
                        remediation="Set PASS_MAX_DAYS to 90 or less in /etc/login.defs.",
                        evidence={"PASS_MAX_DAYS": days},
                        scanner="auth_audit",
                    )
                )
        else:
            findings.append(
                Finding(
                    id="auth-password-max-days-missing",
                    title="PASS_MAX_DAYS missing in login.defs",
                    description="Password maximum age is not explicitly defined.",
                    severity=Severity.LOW,
                    category="authentication",
                    remediation="Define PASS_MAX_DAYS in /etc/login.defs.",
                    evidence={},
                    scanner="auth_audit",
                )
            )

        # Check PASS_MIN_LEN
        m_len = re.search(r"^\s*PASS_MIN_LEN\s+(\d+)", content, re.M)
        if m_len:
            length = int(m_len.group(1))
            if length < 8:
                findings.append(
                    Finding(
                        id="auth-password-min-len",
                        title="Short minimum password length",
                        description=f"PASS_MIN_LEN is set to {length}. Minimum 8 (or 12+) is recommended.",
                        severity=Severity.MEDIUM,
                        category="authentication",
                        remediation="Set PASS_MIN_LEN to 8 or more in /etc/login.defs (or use PAM modules).",
                        evidence={"PASS_MIN_LEN": length},
                        scanner="auth_audit",
                    )
                )

    except OSError:
        pass

    return findings


def _check_umask() -> list[Finding]:
    """Check system-wide umask settings (approximate)."""
    findings: list[Finding] = []

    # Try to read from /etc/login.defs or /etc/profile
    search_files = [Path("/etc/login.defs"), Path("/etc/profile")]
    umask_val = None

    for f in search_files:
        if f.is_file():
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                m = re.search(r"^\s*UMASK\s+(\d+)", content, re.M | re.I)
                if m:
                    umask_val = m.group(1)
                    break
            except OSError:
                continue

    if umask_val:
        # Check if umask is loose (e.g. 022 allows world read)
        # We want 027 or 077
        if umask_val in ("022", "22", "002", "2"):
            findings.append(
                Finding(
                    id="auth-loose-umask",
                    title="Loose default umask",
                    description=f"Default umask is {umask_val}, which allows world-read on new files.",
                    severity=Severity.LOW,
                    category="hardening",
                    remediation="Consider setting UMASK to 027 or 077 in /etc/login.defs.",
                    evidence={"umask": umask_val},
                    scanner="auth_audit",
                )
            )

    return findings


def scan_auth_audit() -> list[Finding]:
    """Run all authentication audit checks."""
    findings: list[Finding] = []
    findings.extend(_check_uid_zero())
    findings.extend(_check_password_aging())
    findings.extend(_check_umask())
    return findings
