"""SSH and filesystem posture checks (read-only, best-effort)."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity

_SSHD = Path("/etc/ssh/sshd_config")


def _read_sshd_config() -> list[str]:
    if not _SSHD.is_file():
        return []
    try:
        return _SSHD.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _effective_sshd_option(lines: list[str], name: str) -> str | None:
    """Last uncommented occurrence wins (approximation of sshd parsing)."""
    pat = re.compile(rf"^\s*{re.escape(name)}\s+(\S+)", re.I)
    val: str | None = None
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = pat.match(s)
        if m:
            val = m.group(1).strip().strip('"').strip("'")
    return val


def _world_writable(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
        return bool(mode & stat.S_IWOTH) and path.is_dir()
    except OSError:
        return False


def scan_hardening() -> list[Finding]:
    findings: list[Finding] = []
    lines = _read_sshd_config()

    if lines:
        root_login = _effective_sshd_option(lines, "PermitRootLogin")
        if root_login and root_login.lower() in ("yes", "without-password", "prohibit-password"):
            sev = Severity.HIGH if root_login.lower() == "yes" else Severity.MEDIUM
            findings.append(
                Finding(
                    id="ssh-permit-root",
                    title="SSH PermitRootLogin allows root access",
                    description=(
                        f"PermitRootLogin is set to {root_login!r}. Direct root SSH access increases impact of credential theft."
                    ),
                    severity=sev,
                    category="authentication",
                    remediation="Set PermitRootLogin to `no` and use sudo after authenticating as a normal user.",
                    evidence={"file": str(_SSHD), "PermitRootLogin": root_login},
                    scanner="hardening",
                )
            )

        pwd_auth = _effective_sshd_option(lines, "PasswordAuthentication")
        if pwd_auth and pwd_auth.lower() == "yes":
            findings.append(
                Finding(
                    id="ssh-password-auth",
                    title="SSH password authentication enabled",
                    description="Passwords are vulnerable to brute force and phishing compared with SSH keys.",
                    severity=Severity.MEDIUM,
                    category="authentication",
                    remediation="Prefer `PasswordAuthentication no` and deploy SSH keys with ssh-agent where appropriate.",
                    evidence={"file": str(_SSHD), "PasswordAuthentication": pwd_auth},
                    scanner="hardening",
                )
            )

        x11 = _effective_sshd_option(lines, "X11Forwarding")
        if x11 and x11.lower() == "yes":
            findings.append(
                Finding(
                    id="ssh-x11-forward",
                    title="SSH X11 forwarding enabled",
                    description="X11 forwarding can expand attack surface for GUI apps over SSH.",
                    severity=Severity.LOW,
                    category="configuration",
                    remediation="Disable with `X11Forwarding no` unless required.",
                    evidence={"file": str(_SSHD), "X11Forwarding": x11},
                    scanner="hardening",
                )
            )
    else:
        findings.append(
            Finding(
                id="ssh-config-unread",
                title="sshd_config not read or missing",
                description="Could not read /etc/ssh/sshd_config (permissions or non-standard path).",
                severity=Severity.INFO,
                category="configuration",
                remediation="Run this assessment with sufficient privileges to read SSH server configuration.",
                evidence={"path": str(_SSHD)},
                scanner="hardening",
            )
        )

    sticky = Path("/tmp")
    if sticky.is_dir() and not (sticky.stat().st_mode & stat.S_ISVTX):
        findings.append(
            Finding(
                id="fs-tmp-no-sticky",
                title="/tmp is missing sticky bit",
                description="Without the sticky bit, users may replace or tamper with others' temp files.",
                severity=Severity.MEDIUM,
                category="system",
                remediation="Run: chmod +t /tmp (as root).",
                evidence={"path": str(sticky)},
                scanner="hardening",
            )
        )

    home = Path.home()
    if home.is_dir() and _world_writable(home):
        findings.append(
            Finding(
                id="fs-home-world-writable",
                title="Home directory is world-writable",
                description="Other users could modify your login scripts or SSH keys.",
                severity=Severity.HIGH,
                category="system",
                remediation="Remove world write from your home directory: chmod go-w ~",
                evidence={"path": str(home)},
                scanner="hardening",
            )
        )

    # World-writable dirs on PATH (first few components)
    path_env = os.environ.get("PATH", "")
    bad: list[str] = []
    for part in path_env.split(os.pathsep)[:12]:
        if not part:
            continue
        p = Path(part)
        if p.is_dir() and _world_writable(p):
            bad.append(part)
    if bad:
        findings.append(
            Finding(
                id="fs-path-world-writable",
                title="World-writable directories on PATH",
                description="Attackers who can write here may plant trojan binaries executed ahead of real tools.",
                severity=Severity.HIGH,
                category="system",
                remediation="Remove world write bits from PATH directories or remove them from PATH.",
                evidence={"directories": bad},
                scanner="hardening",
            )
        )

    return findings
