"""SSH and filesystem posture checks (read-only, best-effort)."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity

_SSHD = Path("/etc/ssh/sshd_config")
_SUDOERS = Path("/etc/sudoers")
_SUDOERS_D = Path("/etc/sudoers.d")
_DOCKER_SOCK = Path("/var/run/docker.sock")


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


def _check_sudoers() -> list[Finding]:
    """Check sudoers for NOPASSWD and insecure permissions."""
    # Check sudoers file permissions
    findings: list[Finding] = []

    # Check sudoers file permissions
    if _SUDOERS.is_file():
        try:
            mode = _SUDOERS.stat().st_mode
            if mode & stat.S_IWOTH:
                findings.append(
                    Finding(
                        id="sudoers-world-writable",
                        title="sudoers is world-writable",
                        description="Any user can modify sudo rules, allowing privilege escalation.",
                        severity=Severity.CRITICAL,
                        category="privilege-escalation",
                        remediation="Run: chmod 440 /etc/sudoers",
                        evidence={"path": str(_SUDOERS)},
                        scanner="hardening",
                    )
                )
        except OSError:
            pass

    # Check for NOPASSWD in sudoers.d
    if _SUDOERS_D.is_dir():
        try:
            for f in _SUDOERS_D.iterdir():
                if f.is_file():
                    content = f.read_text(encoding="utf-8", errors="ignore")
                    if "NOPASSWD" in content.upper():
                        findings.append(
                            Finding(
                                id="sudoers-nopasswd",
                                title=f"NOPASSWD found in {f.name}",
                                description="NOPASSWD allows running sudo without password, which can be abused if account is compromised.",
                                severity=Severity.MEDIUM,
                                category="privilege-escalation",
                                remediation="Remove NOPASSWD from sudoers rules unless absolutely required.",
                                evidence={"file": str(f)},
                                scanner="hardening",
                            )
                        )
        except OSError:
            pass

    return findings


def _check_world_writable_sensitive() -> list[Finding]:
    """Find world-writable files in sensitive paths (etc, usr/local/bin, home)."""
    findings: list[Finding] = []
    sensitive_paths = ["/etc", "/usr/local/bin", "/usr/local/sbin", "/home"]

    for path_str in sensitive_paths:
        p = Path(path_str)
        if not p.is_dir():
            continue
        try:
            for item in p.iterdir():
                if item.is_file() or item.is_dir():
                    mode = item.stat().st_mode
                    if mode & stat.S_IWOTH:
                        sev = Severity.HIGH if path_str == "/etc" else Severity.MEDIUM
                        findings.append(
                            Finding(
                                id=f"fs-world-writable-{item.name}",
                                title=f"World-writable: {item}",
                                description=f"Sensitive path contains world-writable item: {item}",
                                severity=sev,
                                category="filesystem",
                                remediation=f"Remove world write: chmod o-w {item}",
                                evidence={"path": str(item)},
                                scanner="hardening",
                            )
                        )
        except (OSError, PermissionError):
            continue

    return findings


def _check_container_sockets() -> list[Finding]:
    """Check for exposed container runtime sockets (Docker, Podman)."""
    findings: list[Finding] = []

    # Docker socket
    try:
        if _DOCKER_SOCK.exists():
            mode = _DOCKER_SOCK.stat().st_mode
            sev = Severity.CRITICAL if mode & stat.S_IWOTH else Severity.HIGH
            findings.append(
                Finding(
                    id="container-docker-sock",
                    title="Docker socket accessible",
                    description="The Docker socket allows full control over containers and host (if writable).",
                    severity=sev,
                    category="container",
                    remediation="Restrict access to docker.sock; use rootless Docker or Podman.",
                    evidence={"path": str(_DOCKER_SOCK)},
                    scanner="hardening",
                )
            )
    except (OSError, PermissionError):
        pass

    # Podman socket (if exists)
    podman_sock = Path("/run/podman/podman.sock")
    try:
        if podman_sock.exists():
            findings.append(
                Finding(
                    id="container-podman-sock",
                    title="Podman socket accessible",
                    description="Podman socket provides container runtime access.",
                    severity=Severity.MEDIUM,
                    category="container",
                    remediation="Restrict access if not required for automation.",
                    evidence={"path": str(podman_sock)},
                    scanner="hardening",
                )
            )
    except (OSError, PermissionError):
        pass

    return findings


def _check_firewall_status() -> list[Finding]:
    """Summarize firewall status (ufw, iptables)."""
    findings: list[Finding] = []

    # Check ufw
    try:
        result = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            if "Status: active" in result.stdout:
                # UFW is active, no finding
                pass
            else:
                findings.append(
                    Finding(
                        id="fw-ufw-inactive",
                        title="UFW firewall is inactive",
                        description="Uncomplicated Firewall (ufw) is installed but not active.",
                        severity=Severity.MEDIUM,
                        category="firewall",
                        remediation="Enable with: sudo ufw enable",
                        evidence={"ufw_status": result.stdout.strip()},
                        scanner="hardening",
                    )
                )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Check iptables (basic check)
    try:
        result = subprocess.run(["iptables", "-L"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            if "Chain INPUT (policy ACCEPT)" in result.stdout:
                findings.append(
                    Finding(
                        id="fw-iptables-accept",
                        title="iptables INPUT policy is ACCEPT",
                        description="iptables allows all incoming traffic by default.",
                        severity=Severity.MEDIUM,
                        category="firewall",
                        remediation="Set default policy to DROP and add specific allow rules.",
                        evidence={"sample": result.stdout[:500]},
                        scanner="hardening",
                    )
                )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    return findings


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

    # Additional stronger checks
    findings.extend(_check_sudoers())
    findings.extend(_check_world_writable_sensitive())
    findings.extend(_check_container_sockets())
    findings.extend(_check_firewall_status())

    return findings
