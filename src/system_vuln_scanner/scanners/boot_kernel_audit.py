"""Boot and Kernel hardening audit (Lynis-style)."""

from __future__ import annotations

import os
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity

_GRUB_CFG = Path("/boot/grub/grub.cfg")
_GRUB_D = Path("/etc/grub.d")
_DMESG_RESTRICT = Path("/proc/sys/kernel/dmesg_restrict")
_PANIC = Path("/proc/sys/kernel/panic")
_PANIC_ON_OOPS = Path("/proc/sys/kernel/panic_on_oops")


def _read_int(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="utf-8", errors="replace").strip())
    except (OSError, ValueError):
        return None


def _check_grub_permissions() -> list[Finding]:
    """Check if boot configurations are protected."""
    findings: list[Finding] = []

    # Check main GRUB config
    if _GRUB_CFG.exists():
        try:
            mode = _GRUB_CFG.stat().st_mode
            # Should ideally be 400 or 600 (not world-readable)
            if mode & 0o007 or mode & 0o070:
                findings.append(
                    Finding(
                        id="boot-grub-permissions",
                        title="Insecure GRUB configuration permissions",
                        description=f"GRUB configuration ({_GRUB_CFG}) is world-readable or group-readable. It may contain sensitive information like password hashes.",
                        severity=Severity.MEDIUM,
                        category="boot",
                        remediation="Run: chmod 600 /boot/grub/grub.cfg",
                        evidence={"mode": oct(mode)},
                        scanner="boot_kernel_audit",
                    )
                )
        except OSError:
            pass

    return findings


def _check_kernel_logging() -> list[Finding]:
    """Check for kernel log restrictions (dmesg)."""
    findings: list[Finding] = []

    val = _read_int(_DMESG_RESTRICT)
    if val == 0:
        findings.append(
            Finding(
                id="kernel-dmesg-restrict",
                title="Kernel logs (dmesg) are not restricted",
                description="dmesg_restrict=0 allows unprivileged users to view kernel logs, which can aid in exploit development.",
                severity=Severity.LOW,
                category="kernel",
                remediation="Set kernel.dmesg_restrict=1 via sysctl.",
                evidence={"dmesg_restrict": val},
                scanner="boot_kernel_audit",
            )
        )

    return findings


def _check_kernel_resilience() -> list[Finding]:
    """Check for kernel panic behavior (reboot on failure)."""
    findings: list[Finding] = []

    # kernel.panic (seconds before reboot)
    panic_timeout = _read_int(_PANIC)
    if panic_timeout is not None and panic_timeout <= 0:
        findings.append(
            Finding(
                id="kernel-panic-no-reboot",
                title="Kernel will not reboot after panic",
                description="The kernel is configured to hang indefinitely after a panic instead of rebooting.",
                severity=Severity.LOW,
                category="kernel",
                remediation="Set kernel.panic=10 (or similar) to ensure the system recovers automatically.",
                evidence={"panic_timeout": panic_timeout},
                scanner="boot_kernel_audit",
            )
        )

    # kernel.panic_on_oops
    on_oops = _read_int(_PANIC_ON_OOPS)
    if on_oops == 0:
        findings.append(
            Finding(
                id="kernel-panic-on-oops-disabled",
                title="Kernel will not panic on oops",
                description="The kernel will try to continue after an 'oops' (internal error), which can lead to unpredictable behavior or exploitation.",
                severity=Severity.LOW,
                category="kernel",
                remediation="Consider setting kernel.panic_on_oops=1 for higher-security environments.",
                evidence={"panic_on_oops": on_oops},
                scanner="boot_kernel_audit",
            )
        )

    return findings


def scan_boot_kernel_audit() -> list[Finding]:
    """Run all boot and kernel audit checks."""
    findings: list[Finding] = []
    findings.extend(_check_grub_permissions())
    findings.extend(_check_kernel_logging())
    findings.extend(_check_kernel_resilience())
    return findings
