"""Kernel, ASLR, and simple sysctl-style checks."""

from __future__ import annotations

import os
import platform
import re
import subprocess
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity


def _read_int(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="utf-8", errors="replace").strip())
    except (OSError, ValueError):
        return None


def _kernel_cmdline() -> str:
    try:
        return Path("/proc/cmdline").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _has_firewall_tool() -> tuple[bool, bool]:
    """Return (iptables/nft present, ufw present)."""
    import shutil

    nft = shutil.which("nft") is not None
    ipt = shutil.which("iptables") is not None
    ufw = shutil.which("ufw") is not None
    return (nft or ipt, ufw)


def scan_system_posture() -> list[Finding]:
    findings: list[Finding] = []
    uname = platform.uname()
    findings.append(
        Finding(
            id="sys-platform",
            title="Host identity",
            description=f"{uname.system} {uname.release} on {uname.machine}",
            severity=Severity.INFO,
            category="system",
            remediation="Keep the kernel and firmware updated per your distribution's security advisories.",
            evidence={
                "system": uname.system,
                "node": uname.node,
                "release": uname.release,
                "version": uname.version,
                "machine": uname.machine,
            },
            scanner="system_posture",
        )
    )

    aslr = _read_int(Path("/proc/sys/kernel/randomize_va_space"))
    if aslr is not None and aslr < 2:
        findings.append(
            Finding(
                id="sys-aslr-weak",
                title="ASLR not fully enabled",
                description="/proc/sys/kernel/randomize_va_space should be 2 for full randomization.",
                severity=Severity.MEDIUM,
                category="system",
                remediation="Set kernel.randomize_va_space=2 (sysctl) and ensure it persists across reboots.",
                evidence={"randomize_va_space": aslr},
                scanner="system_posture",
            )
        )

    yama = _read_int(Path("/proc/sys/kernel/yama/ptrace_scope"))
    if yama is not None and yama == 0:
        findings.append(
            Finding(
                id="sys-ptrace-scope",
                title="ptrace_scope allows broad process tracing",
                description="ptrace_scope=0 lets processes ptrace peers; higher values restrict debugging to parent/children.",
                severity=Severity.LOW,
                category="system",
                remediation="Consider kernel.yama.ptrace_scope=1 or 2 for stricter isolation.",
                evidence={"ptrace_scope": yama},
                scanner="system_posture",
            )
        )

    bpf = _read_int(Path("/proc/sys/kernel/unprivileged_bpf_disabled"))
    if bpf is not None and bpf == 0:
        findings.append(
            Finding(
                id="sys-unpriv-bpf",
                title="Unprivileged BPF may be allowed",
                description="unprivileged_bpf_disabled=0 can increase eBPF attack surface on some kernels.",
                severity=Severity.LOW,
                category="system",
                remediation="Set kernel.unprivileged_bpf_disabled=1 if you do not need unprivileged BPF.",
                evidence={"unprivileged_bpf_disabled": bpf},
                scanner="system_posture",
            )
        )

    cmdline = _kernel_cmdline()
    if cmdline and re.search(r"\bmitigations=off\b", cmdline):
        findings.append(
            Finding(
                id="sys-mitigations-off",
                title="Kernel booted with mitigations=off",
                description="CPU side-channel mitigations may be disabled; improves performance at security cost.",
                severity=Severity.HIGH,
                category="system",
                remediation="Remove mitigations=off unless you explicitly accept the risk on isolated systems.",
                evidence={"cmdline_snippet": cmdline[:500]},
                scanner="system_posture",
            )
        )

    has_fw, has_ufw = _has_firewall_tool()
    if os.name == "posix" and not has_fw:
        findings.append(
            Finding(
                id="sys-no-fw-tool",
                title="No common host firewall CLI found in PATH",
                description="Neither nftables nor iptables CLI was found; network filtering may be unmanaged on this host.",
                severity=Severity.LOW,
                category="network",
                remediation="Install and configure nftables, iptables, or firewalld according to your distribution.",
                evidence={"nft_or_iptables_in_path": has_fw},
                scanner="system_posture",
            )
        )

    if has_ufw:
        try:
            r = subprocess.run(
                ["ufw", "status"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            out = (r.stdout or "") + (r.stderr or "")
            if "inactive" in out.lower():
                findings.append(
                    Finding(
                        id="sys-ufw-inactive",
                        title="UFW reports inactive",
                        description="Uncomplicated Firewall is installed but not enforcing rules.",
                        severity=Severity.MEDIUM,
                        category="network",
                        remediation="Enable UFW with appropriate defaults: sudo ufw enable (after reviewing rules).",
                        evidence={"ufw_status_excerpt": out[:400]},
                        scanner="system_posture",
                    )
                )
        except (OSError, subprocess.TimeoutExpired):
            pass

    return findings
