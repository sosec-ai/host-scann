"""Static scan templates and plugin-family metadata for the console."""

from __future__ import annotations

from typing import Any

# Scanner module keys (must match engine registry)
TEMPLATE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "id": "full",
        "name": "Full audit",
        "description": "All local modules: TCP port probes, listening services, SSH/hardening, kernel posture, software inventory, and authentication audit.",
        "scanners": [
            "network_ports",
            "listeners",
            "hardening",
            "system_posture",
            "software_inventory",
            "auth_audit",
            "boot_kernel_audit",
            "storage_audit",
            "logging_audit",
        ],
        "estimated_duration": "Medium",
    },
    {
        "id": "quick",
        "name": "Quick discovery",
        "description": "Fast loopback port probe only. Good for smoke tests.",
        "scanners": ["network_ports"],
        "estimated_duration": "Fast",
    },
    {
        "id": "network",
        "name": "Network & services",
        "description": "Port scan plus listening socket inventory (ss).",
        "scanners": ["network_ports", "listeners"],
        "estimated_duration": "Medium",
    },
    {
        "id": "compliance",
        "name": "Host hardening",
        "description": "SSH configuration, authentication policies, boot hardening, storage mount options, and logging status.",
        "scanners": [
            "hardening",
            "system_posture",
            "auth_audit",
            "boot_kernel_audit",
            "storage_audit",
            "logging_audit",
        ],
        "estimated_duration": "Medium",
    },
    {
        "id": "software",
        "name": "Software inventory",
        "description": "Detect installed packages and query OSV for known vulnerabilities (CVEs).",
        "scanners": ["software_inventory"],
        "estimated_duration": "Slow",
    },
]

PLUGIN_FAMILIES: list[dict[str, Any]] = [
    {
        "id": "port_scanners",
        "name": "Port scanners",
        "scanner_key": "network_ports",
        "description": "TCP connect checks against a curated list of sensitive ports on a configurable bind address (default loopback).",
    },
    {
        "id": "service_detection",
        "name": "Service detection",
        "scanner_key": "listeners",
        "description": "Parses `ss -tulpn` (when available) to flag listeners bound to all interfaces.",
    },
    {
        "id": "policy_compliance",
        "name": "Policy compliance",
        "scanner_key": "hardening",
        "description": "Best-effort reads of sshd_config and basic filesystem permission checks.",
    },
    {
        "id": "misc",
        "name": "Misc.",
        "scanner_key": "system_posture",
        "description": "Kernel/sysctl-style reads, firewall CLI presence, optional UFW status.",
    },
    {
        "id": "software_inventory",
        "name": "Software inventory",
        "scanner_key": "software_inventory",
        "description": "Detects installed packages (dpkg/rpm) and queries OSV for known CVEs.",
    },
    {
        "id": "authentication",
        "name": "Authentication",
        "scanner_key": "auth_audit",
        "description": "Audits user accounts (UID 0), password aging policies, and default umask settings.",
    },
    {
        "id": "kernel_boot",
        "name": "Kernel/Boot",
        "scanner_key": "boot_kernel_audit",
        "description": "Audits boot loader permissions, kernel logging (dmesg), and panic/resilience settings.",
    },
    {
        "id": "storage",
        "name": "Storage",
        "scanner_key": "storage_audit",
        "description": "Audits mount options (noexec, nosuid) and partition layout for sensitive paths.",
    },
    {
        "id": "logging_audit",
        "name": "Logging/Audit",
        "scanner_key": "logging_audit",
        "description": "Audits central logging services (rsyslog, journald) and the Linux Auditing System (auditd).",
    },
]


def list_template_ids() -> set[str]:
    return {t["id"] for t in TEMPLATE_DEFINITIONS}
