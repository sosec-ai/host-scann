"""Static scan templates and plugin-family metadata for the console."""

from __future__ import annotations

from typing import Any

# Scanner module keys (must match engine registry)
TEMPLATE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "id": "full",
        "name": "Full audit",
        "description": "All local modules: TCP port probes, listening services, SSH/filesystem hints, kernel/sysctl posture.",
        "scanners": ["network_ports", "listeners", "hardening", "system_posture"],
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
        "description": "SSH configuration readable by user, filesystem paths, sysctl-style checks.",
        "scanners": ["hardening", "system_posture"],
        "estimated_duration": "Medium",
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
]


def list_template_ids() -> set[str]:
    return {t["id"] for t in TEMPLATE_DEFINITIONS}
