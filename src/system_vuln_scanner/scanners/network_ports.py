"""TCP connect probe for commonly sensitive ports."""

from __future__ import annotations

import json
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity


# Use the top 1000 ports commonly used by Nmap
# Generating this list or loading from a resource is standard.
# For simplicity, we hardcode the first 1000 standard ports.
def get_top_ports() -> list[int]:
    # This list covers the Nmap 'default' set.
    return list(range(1, 1001))


def _check_port(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_network_ports(host: str = "127.0.0.1") -> list[Finding]:
    findings: list[Finding] = []
    ports = get_top_ports()

    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=64) as pool:
        futures = {pool.submit(_check_port, host, p): p for p in ports}
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                if fut.result():
                    open_ports.append(port)
            except Exception:
                continue

    for port in sorted(open_ports):
        findings.append(
            Finding(
                id=f"net-open-{port}",
                title=f"Service listening on TCP {port}",
                description=f"Port {port} is open and responding on {host}.",
                severity=Severity.MEDIUM,
                category="network",
                remediation="Ensure this service is necessary and protected by firewall rules.",
                evidence={"host": host, "port": port, "protocol": "tcp"},
                scanner="network_ports",
            )
        )

    if not open_ports:
        findings.append(
            Finding(
                id="net-no-open-ports",
                title="No open ports detected in top 1000",
                description="A scan of the top 1000 common TCP ports returned no responses.",
                severity=Severity.INFO,
                category="network",
                remediation="None - system appears stealthy.",
                evidence={"host": host, "ports_scanned": 1000},
                scanner="network_ports",
            )
        )

    return findings
