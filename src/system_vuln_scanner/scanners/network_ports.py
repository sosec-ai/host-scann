"""TCP connect probe for commonly sensitive ports on loopback."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from system_vuln_scanner.models import Finding, Severity

# Port -> (risk note, default severity if open)
_RISKY_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("FTP often transmits credentials in cleartext; restrict or disable if unused.", Severity.MEDIUM),
    23: ("Telnet is unencrypted; disable in favor of SSH.", Severity.HIGH),
    25: ("SMTP open locally may indicate a mail relay; review exposure.", Severity.LOW),
    53: ("DNS resolver/bind on loopback may be expected; verify binding scope.", Severity.INFO),
    111: ("RPC portmapper; historically abused—limit to trusted networks.", Severity.MEDIUM),
    135: ("MS RPC endpoint mapper on Linux may indicate Samba/compat services.", Severity.MEDIUM),
    139: ("NetBIOS/SMB-related; ensure shares are intentional.", Severity.MEDIUM),
    445: ("SMB; ransomware often targets exposed SMB—confirm need and ACLs.", Severity.HIGH),
    1433: ("MSSQL; ensure not exposed beyond intent and uses strong auth.", Severity.HIGH),
    1521: ("Oracle listener; verify hardening if present.", Severity.MEDIUM),
    3306: ("MySQL/MariaDB; default installs often need bind-address and auth review.", Severity.MEDIUM),
    5432: ("PostgreSQL; confirm listen_addresses and pg_hba.conf.", Severity.MEDIUM),
    5900: ("VNC without tunneling is risky; prefer SSH tunnel or disable.", Severity.HIGH),
    6379: ("Redis often has no auth by default—never expose without ACL/password.", Severity.HIGH),
    9200: ("Elasticsearch; historically had open defaults—check network binding.", Severity.MEDIUM),
    11211: ("Memcached; should not be reachable from untrusted networks.", Severity.HIGH),
    27017: ("MongoDB; ensure authentication and bind IP are set.", Severity.MEDIUM),
    22: ("SSH is expected on servers; ensure key-based auth and no weak configs.", Severity.INFO),
    80: ("HTTP service; use HTTPS for sensitive data.", Severity.LOW),
    443: ("HTTPS; verify certificate and TLS versions.", Severity.INFO),
    3389: ("RDP; brute-force target if exposed—use NLA and network restrictions.", Severity.HIGH),
}


def _check_port(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_network_ports(host: str = "127.0.0.1") -> list[Finding]:
    findings: list[Finding] = []
    ports = sorted(_RISKY_PORTS.keys())

    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(_check_port, host, p): p for p in ports}
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                if fut.result():
                    open_ports.append(port)
            except Exception:
                continue

    for port in sorted(open_ports):
        note, sev = _RISKY_PORTS[port]
        findings.append(
            Finding(
                id=f"net-open-{port}",
                title=f"Service responding on TCP {port}",
                description=note,
                severity=sev,
                category="network",
                remediation="Close the port if the service is not required, or restrict it with a host firewall and strong authentication.",
                evidence={"host": host, "port": port, "protocol": "tcp"},
                scanner="network_ports",
            )
        )

    if not open_ports:
        findings.append(
            Finding(
                id="net-no-probed-risk-ports",
                title="No probed high-risk TCP ports responded on loopback",
                description=(
                    "A quick connect scan of common sensitive ports did not show listeners. "
                    "This does not guarantee safety—other ports and UDP services were not fully assessed."
                ),
                severity=Severity.INFO,
                category="network",
                remediation="Run a full port inventory (e.g. ss -tulpn) and review exposed services regularly.",
                evidence={"host": host, "ports_probed": ports},
                scanner="network_ports",
            )
        )

    return findings
