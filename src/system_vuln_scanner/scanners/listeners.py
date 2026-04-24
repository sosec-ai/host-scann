"""Parse listening sockets from ss(8) when available."""

from __future__ import annotations

import shutil
import subprocess
from typing import Iterable

from system_vuln_scanner.models import Finding, Severity

def _is_all_interfaces(local: str) -> bool:
    """True if ss Local Address appears bound to every interface."""
    if local.startswith("0.0.0.0:") or local.startswith("*:"):
        return True
    if local.startswith("[::]:") or local.startswith(":::"):
        return True
    return False


def _run_ss() -> str | None:
    ss = shutil.which("ss")
    if not ss:
        return None
    try:
        r = subprocess.run(
            [ss, "-tulpn"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if r.returncode != 0:
            return None
        return r.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return None


def _parse_lines(lines: Iterable[str]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        netid, state, recv_q, send_q, local, peer = parts[:6]
        process = " ".join(parts[6:]) if len(parts) > 6 else ""
        rows.append(
            {
                "netid": netid,
                "state": state,
                "local": local,
                "peer": peer,
                "process": process,
            }
        )
    return rows


def scan_listeners() -> list[Finding]:
    findings: list[Finding] = []
    raw = _run_ss()
    if raw is None:
        findings.append(
            Finding(
                id="listeners-ss-missing",
                title="Could not run `ss -tulpn`",
                description="Install iproute2 (ss) for accurate listening socket inventory on Linux.",
                severity=Severity.LOW,
                category="network",
                remediation="Install `iproute2` and ensure the scanner runs with permissions to see process names.",
                scanner="listeners",
            )
        )
        return findings

    rows = _parse_lines(raw.splitlines())
    exposed: list[dict[str, str]] = []
    for r in rows:
        loc = r.get("local", "")
        if _is_all_interfaces(loc):
            exposed.append(r)

    if exposed:
        sample = exposed[:25]
        findings.append(
            Finding(
                id="listeners-wide-binding",
                title="Sockets listening on all interfaces (0.0.0.0 / ::)",
                description=(
                    "Services bound to all addresses are reachable from any local interface and often from the network "
                    "unless a firewall blocks them. Review each listener."
                ),
                severity=Severity.MEDIUM,
                category="network",
                remediation=(
                    "Bind services to loopback or specific IPs where possible; enforce host firewall rules "
                    "for anything that must face the LAN or internet."
                ),
                evidence={"count": len(exposed), "sample": sample},
                scanner="listeners",
            )
        )
    else:
        findings.append(
            Finding(
                id="listeners-no-wide",
                title="No obvious all-interface listeners parsed from `ss`",
                description="Either services bind to specific addresses only, or output could not be fully parsed.",
                severity=Severity.INFO,
                category="network",
                remediation="Verify with `ss -tulpn` manually after major configuration changes.",
                evidence={"parsed_rows": len(rows)},
                scanner="listeners",
            )
        )

    return findings
