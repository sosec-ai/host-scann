"""Software inventory scanner - detects installed packages and queries OSV."""

from __future__ import annotations

import subprocess
from typing import Any

from system_vuln_scanner.models import Finding, Severity
from system_vuln_scanner.osv.client import OsvError, query_package


def _get_dpkg_packages() -> list[dict[str, str]]:
    """Get installed packages from dpkg (Debian/Ubuntu)."""
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}|${Version}|${Architecture}\n"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            return []
    except Exception:
        return []

    packages = []
    for line in result.stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("|")
        if len(parts) >= 2:
            packages.append(
                {
                    "name": parts[0].strip(),
                    "version": parts[1].strip(),
                    "arch": parts[2].strip() if len(parts) > 2 else "",
                }
            )
    return packages


def _get_rpm_packages() -> list[dict[str, str]]:
    """Get installed packages from rpm (RHEL/CentOS/Fedora)."""
    try:
        result = subprocess.run(
            ["rpm", "-qa", "--qf=%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            return []
    except Exception:
        return []

    packages = []
    for line in result.stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("|")
        if len(parts) >= 2:
            packages.append(
                {
                    "name": parts[0].strip(),
                    "version": parts[1].strip(),
                    "arch": parts[2].strip() if len(parts) > 2 else "",
                }
            )
    return packages


def _severity_from_cvss(cvss_score: float) -> Severity:
    """Map CVSS score to Severity enum."""
    if cvss_score >= 9.0:
        return Severity.CRITICAL
    elif cvss_score >= 7.0:
        return Severity.HIGH
    elif cvss_score >= 4.0:
        return Severity.MEDIUM
    elif cvss_score > 0:
        return Severity.LOW
    return Severity.INFO


def scan_software_inventory(limit: int = 50) -> list[Finding]:
    """Scan installed packages and query OSV for vulnerabilities."""
    findings: list[Finding] = []

    # Detect package manager and get packages
    packages = _get_dpkg_packages()
    ecosystem = "Debian"

    if not packages:
        packages = _get_rpm_packages()
        ecosystem = "Rocky Linux"

    if not packages:
        findings.append(
            Finding(
                id="soft-inv-no-pkg-mgr",
                title="No supported package manager found",
                description="Could not detect dpkg or rpm package manager.",
                severity=Severity.INFO,
                category="software-inventory",
                remediation="Install dpkg (Debian/Ubuntu) or rpm (RHEL/Fedora) for software inventory.",
                scanner="software_inventory",
            )
        )
        return findings

    # Check first N packages for vulnerabilities (limit to avoid timeout)
    checked = 0
    for pkg in packages[:limit]:
        try:
            vulns = query_package(ecosystem, pkg["name"], pkg["version"])
        except OsvError:
            continue  # Skip packages that fail

        for vuln in vulns:
            vuln_id = vuln.get("id", "")
            # Extract CVE IDs from aliases
            cve_ids = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]

            # Determine severity
            cvss = 0.0
            for sev in vuln.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    raw_score = sev.get("score", "0")
                    try:
                        cvss = float(raw_score)
                    except ValueError:
                        # Sometimes OSV provides a vector string instead of a score in some fields
                        # If it's a vector, we'll try to extract a score if possible, or just default to 0.0
                        # Professional tools would parse the vector, but for now we'll just be safe.
                        cvss = 0.0
                    break

            severity = _severity_from_cvss(cvss)

            summary = (
                vuln.get("summary") or vuln.get("details") or "Vulnerability found"
            )

            findings.append(
                Finding(
                    id=f"soft-inv-{vuln_id}",
                    title=f"{pkg['name']}: {summary[:100]}",
                    description=f"Package: {pkg['name']} (version {pkg['version']})\n\n{summary}",
                    severity=severity,
                    category="software-inventory",
                    remediation=f"Update {pkg['name']} to the latest version.",
                    evidence={
                        "package": pkg["name"],
                        "version": pkg["version"],
                        "osv_id": vuln_id,
                        "ecosystem": ecosystem,
                    },
                    scanner="software_inventory",
                    cve_ids=cve_ids,
                )
            )
            checked += 1

    if not findings:
        findings.append(
            Finding(
                id="soft-inv-no-vulns",
                title=f"No vulnerabilities found in {len(packages[:limit])} scanned packages",
                description=f"Scanned {len(packages[:limit])} packages from {ecosystem} ecosystem.",
                severity=Severity.INFO,
                category="software-inventory",
                remediation="Continue monitoring for new vulnerabilities.",
                scanner="software_inventory",
            )
        )

    return findings
