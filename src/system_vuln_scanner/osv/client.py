"""OSV (Open Source Vulnerabilities) API client."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

OSV_BASE = "https://api.osv.dev/v1"

# Ecosystem mapping for package managers
_ECOSYSTEM_MAP = {
    "dpkg": "Debian",
    "rpm": "Rocky Linux",  # Will be refined per distro
    "pip": "PyPI",
    "npm": "npm",
}


class OsvError(Exception):
    """OSV request or parse failure."""


def _detect_ecosystem() -> str | None:
    """Detect the package manager / ecosystem of the current system."""
    import subprocess

    try:
        result = subprocess.run(["which", "dpkg"], capture_output=True, timeout=5)
        if result.returncode == 0:
            return "Debian"
    except Exception:
        pass

    try:
        result = subprocess.run(["which", "rpm"], capture_output=True, timeout=5)
        if result.returncode == 0:
            return "Rocky Linux"
    except Exception:
        pass

    return None


def query_package(ecosystem: str, package_name: str, version: str | None = None) -> list[dict[str, Any]]:
    """Query OSV for vulnerabilities affecting a package."""
    url = f"{OSV_BASE}/query"
    payload: dict[str, Any] = {
        "package": {"name": package_name, "ecosystem": ecosystem},
    }

    if version:
        payload["version"] = version

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "HostScan-Console/0.2 (local scanner; +https://osv.dev/)",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        raise OsvError(f"OSV HTTP {e.code}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise OsvError(f"OSV network error: {e.reason}") from e

    try:
        result = json.loads(body)
    except json.JSONDecodeError as e:
        raise OsvError("Invalid JSON from OSV") from e

    return result.get("vulns", [])


def parse_vuln(vuln: dict[str, Any]) -> dict[str, Any]:
    """Extract key fields from an OSV vulnerability entry."""
    vuln_id = vuln.get("id", "")
    summary = vuln.get("summary", "")
    details = vuln.get("details", "")

    # Extract CVE IDs from aliases
    cve_ids = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]

    # Get severity if available (CVSS)
    severity = ""
    cvss_score = 0.0
    for ref in vuln.get("severity", []):
        if ref.get("type") == "CVSS_V3":
            cvss_score = float(ref.get("score", 0))
            severity = "critical" if cvss_score >= 9.0 else "high" if cvss_score >= 7.0 else "medium" if cvss_score >= 4.0 else "low"

    return {
        "id": vuln_id,
        "summary": summary or details,
        "cve_ids": cve_ids,
        "severity": severity,
        "cvss_score": cvss_score,
    }
