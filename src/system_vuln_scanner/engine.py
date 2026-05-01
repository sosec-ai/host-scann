"""Orchestrate scanners and build summaries."""

from __future__ import annotations

import socket
import time
import traceback
import zlib
from collections import Counter
from collections.abc import Callable
from typing import Any

from .catalog import TEMPLATE_DEFINITIONS
from .models import Finding, ScanResult, ScanSummary, Severity
from .nvd.client import extract_cve_ids
from .scanners import (
    scan_auth_audit,
    scan_boot_kernel_audit,
    scan_hardening,
    scan_listeners,
    scan_logging_audit,
    scan_network_ports,
    scan_software_inventory,
    scan_storage_audit,
    scan_system_posture,
)

_SCANNER_FAMILY: dict[str, str] = {
    "network_ports": "Port scanners",
    "listeners": "Service detection",
    "hardening": "Policy compliance",
    "system_posture": "Misc.",
    "software_inventory": "Software inventory",
    "auth_audit": "Authentication",
    "boot_kernel_audit": "Kernel/Boot",
    "storage_audit": "Storage",
    "logging_audit": "Logging/Audit",
}


def _cvss_estimate(sev: Severity) -> float:
    """Map severity level to estimated CVSS score."""
    return {
        Severity.CRITICAL: 9.8,
        Severity.HIGH: 7.5,
        Severity.MEDIUM: 5.3,
        Severity.LOW: 3.1,
        Severity.INFO: 0.0,
    }[sev]


def _enrich_finding(f: Finding) -> Finding:
    """Enrich a finding with plugin ID, family, CVSS estimate, and CVE IDs."""
    pid = 100000 + zlib.adler32(f.id.encode("utf-8")) % 899_999
    fam = _SCANNER_FAMILY.get(f.scanner, "General")
    # Extract CVE IDs from title and description
    combined_text = f"{f.title} {f.description}"
    cve_ids = extract_cve_ids(combined_text)
    return f.model_copy(
        update={
            "plugin_id": pid,
            "plugin_family": fam,
            "cvss_base_estimate": _cvss_estimate(f.severity),
            "cve_ids": cve_ids,
        }
    )


def _resolve_template(template_id: str) -> tuple[str, list[str]]:
    """Resolve template ID to (template_id, scanner_keys) tuple."""
    for t in TEMPLATE_DEFINITIONS:
        if t["id"] == template_id:
            return template_id, list(t["scanners"])
    default = next(t for t in TEMPLATE_DEFINITIONS if t["id"] == "full")
    return "full", list(default["scanners"])


def _run_one_scanner(key: str, policy: PolicyState) -> tuple[list[Finding], str | None]:
    """Run a single scanner by key and return (findings, error)."""
    err: str | None = None
    findings: list[Finding] = []
    fn: Callable[..., list[Finding]]
    kwargs: dict[str, Any]

    if key == "network_ports":
        fn, kwargs = scan_network_ports, {"host": policy.port_scan_host}
    elif key == "listeners":
        fn, kwargs = scan_listeners, {}
    elif key == "hardening":
        fn, kwargs = scan_hardening, {}
    elif key == "system_posture":
        fn, kwargs = scan_system_posture, {}
    elif key == "software_inventory":
        fn, kwargs = scan_software_inventory, {}
    elif key == "auth_audit":
        fn, kwargs = scan_auth_audit, {}
    elif key == "boot_kernel_audit":
        fn, kwargs = scan_boot_kernel_audit, {}
    elif key == "storage_audit":
        fn, kwargs = scan_storage_audit, {}
    elif key == "logging_audit":
        fn, kwargs = scan_logging_audit, {}
    else:
        return [], f"Unknown scanner key: {key}"

    try:
        batch = fn(**kwargs)
        findings = [_enrich_finding(x) for x in batch]
    except Exception:
        name = getattr(fn, "__name__", key)
        err = f"{name}: {traceback.format_exc()}"
    return findings, err


def _filter_policy(result: ScanResult, policy: PolicyState) -> ScanResult:
    """Filter findings based on policy (e.g., remove INFO severity)."""
    if policy.include_info_severity:
        return result
    kept = [f for f in result.findings if f.severity != Severity.INFO]
    by_sev = Counter(f.severity.value for f in kept)
    return result.model_copy(
        update={
            "findings": kept,
            "summary": ScanSummary(total=len(kept), by_severity=dict(by_sev)),
        }
    )


def run_scan(template_id: str, policy: PolicyState) -> ScanResult:
    """Run all scanners for the given template and return aggregated results."""
    tid, keys = _resolve_template(template_id)
    started = time.perf_counter()
    findings: list[Finding] = []
    errors: list[str] = []
    hostname = socket.gethostname()

    for key in keys:
        batch, err = _run_one_scanner(key, policy)
        findings.extend(batch)
        if err:
            errors.append(err)

    by_sev = Counter(f.severity.value for f in findings)
    elapsed_ms = (time.perf_counter() - started) * 1000

    result = ScanResult(
        findings=findings,
        summary=ScanSummary(total=len(findings), by_severity=dict(by_sev)),
        scan_duration_ms=round(elapsed_ms, 2),
        host=hostname,
        errors=errors,
        template_id=tid,
    )
    return _filter_policy(result, policy)


def findings_by_severity(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings by severity level (ordered: critical → info)."""
    order: list[Severity] = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]
    buckets: dict[str, list[Finding]] = {s.value: [] for s in order}
    for f in findings:
        buckets.setdefault(f.severity.value, []).append(f)
    return {k: buckets[k] for k in buckets if buckets[k]}
