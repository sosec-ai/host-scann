"""Tests for scan engine orchestration and enrichment."""

import pytest

from system_vuln_scanner.engine import (
    _cvss_estimate,
    _enrich_finding,
    _resolve_template,
    findings_by_severity,
)
from system_vuln_scanner.models import Finding, Severity


class TestCvssEstimate:
    """Test CVSS estimation from severity."""

    def test_critical_severity(self):
        assert _cvss_estimate(Severity.CRITICAL) == 9.8

    def test_high_severity(self):
        assert _cvss_estimate(Severity.HIGH) == 7.5

    def test_medium_severity(self):
        assert _cvss_estimate(Severity.MEDIUM) == 5.3

    def test_low_severity(self):
        assert _cvss_estimate(Severity.LOW) == 3.1

    def test_info_severity(self):
        assert _cvss_estimate(Severity.INFO) == 0.0


class TestEnrichFinding:
    """Test finding enrichment with CVE extraction."""

    def test_enrich_adds_plugin_id(self):
        f = Finding(
            id="test-1",
            title="Test finding",
            description="A test",
            severity=Severity.HIGH,
            category="test",
        )
        enriched = _enrich_finding(f)
        assert enriched.plugin_id > 0

    def test_enrich_adds_plugin_family(self):
        f = Finding(
            id="test-1",
            title="Test finding",
            description="A test",
            severity=Severity.HIGH,
            category="test",
            scanner="network_ports",
        )
        enriched = _enrich_finding(f)
        assert enriched.plugin_family == "Port scanners"

    def test_enrich_extracts_cve_ids(self):
        f = Finding(
            id="test-cve",
            title="CVE-2021-34527 Print Spooler vulnerability",
            description="Exploit for CVE-2022-30190",
            severity=Severity.CRITICAL,
            category="vuln",
        )
        enriched = _enrich_finding(f)
        assert "CVE-2021-34527" in enriched.cve_ids
        assert "CVE-2022-30190" in enriched.cve_ids

    def test_enrich_no_cve_ids(self):
        f = Finding(
            id="test-no-cve",
            title="No CVE here",
            description="Just a normal finding",
            severity=Severity.LOW,
            category="test",
        )
        enriched = _enrich_finding(f)
        assert enriched.cve_ids == []

    def test_enrich_cvss_estimate(self):
        f = Finding(
            id="test-cvss",
            title="Test",
            description="Test",
            severity=Severity.CRITICAL,
            category="test",
        )
        enriched = _enrich_finding(f)
        assert enriched.cvss_base_estimate == 9.8


class TestResolveTemplate:
    """Test template resolution."""

    def test_resolve_valid_template(self):
        tid, scanners = _resolve_template("quick")
        assert tid == "quick"
        assert "network_ports" in scanners

    def test_resolve_full_template(self):
        tid, scanners = _resolve_template("full")
        assert tid == "full"
        assert len(scanners) == 9  # includes logging_audit

    def test_resolve_invalid_falls_back_to_full(self):
        tid, scanners = _resolve_template("nonexistent")
        assert tid == "full"


class TestFindingsBySeverity:
    """Test grouping findings by severity."""

    def test_group_findings(self):
        findings = [
            Finding(
                id="1",
                title="Critical",
                description="Critical vuln",
                severity=Severity.CRITICAL,
                category="test",
            ),
            Finding(
                id="2",
                title="High",
                description="High vuln",
                severity=Severity.HIGH,
                category="test",
            ),
            Finding(
                id="3",
                title="Critical2",
                description="Critical vuln 2",
                severity=Severity.CRITICAL,
                category="test",
            ),
        ]
        grouped = findings_by_severity(findings)
        assert len(grouped["critical"]) == 2
        assert len(grouped["high"]) == 1

    def test_empty_findings(self):
        grouped = findings_by_severity([])
        assert all(len(v) == 0 for v in grouped.values())
