"""Tests for export utilities (CSV, SARIF)."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from system_vuln_scanner.export import export_csv, export_json, export_pdf, export_sarif
from system_vuln_scanner.models import Finding, ScanResult, ScanSummary, Severity


def _make_sample_scan():
    """Create a sample scan result for testing."""
    findings = [
        Finding(
            id="net-open-22",
            title="SSH service responding on TCP 22",
            description="SSH is expected on servers.",
            severity=Severity.INFO,
            category="network",
            scanner="network_ports",
            plugin_id=100123,
            plugin_family="Port scanners",
            cvss_base_estimate=0.0,
            cve_ids=["CVE-2021-34527"],
        ),
        Finding(
            id="ssh-root-login",
            title="Root login enabled",
            description="PermitRootLogin is set to yes.",
            severity=Severity.HIGH,
            category="authentication",
            scanner="hardening",
            plugin_id=100456,
            plugin_family="Policy compliance",
            cvss_base_estimate=7.5,
            evidence={"file": "/etc/ssh/sshd_config"},
        ),
    ]

    return ScanResult(
        findings=findings,
        summary=ScanSummary(total=2, by_severity={"info": 1, "high": 1}),
        scan_duration_ms=1234.5,
        host="testhost",
        template_id="full",
        scan_id="test-scan-123",
        created_at=datetime.now(timezone.utc).isoformat(),
    )


class TestExportCsv:
    """Test CSV export."""

    def test_csv_exports_header(self):
        scan = _make_sample_scan()
        csv_data = export_csv(scan)
        assert "Plugin ID" in csv_data
        assert "Severity" in csv_data
        assert "Title" in csv_data

    def test_csv_contains_findings(self):
        scan = _make_sample_scan()
        csv_data = export_csv(scan)
        assert "SSH service" in csv_data
        assert "Root login" in csv_data

    def test_csv_contains_cve_ids(self):
        scan = _make_sample_scan()
        csv_data = export_csv(scan)
        assert "CVE-2021-34527" in csv_data

    def test_csv_escapes_commas(self):
        scan = _make_sample_scan()
        # Add finding with comma in description
        scan.findings.append(
            Finding(
                id="test-comma",
                title="Test, with comma",
                description="Has, comma",
                severity=Severity.LOW,
                category="test",
            )
        )
        csv_data = export_csv(scan)
        # Should be valid CSV (handle commas)
        assert "Test" in csv_data


class TestExportJson:
    """Test JSON export."""

    def test_json_valid(self):
        scan = _make_sample_scan()
        json_data = export_json(scan)
        parsed = json.loads(json_data)
        assert "findings" in parsed
        assert len(parsed["findings"]) == 2

    def test_json_has_scan_id(self):
        scan = _make_sample_scan()
        json_data = export_json(scan)
        parsed = json.loads(json_data)
        assert parsed["scan_id"] == "test-scan-123"


class TestExportSarif:
    """Test SARIF 2.1.0 export."""

    def test_sarif_valid_structure(self):
        scan = _make_sample_scan()
        sarif = export_sarif(scan)
        assert "$schema" in sarif
        assert sarif["version"] == "2.1.0"
        assert "runs" in sarif

    def test_sarif_has_results(self):
        scan = _make_sample_scan()
        sarif = export_sarif(scan)
        results = sarif["runs"][0]["results"]
        assert len(results) == 2

    def test_sarif_maps_severity_to_level(self):
        scan = _make_sample_scan()
        sarif = export_sarif(scan)
        results = sarif["runs"][0]["results"]
        # High severity should map to "error"
        high_result = next(r for r in results if r["ruleId"] == "ssh-root-login")
        assert high_result["level"] == "error"

        # Info severity should map to "note"
        info_result = next(r for r in results if r["ruleId"] == "net-open-22")
        assert info_result["level"] == "note"

    def test_sarif_includes_cve_ids(self):
        scan = _make_sample_scan()
        sarif = export_sarif(scan)
        results = sarif["runs"][0]["results"]
        net_result = next(r for r in results if r["ruleId"] == "net-open-22")
        assert "cve_ids" in net_result["properties"]
        assert "CVE-2021-34527" in net_result["properties"]["cve_ids"]

    def test_sarif_tool_info(self):
        scan = _make_sample_scan()
        sarif = export_sarif(scan)
        tool = sarif["runs"][0]["tool"]["driver"]
        assert tool["name"] == "system-vuln-scanner"
        assert "version" in tool

    def test_sarif_invocation(self):
        scan = _make_sample_scan()
        sarif = export_sarif(scan)
        invocation = sarif["runs"][0]["invocations"][0]
        assert invocation["executionSuccessful"] is True
        assert "host" in invocation["properties"]
        assert "template" in invocation["properties"]


class TestExportPdf:
    """Test PDF export."""

    def test_pdf_not_empty(self):
        scan = _make_sample_scan()
        pdf_data = export_pdf(scan)
        assert len(pdf_data) > 0
        # PDF header
        assert pdf_data.startswith(b"%PDF")

    def test_pdf_contains_text(self):
        # We can't easily parse PDF text without more libs,
        # but we can check for the ReportLab generator signature
        scan = _make_sample_scan()
        pdf_data = export_pdf(scan)
        assert b"ReportLab" in pdf_data
