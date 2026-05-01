"""Tests for OSV client and software inventory scanner."""

import json
from unittest.mock import patch, MagicMock

import pytest

from system_vuln_scanner.osv.client import OsvError, parse_vuln, query_package
from system_vuln_scanner.scanners.software_inventory import (
    _get_dpkg_packages,
    _get_rpm_packages,
    _severity_from_cvss,
    scan_software_inventory,
)
from system_vuln_scanner.models import Severity


class TestOsvParseVuln:
    """Test OSV vulnerability parsing."""

    def test_parse_with_cve_aliases(self):
        vuln = {
            "id": "OSV-2021-1234",
            "summary": "Test vulnerability",
            "aliases": ["CVE-2021-34527", "CVE-2022-30190"],
        }
        result = parse_vuln(vuln)
        assert "CVE-2021-34527" in result["cve_ids"]
        assert "CVE-2022-30190" in result["cve_ids"]

    def test_parse_with_cvss_score(self):
        vuln = {
            "id": "OSV-2021-1234",
            "summary": "Critical vuln",
            "severity": [{"type": "CVSS_V3", "score": 9.8}],
        }
        result = parse_vuln(vuln)
        assert result["cvss_score"] == 9.8
        assert result["severity"] == "critical"

    def test_parse_no_cve_ids(self):
        vuln = {"id": "OSV-2021-1234", "summary": "No CVEs here"}
        result = parse_vuln(vuln)
        assert result["cve_ids"] == []

    def test_parse_uses_details_fallback(self):
        vuln = {"id": "OSV-2021-1234", "details": "Detailed description"}
        result = parse_vuln(vuln)
        assert result["summary"] == "Detailed description"


class TestSeverityFromCvss:
    """Test CVSS to Severity mapping."""

    def test_critical(self):
        assert _severity_from_cvss(9.8) == Severity.CRITICAL

    def test_high(self):
        assert _severity_from_cvss(7.5) == Severity.HIGH

    def test_medium(self):
        assert _severity_from_cvss(5.3) == Severity.MEDIUM

    def test_low(self):
        assert _severity_from_cvss(3.1) == Severity.LOW

    def test_info(self):
        assert _severity_from_cvss(0.0) == Severity.INFO


class TestDpkgPackages:
    """Test dpkg package detection."""

    @patch("subprocess.run")
    def test_get_dpkg_packages(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="curl|7.68.0-1ubuntu2.12|amd64\nwget|1.20.3-1ubuntu2|amd64\n",
        )
        pkgs = _get_dpkg_packages()
        assert len(pkgs) == 2
        assert pkgs[0]["name"] == "curl"
        assert pkgs[0]["version"] == "7.68.0-1ubuntu2.12"

    @patch("subprocess.run")
    def test_dpkg_not_available(self, mock_run):
        mock_run.side_effect = FileNotFoundError()
        pkgs = _get_dpkg_packages()
        assert pkgs == []


class TestRpmPackages:
    """Test rpm package detection."""

    @patch("subprocess.run")
    def test_get_rpm_packages(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="openssl|1.1.1k-7.el8|x86_64\nbash|4.4.20-4.el8|x86_64\n",
        )
        pkgs = _get_rpm_packages()
        assert len(pkgs) == 2
        assert pkgs[0]["name"] == "openssl"

    @patch("subprocess.run")
    def test_rpm_not_available(self, mock_run):
        mock_run.side_effect = FileNotFoundError()
        pkgs = _get_rpm_packages()
        assert pkgs == []


class TestScanSoftwareInventory:
    """Test software inventory scanner."""

    @patch("system_vuln_scanner.scanners.software_inventory._get_dpkg_packages")
    @patch("system_vuln_scanner.scanners.software_inventory.query_package")
    def test_scan_finds_vulnerabilities(self, mock_query, mock_get_pkgs):
        mock_get_pkgs.return_value = [
            {"name": "curl", "version": "7.68.0", "arch": "amd64"}
        ]
        mock_query.return_value = [
            {
                "id": "OSV-2021-1234",
                "summary": "curl vuln",
                "aliases": ["CVE-2021-34527"],
                "severity": [{"type": "CVSS_V3", "score": 8.8}],
            }
        ]

        findings = scan_software_inventory(limit=10)
        assert len(findings) > 0
        assert any("curl" in f.title for f in findings)
        assert any("CVE-2021-34527" in f.cve_ids for f in findings)

    @patch("system_vuln_scanner.scanners.software_inventory._get_dpkg_packages")
    @patch("system_vuln_scanner.scanners.software_inventory._get_rpm_packages")
    def test_no_package_manager(self, mock_rpm, mock_dpkg):
        mock_dpkg.return_value = []
        mock_rpm.return_value = []
        findings = scan_software_inventory()
        assert len(findings) == 1
        assert "no supported package manager" in findings[0].title.lower()
