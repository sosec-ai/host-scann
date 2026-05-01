"""Tests for NVD client CVE extraction and parsing."""

from system_vuln_scanner.nvd.client import extract_cve_ids, _normalize_cve_id, CVE_ID_RE


class TestCveExtraction:
    """Test CVE ID extraction from text."""

    def test_extract_single_cve(self):
        text = "This is CVE-2021-34527 vulnerability"
        result = extract_cve_ids(text)
        assert result == ["CVE-2021-34527"]

    def test_extract_multiple_cves(self):
        text = "Vulnerabilities CVE-2021-34527 and CVE-2022-30190 found"
        result = extract_cve_ids(text)
        assert result == ["CVE-2021-34527", "CVE-2022-30190"]

    def test_extract_duplicate_cves(self):
        text = "CVE-2021-34527 and CVE-2021-34527 again"
        result = extract_cve_ids(text)
        assert result == ["CVE-2021-34527"]

    def test_extract_case_insensitive(self):
        text = "cve-2021-34527 and Cve-2022-30190"
        result = extract_cve_ids(text)
        assert result == ["CVE-2021-34527", "CVE-2022-30190"]

    def test_no_cve_in_text(self):
        text = "No vulnerability IDs here"
        result = extract_cve_ids(text)
        assert result == []

    def test_empty_text(self):
        result = extract_cve_ids("")
        assert result == []

    def test_none_text(self):
        result = extract_cve_ids(None)  # type: ignore
        assert result == []

    def test_cve_in_description(self):
        text = "The Print Spooler service CVE-2021-34527 is vulnerable"
        result = extract_cve_ids(text)
        assert "CVE-2021-34527" in result


class TestCveIdNormalization:
    """Test CVE ID format validation."""

    def test_valid_cve_id(self):
        assert _normalize_cve_id("CVE-2021-34527") == "CVE-2021-34527"

    def test_lowercase_cve_id(self):
        assert _normalize_cve_id("cve-2021-34527") == "CVE-2021-34527"

    def test_invalid_cve_id_raises(self):
        import pytest
        with pytest.raises(Exception):  # NvdError
            _normalize_cve_id("NOT-A-CVE")

    def test_cve_id_regex(self):
        assert CVE_ID_RE.match("CVE-2021-34527")
        assert CVE_ID_RE.match("CVE-2021-12345")
        assert not CVE_ID_RE.match("CVE-21-34527")
        assert not CVE_ID_RE.match("CVE-2021-123")
