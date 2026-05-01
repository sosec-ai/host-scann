from unittest.mock import MagicMock, patch

import pytest

from system_vuln_scanner.models import Severity
from system_vuln_scanner.scanners.logging_audit import scan_logging_audit


def test_check_logging_services_vulnerable():
    # Mock systemctl to show both rsyslog and journald as inactive
    with patch("shutil.which", return_value="/usr/bin/systemctl"):
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="inactive", returncode=0)
            findings = scan_logging_audit()

    logging_finding = next(
        (f for f in findings if f.id == "logging-no-active-daemon"), None
    )
    assert logging_finding is not None
    assert logging_finding.severity == Severity.HIGH


def test_check_rsyslog_only_inactive():
    # Mock journald as active, rsyslog as inactive
    def side_effect(cmd, **kwargs):
        if "rsyslog" in cmd:
            return MagicMock(stdout="inactive", returncode=0)
        if "systemd-journald" in cmd:
            return MagicMock(stdout="active", returncode=0)
        if "auditd" in cmd:
            return MagicMock(stdout="active", returncode=0)
        return MagicMock(stdout="", returncode=0)

    with patch("shutil.which", return_value=True):
        with patch("subprocess.run", side_effect=side_effect):
            findings = scan_logging_audit()

    rsyslog_finding = next(
        (f for f in findings if f.id == "logging-rsyslog-inactive"), None
    )
    assert rsyslog_finding is not None
    assert rsyslog_finding.severity == Severity.LOW


def test_check_auditd_no_rules():
    # Mock auditd as active but auditctl -l returns "No rules"
    def side_effect(cmd, **kwargs):
        if "auditd" in cmd:
            return MagicMock(stdout="active", returncode=0)
        if "auditctl" in cmd and "-l" in cmd:
            return MagicMock(stdout="No rules", returncode=0)
        if "is-active" in cmd:
            return MagicMock(stdout="active", returncode=0)
        return MagicMock(stdout="", returncode=0)

    with patch("shutil.which", return_value=True):
        with patch("subprocess.run", side_effect=side_effect):
            findings = scan_logging_audit()

    audit_rules_finding = next(
        (f for f in findings if f.id == "logging-auditd-no-rules"), None
    )
    assert audit_rules_finding is not None
    assert audit_rules_finding.severity == Severity.MEDIUM


def test_check_auditd_inactive():
    # Mock auditd as inactive
    def side_effect(cmd, **kwargs):
        if "auditd" in cmd:
            return MagicMock(stdout="inactive", returncode=0)
        if "is-active" in cmd:
            return MagicMock(stdout="active", returncode=0)
        return MagicMock(stdout="", returncode=0)

    with patch("shutil.which", return_value=True):
        with patch("subprocess.run", side_effect=side_effect):
            findings = scan_logging_audit()

    auditd_finding = next(
        (f for f in findings if f.id == "logging-auditd-inactive"), None
    )
    assert auditd_finding is not None
    assert auditd_finding.severity == Severity.MEDIUM
