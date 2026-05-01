from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from system_vuln_scanner.models import Severity
from system_vuln_scanner.scanners.storage_audit import scan_storage_audit


def test_check_mount_hardening_vulnerable():
    # Mock /proc/mounts with insecure options
    mounts_content = (
        "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /tmp tmpfs rw,relatime 0 0\n"  # Missing noexec, nosuid, nodev
        "/dev/sda1 / ext4 rw,relatime 0 0\n"
    )
    with patch("pathlib.Path.is_file", return_value=True):
        with patch("pathlib.Path.read_text", return_value=mounts_content):
            findings = scan_storage_audit()

    tmp_finding = next((f for f in findings if f.id == "storage-mount-flags-tmp"), None)
    assert tmp_finding is not None
    assert "noexec" in tmp_finding.evidence["missing_flags"]
    assert tmp_finding.severity == Severity.MEDIUM


def test_check_mount_hardening_safe():
    # Mock /proc/mounts with secure options
    mounts_content = (
        "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /var/tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n"
        "/dev/sda2 /home ext4 rw,nosuid,nodev,relatime 0 0\n"
    )
    with patch("pathlib.Path.is_file", return_value=True):
        with patch("pathlib.Path.read_text", return_value=mounts_content):
            findings = scan_storage_audit()

    # Should only find findings for missing partitions if any targets weren't in the mock
    # But here all targets are in the mock
    tmp_finding = next((f for f in findings if f.id == "storage-mount-flags-tmp"), None)
    assert tmp_finding is None


def test_check_not_separate_partition():
    # Mock /proc/mounts where /tmp is NOT a separate partition (just part of /)
    mounts_content = "/dev/sda1 / ext4 rw,relatime 0 0\n"
    with patch("pathlib.Path.is_file", return_value=True):
        with patch("pathlib.Path.read_text", return_value=mounts_content):
            findings = scan_storage_audit()

    tmp_finding = next(
        (f for f in findings if f.id == "storage-not-separate-tmp"), None
    )
    assert tmp_finding is not None
    assert tmp_finding.severity == Severity.LOW
