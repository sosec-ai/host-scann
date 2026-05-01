from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from system_vuln_scanner.models import Severity
from system_vuln_scanner.scanners.boot_kernel_audit import scan_boot_kernel_audit


def test_check_grub_permissions_vulnerable():
    # Mocking a world-readable grub.cfg (mode 0o644)
    with patch("pathlib.Path.exists", return_value=True):
        with patch("pathlib.Path.stat") as mock_stat:
            mock_stat.return_value.st_mode = 0o100644
            findings = scan_boot_kernel_audit()

    grub_finding = next((f for f in findings if f.id == "boot-grub-permissions"), None)
    assert grub_finding is not None
    assert grub_finding.severity == Severity.MEDIUM


def test_check_kernel_logging_vulnerable():
    # Mocking dmesg_restrict = 0
    # The scanner calls read_text internally
    with patch("pathlib.Path.exists", return_value=False):  # No grub
        with patch("pathlib.Path.read_text", side_effect=["0", "10", "1"]):
            findings = scan_boot_kernel_audit()

    dmesg_finding = next((f for f in findings if f.id == "kernel-dmesg-restrict"), None)
    assert dmesg_finding is not None
    assert dmesg_finding.severity == Severity.LOW


def test_check_kernel_resilience_vulnerable():
    # Mocking panic = 0 (no reboot) and panic_on_oops = 0
    with patch("pathlib.Path.exists", return_value=False):
        with patch("pathlib.Path.read_text", side_effect=["1", "0", "0"]):
            # Order of read_int calls: dmesg_restrict, panic, panic_on_oops
            findings = scan_boot_kernel_audit()

    panic_finding = next(
        (f for f in findings if f.id == "kernel-panic-no-reboot"), None
    )
    oops_finding = next(
        (f for f in findings if f.id == "kernel-panic-on-oops-disabled"), None
    )

    assert panic_finding is not None
    assert oops_finding is not None
