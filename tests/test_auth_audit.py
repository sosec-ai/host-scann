from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from system_vuln_scanner.models import Severity
from system_vuln_scanner.scanners.auth_audit import scan_auth_audit


def test_check_uid_zero_vulnerable():
    passwd_content = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "evil:x:0:0:evil:/home/evil:/bin/bash\n"
        "user:x:1000:1000:user:/home/user:/bin/bash\n"
    )
    with patch("pathlib.Path.is_file", return_value=True):
        with patch("pathlib.Path.read_text", return_value=passwd_content):
            findings = scan_auth_audit()

    uid_zero_finding = next(
        (f for f in findings if f.id == "auth-multiple-uid-zero"), None
    )
    assert uid_zero_finding is not None
    assert uid_zero_finding.severity == Severity.CRITICAL
    assert "evil" in uid_zero_finding.evidence["accounts"]


def test_check_uid_zero_safe():
    passwd_content = (
        "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:user:/home/user:/bin/bash\n"
    )
    with patch("pathlib.Path.is_file", return_value=True):
        with patch("pathlib.Path.read_text", return_value=passwd_content):
            findings = scan_auth_audit()

    uid_zero_finding = next(
        (f for f in findings if f.id == "auth-multiple-uid-zero"), None
    )
    assert uid_zero_finding is None


def test_check_password_aging_vulnerable():
    login_defs = "PASS_MAX_DAYS   999\nPASS_MIN_LEN    4\n"
    # Mocking both /etc/passwd and /etc/login.defs
    # UID zero check will run first, so we mock it to be safe
    with patch("pathlib.Path.is_file", side_effect=lambda: True):
        with patch(
            "pathlib.Path.read_text",
            side_effect=[
                "root:x:0:0:root:/root:/bin/bash\n",  # /etc/passwd
                login_defs,  # /etc/login.defs
                login_defs,  # /etc/login.defs (for umask check, no UMASK found)
                "",  # /etc/profile (for umask check)
            ],
        ):
            findings = scan_auth_audit()

    max_days_finding = next(
        (f for f in findings if f.id == "auth-password-max-days"), None
    )
    min_len_finding = next(
        (f for f in findings if f.id == "auth-password-min-len"), None
    )

    assert max_days_finding is not None
    assert max_days_finding.severity == Severity.MEDIUM
    assert min_len_finding is not None
    assert min_len_finding.severity == Severity.MEDIUM


def test_check_umask_vulnerable():
    # Mock /etc/passwd (root only), /etc/login.defs (standard), /etc/login.defs (for umask check)
    with patch("pathlib.Path.is_file", side_effect=lambda: True):
        with patch(
            "pathlib.Path.read_text",
            side_effect=[
                "root:x:0:0:root:/root:/bin/bash\n",  # /etc/passwd
                "PASS_MAX_DAYS 90\nPASS_MIN_LEN 8\nUMASK 022",  # /etc/login.defs
                "PASS_MAX_DAYS 90\nPASS_MIN_LEN 8\nUMASK 022",  # /etc/login.defs (second call in umask check)
            ],
        ):
            findings = scan_auth_audit()

    umask_finding = next((f for f in findings if f.id == "auth-loose-umask"), None)
    assert umask_finding is not None
    assert umask_finding.severity == Severity.LOW
