import pytest

from system_vuln_scanner.drift import compare_scans
from system_vuln_scanner.models import Finding, Severity


def test_drift_detection():
    # Setup baseline and current scans
    f1 = Finding(
        id="f1",
        title="Issue 1",
        description="Desc",
        severity=Severity.MEDIUM,
        category="cat",
    )
    f2 = Finding(
        id="f2",
        title="Issue 2",
        description="Desc",
        severity=Severity.HIGH,
        category="cat",
    )
    f2_changed = Finding(
        id="f2",
        title="Issue 2",
        description="Desc",
        severity=Severity.CRITICAL,
        category="cat",
    )
    f3 = Finding(
        id="f3",
        title="Issue 3",
        description="Desc",
        severity=Severity.LOW,
        category="cat",
    )

    baseline = [f1, f2]
    current = [f1, f2_changed, f3]

    drift = compare_scans(baseline, current)

    # Expected:
    # f1: unchanged
    # f2: changed
    # f3: new

    new_findings = [d for d in drift if d["type"] == "new"]
    changed_findings = [d for d in drift if d["type"] == "changed"]

    assert len(new_findings) == 1
    assert new_findings[0]["finding"].id == "f3"

    assert len(changed_findings) == 1
    assert changed_findings[0]["current"].severity == Severity.CRITICAL
