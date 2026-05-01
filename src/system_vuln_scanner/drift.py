"""Logic for detecting configuration drift between scans."""

from system_vuln_scanner.models import Finding, Severity


def compare_scans(baseline: list[Finding], current: list[Finding]) -> list[dict]:
    """Compare two lists of findings to detect drift."""
    baseline_map = {f.id: f for f in baseline}
    current_map = {f.id: f for f in current}

    drift = []

    # 1. New findings (not in baseline)
    for f_id, f in current_map.items():
        if f_id not in baseline_map:
            drift.append({"type": "new", "finding": f})

    # 2. Resolved findings (in baseline but not current)
    for f_id, f in baseline_map.items():
        if f_id not in current_map:
            drift.append({"type": "resolved", "finding": f})

    # 3. Changed findings (same ID, different severity or evidence)
    for f_id, f in current_map.items():
        if f_id in baseline_map:
            b = baseline_map[f_id]
            if f.severity != b.severity or f.evidence != b.evidence:
                drift.append({"type": "changed", "baseline": b, "current": f})

    return drift
