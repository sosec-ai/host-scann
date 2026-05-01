"""Storage and Mount point auditing (Lynis-style)."""

from __future__ import annotations

import os
from pathlib import Path

from system_vuln_scanner.models import Finding, Severity

_MOUNTS = Path("/proc/mounts")


def _get_mounts() -> list[dict[str, str]]:
    """Parse /proc/mounts into a list of dicts."""
    mounts = []
    if not _MOUNTS.is_file():
        return []
    try:
        content = _MOUNTS.read_text(encoding="utf-8", errors="replace")
        for line in content.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                mounts.append(
                    {
                        "device": parts[0],
                        "mount_point": parts[1],
                        "fs_type": parts[2],
                        "options": parts[3].split(","),
                    }
                )
    except OSError:
        pass
    return mounts


def _check_mount_hardening() -> list[Finding]:
    """Check for security flags on sensitive mount points."""
    findings: list[Finding] = []
    mounts = _get_mounts()

    # Sensitive paths and their desired/missing flags
    # (Path, description, recommended_flags)
    targets = [
        ("/tmp", "Temporary files directory", ["noexec", "nosuid", "nodev"]),
        ("/var/tmp", "Persistent temporary files", ["noexec", "nosuid", "nodev"]),
        ("/dev/shm", "Shared memory", ["noexec", "nosuid", "nodev"]),
        ("/home", "User home directories", ["nosuid", "nodev"]),
    ]

    found_points = {m["mount_point"]: m for m in mounts}

    for path, name, req_flags in targets:
        if path in found_points:
            m = found_points[path]
            opts = m["options"]
            missing = [f for f in req_flags if f not in opts]

            if missing:
                findings.append(
                    Finding(
                        id=f"storage-mount-flags-{path.strip('/')}",
                        title=f"Missing security flags on {path}",
                        description=f"{name} ({path}) is missing protective flags: {', '.join(missing)}.",
                        severity=Severity.MEDIUM,
                        category="storage",
                        remediation=f"Add {', '.join(missing)} to the mount options for {path} in /etc/fstab.",
                        evidence={
                            "mount_point": path,
                            "current_options": opts,
                            "missing_flags": missing,
                        },
                        scanner="storage_audit",
                    )
                )
        else:
            # Check if it's NOT a separate partition (Lynis often flags this)
            if path in ["/tmp", "/home"]:
                findings.append(
                    Finding(
                        id=f"storage-not-separate-{path.strip('/')}",
                        title=f"{path} is not a separate partition",
                        description=f"{path} is part of the root filesystem. A separate partition allows for stricter mount options and prevents disk exhaustion from affecting the whole system.",
                        severity=Severity.LOW,
                        category="storage",
                        remediation=f"Consider moving {path} to a separate partition or logical volume.",
                        evidence={
                            "mount_point": path,
                            "status": "Not found in /proc/mounts",
                        },
                        scanner="storage_audit",
                    )
                )

    return findings


def scan_storage_audit() -> list[Finding]:
    """Run all storage audit checks."""
    findings: list[Finding] = []
    findings.extend(_check_mount_hardening())
    return findings
