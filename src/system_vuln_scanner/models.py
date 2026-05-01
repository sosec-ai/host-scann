from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    category: str
    remediation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    scanner: str = ""
    # Database primary key for updates
    db_id: int | None = None
    # Nessus-style presentation (not Tenable plugin data; local estimates only)
    plugin_id: int = 0
    plugin_family: str = ""
    cvss_base_estimate: float = 0.0
    # Detected CVE IDs in title/description
    cve_ids: list[str] = Field(default_factory=list)
    # Remediation tracking
    status: str = "open"  # open, fixed, ignored
    notes: str | None = None


class ScanSummary(BaseModel):
    total: int
    by_severity: dict[str, int]


class ScanResult(BaseModel):
    findings: list[Finding]
    summary: ScanSummary
    scan_duration_ms: float
    host: str
    errors: list[str] = Field(default_factory=list)
    scan_id: str | None = None
    template_id: str = "full"
    created_at: str | None = None


class ScanRequest(BaseModel):
    template: str = "full"
    persist: bool = True
