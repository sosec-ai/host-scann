from __future__ import annotations

from pydantic import BaseModel, Field


class CvssVector(BaseModel):
    """Primary CVSS vector from NVD (prefers v3.1, then v3.0, then v2)."""

    version: str = ""
    base_score: float = 0.0
    base_severity: str = ""
    vector_string: str = ""


class CveDetail(BaseModel):
    cve_id: str
    description: str = ""
    published: str | None = None
    last_modified: str | None = None
    cvss: CvssVector | None = None
    references: list[str] = Field(default_factory=list)
    source: str = Field(default="NVD", description="Data provider tag")


class CveSearchHit(BaseModel):
    cve_id: str
    description: str = ""
    base_score: float | None = None
    severity: str | None = None
