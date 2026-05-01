"""SQLAlchemy models and database setup."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    """Represents a single scan execution."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    template_id: Mapped[str] = mapped_column(String(50))
    host: Mapped[str] = mapped_column(String(255))
    scan_duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(
        String(20), default="completed"
    )  # running, completed, failed
    is_baseline: Mapped[bool] = mapped_column(Boolean, default=False)

    # Store summary as JSON for quick access
    summary_data: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=lambda: {"total": 0, "by_severity": {}}
    )

    errors: Mapped[list[str]] = mapped_column(JSON, default=list)

    findings: Mapped[list[FindingRecord]] = relationship(
        "FindingRecord", back_populates="scan", cascade="all, delete-orphan"
    )


class FindingRecord(Base):
    """Represents an individual finding within a scan."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"))

    finding_id: Mapped[str] = mapped_column(
        String(100)
    )  # The original string ID (e.g., net-open-22)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[Text] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20))
    category: Mapped[str] = mapped_column(String(50))
    remediation: Mapped[Text] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON)
    scanner: Mapped[str] = mapped_column(String(50))

    plugin_id: Mapped[int] = mapped_column(Integer)
    plugin_family: Mapped[str] = mapped_column(String(100))
    cvss_base_estimate: Mapped[float] = mapped_column(Float)
    cve_ids: Mapped[list[str]] = mapped_column(JSON)

    # Remediation tracking (New!)
    status: Mapped[str] = mapped_column(
        String(20), default="open"
    )  # open, fixed, ignored
    notes: Mapped[str] = mapped_column(Text, nullable=True)

    scan: Mapped[ScanRecord] = relationship("ScanRecord", back_populates="findings")


class PolicyRecord(Base):
    """Stores user policy settings."""

    __tablename__ = "policy"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    port_scan_host: Mapped[str] = mapped_column(String(255), default="127.0.0.1")
    include_info_severity: Mapped[bool] = mapped_column(Boolean, default=True)
    max_history: Mapped[int] = mapped_column(Integer, default=50)
    default_template: Mapped[str] = mapped_column(String(50), default="full")
