"""SQLAlchemy-based storage for scan history and policy."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import create_engine, delete, select
from sqlalchemy.orm import Session, sessionmaker

from .config import Config
from .db import Base, FindingRecord, PolicyRecord, ScanRecord
from .models import Finding, ScanResult, ScanSummary, Severity

# Database setup
engine = create_engine(f"sqlite:///{Config.get_db_path()}")

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    Base.metadata.create_all(bind=engine)
    # Ensure policy exists
    with SessionLocal() as session:
        if not session.execute(select(PolicyRecord)).first():
            session.add(PolicyRecord(id=1))
            session.commit()


# Run init on import
init_db()


class PolicyState(BaseModel):
    """User-tunable scan behavior."""

    port_scan_host: str = "127.0.0.1"
    include_info_severity: bool = True
    max_history: int = Field(default=50, ge=1, le=500)
    default_template: str = "full"


class ScanIndexEntry(BaseModel):
    id: str
    created_at: str
    template_id: str
    host: str
    scan_duration_ms: float
    summary: ScanSummary


def load_policy() -> PolicyState:
    with SessionLocal() as session:
        p = session.get(PolicyRecord, 1)
        if p:
            return PolicyState(
                port_scan_host=p.port_scan_host,
                include_info_severity=p.include_info_severity,
                max_history=p.max_history,
                default_template=p.default_template,
            )
    return PolicyState()


def save_policy(policy: PolicyState) -> PolicyState:
    with SessionLocal() as session:
        p = session.get(PolicyRecord, 1)
        if not p:
            p = PolicyRecord(id=1)
            session.add(p)

        p.port_scan_host = policy.port_scan_host
        p.include_info_severity = policy.include_info_severity
        p.max_history = policy.max_history
        p.default_template = policy.default_template

        session.commit()
    return policy


def list_scans() -> list[ScanIndexEntry]:
    with SessionLocal() as session:
        stmt = select(ScanRecord).order_by(ScanRecord.created_at.desc())
        results = session.execute(stmt).scalars().all()
        return [
            ScanIndexEntry(
                id=r.id,
                created_at=r.created_at.isoformat(),
                template_id=r.template_id,
                host=r.host,
                scan_duration_ms=r.scan_duration_ms,
                summary=ScanSummary.model_validate(r.summary_data),
            )
            for r in results
        ]


def get_scan(scan_id: str) -> ScanResult | None:
    with SessionLocal() as session:
        r = session.get(ScanRecord, scan_id)
        if not r:
            return None

        findings = [
            Finding(
                id=f.finding_id,
                title=f.title,
                description=f.description,
                severity=Severity(f.severity),
                category=f.category,
                remediation=f.remediation,
                evidence=f.evidence,
                scanner=f.scanner,
                db_id=f.id,
                plugin_id=f.plugin_id,
                plugin_family=f.plugin_family,
                cvss_base_estimate=f.cvss_base_estimate,
                cve_ids=f.cve_ids,
                status=f.status,
                notes=f.notes,
            )
            for f in r.findings
        ]

        return ScanResult(
            findings=findings,
            summary=ScanSummary.model_validate(r.summary_data),
            scan_duration_ms=r.scan_duration_ms,
            host=r.host,
            errors=r.errors,
            scan_id=r.id,
            template_id=r.template_id,
            created_at=r.created_at.isoformat(),
        )


def set_scan_baseline(scan_id: str) -> bool:
    """Set a scan as the baseline (and unset others)."""
    with SessionLocal() as session:
        # Unset all other baselines
        session.query(ScanRecord).update({ScanRecord.is_baseline: False})

        # Set new baseline
        record = session.get(ScanRecord, scan_id)
        if not record:
            return False
        record.is_baseline = True
        session.commit()
        return True


def get_baseline_scan() -> ScanResult | None:
    """Get the scan flagged as the baseline."""
    with SessionLocal() as session:
        stmt = select(ScanRecord).where(ScanRecord.is_baseline == True)
        record = session.execute(stmt).scalars().first()
        if not record:
            return None
        return get_scan(record.id)


def create_pending_scan(template_id: str, host: str) -> str:
    """Create a 'running' scan record in the database."""
    scan_id = str(uuid.uuid4())
    record = ScanRecord(
        id=scan_id,
        template_id=template_id,
        host=host,
        status="running",
        summary_data={"total": 0, "by_severity": {}},
        scan_duration_ms=0.0,
    )
    with SessionLocal() as session:
        session.add(record)
        session.commit()
    return scan_id


def finalize_scan(scan_id: str, result: ScanResult):
    """Update a pending scan with final results and set status to 'completed'."""
    with SessionLocal() as session:
        record = session.get(ScanRecord, scan_id)
        if not record:
            return

        record.status = "completed"
        record.scan_duration_ms = result.scan_duration_ms
        record.summary_data = result.summary.model_dump()
        record.errors = result.errors

        # Add findings
        for f in result.findings:
            f_record = FindingRecord(
                scan_id=scan_id,
                finding_id=f.id,
                title=f.title,
                description=f.description,
                severity=f.severity.value,
                category=f.category,
                remediation=f.remediation,
                evidence=f.evidence,
                scanner=f.scanner,
                plugin_id=f.plugin_id,
                plugin_family=f.plugin_family,
                cvss_base_estimate=f.cvss_base_estimate,
                cve_ids=f.cve_ids,
                status=f.status,
                notes=f.notes,
            )
            session.add(f_record)

        session.commit()


def save_scan_result(
    result: ScanResult, template_id: str, policy: PolicyState
) -> ScanResult:
    """Synchronously save a scan result to the database."""
    scan_id = result.scan_id or str(uuid.uuid4())
    result.scan_id = scan_id

    with SessionLocal() as session:
        record = ScanRecord(
            id=scan_id,
            template_id=template_id,
            host=result.host,
            status="completed",
            scan_duration_ms=result.scan_duration_ms,
            summary_data=result.summary.model_dump(),
            errors=result.errors,
        )
        session.add(record)

        # Add findings
        for f in result.findings:
            f_record = FindingRecord(
                scan_id=scan_id,
                finding_id=f.id,
                title=f.title,
                description=f.description,
                severity=f.severity.value,
                category=f.category,
                remediation=f.remediation,
                evidence=f.evidence,
                scanner=f.scanner,
                plugin_id=f.plugin_id,
                plugin_family=f.plugin_family,
                cvss_base_estimate=f.cvss_base_estimate,
                cve_ids=f.cve_ids,
                status=f.status,
                notes=f.notes,
            )
            session.add(f_record)

        _trim_history(session, policy.max_history)
        session.commit()
    return result


def delete_scan(scan_id: str) -> bool:
    """Delete a scan and its associated findings."""
    with SessionLocal() as session:
        r = session.get(ScanRecord, scan_id)
        if not r:
            return False
        session.delete(r)
        session.commit()
        return True


def _trim_history(session: Session, max_n: int):
    """Keep only the most recent max_n scans."""
    stmt = select(ScanRecord.id).order_by(ScanRecord.created_at.desc()).offset(max_n)
    ids_to_delete = session.execute(stmt).scalars().all()
    if ids_to_delete:
        session.execute(delete(ScanRecord).where(ScanRecord.id.in_(ids_to_delete)))


def update_finding_status(
    finding_id_db: int, status: str, notes: str | None = None
) -> bool:
    """Update remediation status of a finding. finding_id_db is the primary key integer."""
    with SessionLocal() as session:
        f = session.get(FindingRecord, finding_id_db)
        if not f:
            return False
        f.status = status
        if notes is not None:
            f.notes = notes
        session.commit()
        return True
