"""Web UI and API for local vulnerability assessment."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Annotated

import uvicorn
from fastapi import BackgroundTasks, Body, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, Response

from .ai_helper import get_ai_remediation
from .catalog import PLUGIN_FAMILIES, TEMPLATE_DEFINITIONS, list_template_ids
from .drift import compare_scans
from .engine import run_scan
from .export import export_csv, export_json, export_pdf, export_sarif
from .models import Finding, ScanRequest, ScanResult, ScanSummary
from .nvd import NvdClient, NvdError
from .nvd.models import CveDetail, CveSearchHit
from .storage import (
    FindingRecord,
    PolicyState,
    ScanIndexEntry,
    SessionLocal,
    create_pending_scan,
    delete_scan,
    finalize_scan,
    get_baseline_scan,
    get_scan,
    list_scans,
    load_policy,
    save_policy,
    set_scan_baseline,
    update_finding_status,
)

app = FastAPI(title="HostScan Console", version="0.3.0")

_nvd = NvdClient()


@app.post("/api/findings/{finding_id}/ai-remediation")
def api_ai_remediation(finding_id: int):
    """Get AI-powered remediation advice."""
    with SessionLocal() as session:
        f = session.get(FindingRecord, finding_id)
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")

        advice = get_ai_remediation(f.title, f.description, f.evidence)
        return {"advice": advice}


@app.post("/api/scans/{scan_id}/baseline")
def api_set_baseline(scan_id: str):
    """Mark a scan as the baseline for drift detection."""
    if not set_scan_baseline(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"ok": True}


@app.get("/api/scans/{scan_id}/drift")
def api_get_drift(scan_id: str):
    """Compare scan with the current baseline."""
    current = get_scan(scan_id)
    if not current:
        raise HTTPException(status_code=404, detail="Scan not found")

    baseline_scan = get_baseline_scan()
    if not baseline_scan:
        return {"drift": [], "message": "No baseline scan set."}

    return {"drift": compare_scans(baseline_scan.findings, current.findings)}


def _normalize_policy(p: PolicyState) -> PolicyState:
    tid = p.default_template if p.default_template in list_template_ids() else "full"
    host = p.port_scan_host.strip() or "127.0.0.1"
    return p.model_copy(update={"default_template": tid, "port_scan_host": host})


def _dashboard_html() -> str:
    path = Path(__file__).resolve().parent / "templates" / "dashboard.html"
    return path.read_text(encoding="utf-8")


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return _dashboard_html()


@app.get("/api/templates")
def api_templates() -> list[dict]:
    return TEMPLATE_DEFINITIONS


@app.get("/api/families")
def api_families() -> list[dict]:
    return PLUGIN_FAMILIES


@app.get("/api/nvd/status")
def api_nvd_status() -> dict[str, str | bool]:
    """NVD connectivity hints (API key presence only)."""
    has_key = bool((os.environ.get("NVD_API_KEY") or "").strip())
    return {
        "has_api_key": has_key,
        "source": "https://nvd.nist.gov/",
        "note": (
            "Uses the public NVD API 2.0. Set NVD_API_KEY for higher rate limits."
            if not has_key
            else "NVD_API_KEY detected — higher rate limits apply."
        ),
    }


@app.get("/api/nvd/cve/{cve_id}", response_model=CveDetail)
def api_nvd_cve(cve_id: str) -> CveDetail:
    try:
        detail = _nvd.get_cve(cve_id)
    except NvdError as e:
        raise HTTPException(status_code=502, detail=str(e)) from e
    if detail is None:
        raise HTTPException(status_code=404, detail="CVE not found in NVD.")
    return detail


@app.get("/api/nvd/search", response_model=list[CveSearchHit])
def api_nvd_search(
    q: str = Query(..., min_length=2, description="NVD keyword search"),
    limit: int = Query(20, ge=1, le=50),
) -> list[CveSearchHit]:
    try:
        return _nvd.search_keyword(q, limit=limit)
    except NvdError as e:
        raise HTTPException(status_code=502, detail=str(e)) from e


@app.post("/api/nvd/enrich")
def api_nvd_enrich(findings: list[Finding]) -> dict[str, CveDetail | None]:
    """Batch-enrich findings with NVD CVE data."""
    result: dict[str, CveDetail | None] = {}
    cve_ids: list[str] = []

    for f in findings:
        if f.cve_ids:
            cve_ids.extend(f.cve_ids)

    seen: set[str] = set()
    unique_cves = []
    for c in cve_ids:
        if c not in seen:
            seen.add(c)
            unique_cves.append(c)

    for cve_id in unique_cves:
        try:
            detail = _nvd.get_cve(cve_id)
            result[cve_id] = detail
        except NvdError:
            result[cve_id] = None

    return result


@app.get("/api/policy", response_model=PolicyState)
def api_get_policy() -> PolicyState:
    return _normalize_policy(load_policy())


@app.put("/api/policy", response_model=PolicyState)
def api_put_policy(policy: PolicyState) -> PolicyState:
    return save_policy(_normalize_policy(policy))


@app.get("/api/scans", response_model=list[ScanIndexEntry])
def api_list_scans() -> list[ScanIndexEntry]:
    return list_scans()


@app.get("/api/scans/{scan_id}", response_model=ScanResult)
def api_get_scan(scan_id: str) -> ScanResult:
    r = get_scan(scan_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return r


@app.delete("/api/scans/{scan_id}")
def api_delete_scan(scan_id: str) -> dict[str, bool]:
    if not delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"ok": True}


@app.post("/api/scan", response_model=ScanResult)
def api_scan(
    body: Annotated[ScanRequest | None, Body()] = None,
    background_tasks: BackgroundTasks = BackgroundTasks(),
) -> ScanResult:
    req = body or ScanRequest()
    policy = _normalize_policy(load_policy())
    tid = (
        req.template if req.template in list_template_ids() else policy.default_template
    )

    if not req.persist:
        return run_scan(tid, policy)

    scan_id = create_pending_scan(tid, socket.gethostname())

    def _run_async(s_id: str, t_id: str, pol: PolicyState):
        result = run_scan(t_id, pol)
        finalize_scan(s_id, result)

    background_tasks.add_task(_run_async, scan_id, tid, policy)

    return ScanResult(
        findings=[],
        summary=ScanSummary(total=0, by_severity={}),
        scan_duration_ms=0.0,
        host=socket.gethostname(),
        scan_id=scan_id,
        template_id=tid,
    )


@app.get("/api/scans/{scan_id}/export")
def api_export_scan(scan_id: str, format: str = "json"):
    """Export scan results in specified format."""
    r = get_scan(scan_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    fmt = format.lower()
    if fmt == "csv":
        return Response(
            content=export_csv(r),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.csv"},
        )
    elif fmt == "sarif":
        return Response(
            content=json.dumps(export_sarif(r), indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=scan-{scan_id}.sarif.json"
            },
        )
    elif fmt == "pdf":
        return Response(
            content=export_pdf(r),
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.pdf"},
        )
    else:
        return Response(
            content=export_json(r),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=scan-{scan_id}.json"
            },
        )


def run_cli() -> None:
    from .__main__ import main

    main()
