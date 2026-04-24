"""Web UI and API for local vulnerability assessment."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import uvicorn
from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from .catalog import PLUGIN_FAMILIES, TEMPLATE_DEFINITIONS, list_template_ids
from .engine import run_scan
from .models import ScanRequest, ScanResult
from .nvd import NvdClient, NvdError
from .nvd.models import CveDetail, CveSearchHit
from .storage import (
    PolicyState,
    ScanIndexEntry,
    delete_scan,
    get_scan,
    list_scans,
    load_policy,
    save_policy,
    save_scan_result,
)

app = FastAPI(title="HostScan Console", version="0.2.0")

_nvd = NvdClient()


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
    """NVD connectivity hints (API key presence only — never expose the key)."""
    has_key = bool((os.environ.get("NVD_API_KEY") or "").strip())
    return {
        "has_api_key": has_key,
        "source": "https://nvd.nist.gov/",
        "note": (
            "Uses the public NVD API 2.0. Set NVD_API_KEY for higher rate limits (see NVD documentation)."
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
def api_scan(body: Annotated[ScanRequest | None, Body()] = None) -> ScanResult:
    req = body or ScanRequest()
    policy = _normalize_policy(load_policy())
    tid = req.template if req.template in list_template_ids() else policy.default_template
    result = run_scan(tid, policy)
    if req.persist:
        return save_scan_result(result, tid, policy)
    return result


def run_cli() -> None:
    from system_vuln_scanner.__main__ import main as serve

    serve()

