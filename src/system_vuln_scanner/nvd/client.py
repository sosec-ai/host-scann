"""NVD REST API 2.0 client (urllib, rate-limited)."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .models import CveDetail, CveSearchHit, CvssVector

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Public: 5 requests / 30s without API key. With key: 50 / 30s (see NVD documentation).
_MIN_INTERVAL_NO_KEY = 6.5
_MIN_INTERVAL_WITH_KEY = 0.65

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CVE_EXTRACT_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class NvdError(Exception):
    """NVD request or parse failure."""


def _normalize_cve_id(raw: str) -> str:
    s = raw.strip().upper()
    if not CVE_ID_RE.match(s):
        raise NvdError("Invalid CVE ID format (expected CVE-YYYY-NNNN+).")
    return s


def extract_cve_ids(text: str) -> list[str]:
    """Extract unique CVE IDs from text content."""
    if not text:
        return []
    found = CVE_EXTRACT_RE.findall(text)
    # Normalize to uppercase and deduplicate while preserving order
    seen: set[str] = set()
    result: list[str] = []
    for cve in found:
        normalized = cve.upper()
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def _pick_primary_cvss(metrics: dict[str, Any] | None) -> CvssVector | None:
    if not metrics:
        return None

    for key in ("cvssMetricV31", "cvssMetricV30"):
        block = metrics.get(key)
        if not block:
            continue
        primary = next((m for m in block if m.get("type") == "Primary"), block[0])
        data = primary.get("cvssData") or {}
        ver = str(data.get("version") or ("3.1" if "31" in key else "3.0"))
        score = data.get("baseScore")
        if score is None:
            continue
        return CvssVector(
            version=ver,
            base_score=float(score),
            base_severity=str(data.get("baseSeverity") or ""),
            vector_string=str(data.get("vectorString") or ""),
        )

    block = metrics.get("cvssMetricV2")
    if block:
        primary = next((m for m in block if m.get("type") == "Primary"), block[0])
        data = primary.get("cvssData") or {}
        score = data.get("baseScore")
        if score is None:
            return None
        sev = primary.get("baseSeverity") or data.get("baseSeverity") or ""
        return CvssVector(
            version="2.0",
            base_score=float(score),
            base_severity=str(sev),
            vector_string=str(data.get("vectorString") or ""),
        )
    return None


def _english_description(cve_block: dict[str, Any]) -> str:
    for d in cve_block.get("descriptions") or []:
        if d.get("lang") == "en":
            return str(d.get("value") or "")
    if cve_block.get("descriptions"):
        return str(cve_block["descriptions"][0].get("value") or "")
    return ""


def _refs(cve_block: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for r in cve_block.get("references") or []:
        u = r.get("url")
        if u:
            out.append(str(u))
    return out


def _parse_vuln_item(item: dict[str, Any]) -> tuple[CveDetail, str]:
    cve = item.get("cve") or {}
    cid = str(cve.get("id") or "")
    metrics = cve.get("metrics")
    cvss = _pick_primary_cvss(metrics if isinstance(metrics, dict) else None)
    desc = _english_description(cve)
    pub = cve.get("published")
    mod = cve.get("lastModified")
    return (
        CveDetail(
            cve_id=cid,
            description=desc,
            published=str(pub) if pub else None,
            last_modified=str(mod) if mod else None,
            cvss=cvss,
            references=_refs(cve),
            source="NVD",
        ),
        desc,
    )


class NvdClient:
    """Thread-safe NVD API client with conservative rate limiting."""

    def __init__(self) -> None:
        self._api_key = (os.environ.get("NVD_API_KEY") or "").strip() or None
        self._lock = threading.Lock()
        self._last_request = 0.0
        self._min_interval = _MIN_INTERVAL_WITH_KEY if self._api_key else _MIN_INTERVAL_NO_KEY

    def _throttle(self) -> None:
        with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    def _get_json(self, query: str) -> dict[str, Any]:
        url = f"{NVD_BASE}?{query}"
        headers = {
            "Accept": "application/json",
            "User-Agent": "HostScan-Console/0.2 (local scanner; +https://nvd.nist.gov/developers/)",
        }
        if self._api_key:
            headers["apiKey"] = self._api_key
        req = urllib.request.Request(url, headers=headers, method="GET")
        self._throttle()
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            raise NvdError(f"NVD HTTP {e.code}: {e.reason}") from e
        except urllib.error.URLError as e:
            raise NvdError(f"NVD network error: {e.reason}") from e
        try:
            data = json.loads(body)
        except json.JSONDecodeError as e:
            raise NvdError("Invalid JSON from NVD") from e
        if not isinstance(data, dict):
            raise NvdError("Unexpected NVD response shape")
        return data

    def get_cve(self, cve_id: str) -> CveDetail | None:
        cid = _normalize_cve_id(cve_id)
        q = urllib.parse.urlencode({"cveId": cid})
        data = self._get_json(q)
        vulns = data.get("vulnerabilities")
        if not vulns:
            return None
        item = vulns[0]
        detail, _ = _parse_vuln_item(item)
        return detail

    def search_keyword(self, keyword: str, *, limit: int = 20) -> list[CveSearchHit]:
        kw = keyword.strip()
        if len(kw) < 2:
            raise NvdError("Keyword must be at least 2 characters.")
        limit = max(1, min(50, limit))
        q = urllib.parse.urlencode(
            {
                "keywordSearch": kw,
                "resultsPerPage": limit,
            }
        )
        data = self._get_json(q)
        vulns = data.get("vulnerabilities") or []
        hits: list[CveSearchHit] = []
        for item in vulns:
            detail, desc = _parse_vuln_item(item)
            cvss = detail.cvss
            hits.append(
                CveSearchHit(
                    cve_id=detail.cve_id,
                    description=desc[:400] + ("…" if len(desc) > 400 else ""),
                    base_score=cvss.base_score if cvss else None,
                    severity=cvss.base_severity if cvss else None,
                )
            )
        return hits
