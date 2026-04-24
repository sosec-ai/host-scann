"""Persist scan history and policy to disk (XDG-style data dir)."""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .models import ScanResult, ScanSummary


def _data_dir() -> Path:
    override = os.environ.get("HOSTSCAN_DATA_DIR")
    if override:
        d = Path(override).expanduser().resolve()
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            base = Path(xdg)
        else:
            base = Path.home() / ".local" / "share"
        d = base / "hostscan"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _index_path() -> Path:
    return _data_dir() / "index.json"


def _scan_path(scan_id: str) -> Path:
    return _data_dir() / "scans" / f"{scan_id}.json"


_lock = threading.Lock()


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


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _atomic_write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    tmp.replace(path)


def load_policy() -> PolicyState:
    raw = _read_json(_data_dir() / "policy.json", {})
    if isinstance(raw, dict) and raw:
        try:
            return PolicyState.model_validate(raw)
        except Exception:
            pass
    return PolicyState()


def save_policy(policy: PolicyState) -> PolicyState:
    with _lock:
        p = _data_dir() / "policy.json"
        _atomic_write(p, policy.model_dump_json(indent=2))
    return policy


def _load_index() -> list[ScanIndexEntry]:
    raw = _read_json(_index_path(), [])
    if not isinstance(raw, list):
        return []
    out: list[ScanIndexEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            out.append(ScanIndexEntry.model_validate(item))
        except Exception:
            continue
    return out


def _save_index(entries: list[ScanIndexEntry]) -> None:
    data = [e.model_dump(mode="json") for e in entries]
    _atomic_write(_index_path(), json.dumps(data, indent=2))


def list_scans() -> list[ScanIndexEntry]:
    with _lock:
        return list(_load_index())


def get_scan(scan_id: str) -> ScanResult | None:
    path = _scan_path(scan_id)
    raw = _read_json(path, None)
    if not isinstance(raw, dict):
        return None
    try:
        return ScanResult.model_validate(raw)
    except Exception:
        return None


def delete_scan(scan_id: str) -> bool:
    with _lock:
        idx = _load_index()
        new_idx = [e for e in idx if e.id != scan_id]
        if len(new_idx) == len(idx):
            return False
        _save_index(new_idx)
        try:
            _scan_path(scan_id).unlink(missing_ok=True)
        except OSError:
            pass
    return True


def save_scan_result(result: ScanResult, template_id: str, policy: PolicyState) -> ScanResult:
    """Append scan to history; trim to max_history. Returns result with scan_id set."""

    scan_id = str(uuid.uuid4())
    created = datetime.now(timezone.utc).isoformat()
    entry = ScanIndexEntry(
        id=scan_id,
        created_at=created,
        template_id=template_id,
        host=result.host,
        scan_duration_ms=result.scan_duration_ms,
        summary=result.summary,
    )
    payload = result.model_copy(
        update={
            "scan_id": scan_id,
            "template_id": template_id,
            "created_at": created,
        }
    )

    with _lock:
        idx = _load_index()
        idx.insert(0, entry)
        max_n = policy.max_history
        trimmed = idx[:max_n]
        _save_index(trimmed)
        (_data_dir() / "scans").mkdir(parents=True, exist_ok=True)
        _atomic_write(_scan_path(scan_id), payload.model_dump_json(indent=2))
        # delete orphaned files not in index
        keep = {e.id for e in trimmed}
        scans_dir = _data_dir() / "scans"
        if scans_dir.is_dir():
            for p in scans_dir.glob("*.json"):
                if p.stem not in keep:
                    try:
                        p.unlink()
                    except OSError:
                        pass

    return payload
