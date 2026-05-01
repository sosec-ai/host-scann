"""Centralized configuration management."""

import os
import shutil
from pathlib import Path
from typing import Any


class Config:
    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
    HOSTSCAN_DATA_DIR = Path(
        os.environ.get(
            "HOSTSCAN_DATA_DIR", Path.home() / ".local" / "share" / "hostscan"
        )
    )
    DEFAULT_PORT = int(os.environ.get("HOSTSCAN_PORT", 8765))
    DEFAULT_HOST = os.environ.get("HOSTSCAN_HOST", "127.0.0.1")

    REQUIRED_TOOLS = ["ss", "ufw", "auditctl"]

    @classmethod
    def get_db_path(cls) -> Path:
        db_path = cls.HOSTSCAN_DATA_DIR / "hostscan.db"
        cls.HOSTSCAN_DATA_DIR.mkdir(parents=True, exist_ok=True)
        return db_path

    @classmethod
    def check_system(cls) -> dict[str, Any]:
        results = {
            "tools": {t: shutil.which(t) is not None for t in cls.REQUIRED_TOOLS},
            "ai_configured": cls.GEMINI_API_KEY is not None,
            "data_dir_writable": os.access(cls.HOSTSCAN_DATA_DIR, os.W_OK),
        }
        return results
