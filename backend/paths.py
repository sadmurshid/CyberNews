"""Resolve where config, data and web assets live.

Works both when run from source and when frozen with PyInstaller.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _frozen() -> bool:
    return getattr(sys, "frozen", False)


# Directory that holds the `backend/`, `web/`, `config/` folders.
if _frozen():
    # PyInstaller: bundled read-only assets live in sys._MEIPASS
    APP_ROOT = Path(sys._MEIPASS)  # type: ignore[attr-defined]
else:
    APP_ROOT = Path(__file__).resolve().parent.parent

WEB_DIR = APP_ROOT / "web"

# Writable locations. When frozen we must NOT write inside the bundle.
if _frozen():
    DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CyberNews"
    CONFIG_DIR = DATA_DIR / "config"
else:
    DATA_DIR = APP_ROOT / "data"
    CONFIG_DIR = APP_ROOT / "config"

CONFIG_PATH = CONFIG_DIR / "config.yaml"
DB_PATH = DATA_DIR / "cybernews.db"

# Template shipped in the repo, copied to CONFIG_PATH (config.yaml) on first run.
# The live config.yaml is git-ignored so personal tweaks never get committed.
DEFAULT_CONFIG_PATH = APP_ROOT / "config" / "config.example.yaml"


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
