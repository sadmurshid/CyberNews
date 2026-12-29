"""Load / save the user-editable YAML config, with safe defaults."""
from __future__ import annotations

import shutil
import threading
from typing import Any

import yaml

from . import paths

_lock = threading.Lock()

DEFAULTS: dict[str, Any] = {
    "settings": {
        "refresh_minutes": 20,
        "fetch_deadline_seconds": 25,  # hard cap on the whole feed-fetch phase
        "fetch_on_launch": False,   # don't auto-collect at startup; wait for Refresh
        "auto_refresh": True,       # periodic background refresh while the app is open
        "cve_enrichment": True,     # look up CVSS/EPSS/KEV for CVE ids (sends CVE ids only)
        "nvd_api_key": "",          # optional; raises NVD rate limit 5 -> 50 req / 30s
        "hide_read": False,         # hide articles you've already read
        "prefetch_count": 40,       # extraction batch size (all pending still drain)
        "strict_full_content": True,
        "max_age_days": 14,
        "theme": "dark",
        "open_videos_externally": True,
        "request_timeout": 15,
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberNews/1.0 (+reader)",
    },
    "alerts": {"enabled": True, "digest": False, "keywords": []},
    "mute": [],
    "tags": [],
    "sources": [],
}


def _seed_if_missing() -> None:
    paths.ensure_dirs()
    if not paths.CONFIG_PATH.exists():
        if paths.DEFAULT_CONFIG_PATH.exists() and paths.DEFAULT_CONFIG_PATH != paths.CONFIG_PATH:
            shutil.copyfile(paths.DEFAULT_CONFIG_PATH, paths.CONFIG_PATH)
        else:
            paths.CONFIG_PATH.write_text(
                yaml.safe_dump(DEFAULTS, sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load() -> dict[str, Any]:
    """Return the full config, filling any missing top-level keys with defaults."""
    with _lock:
        _seed_if_missing()
        try:
            raw = yaml.safe_load(paths.CONFIG_PATH.read_text(encoding="utf-8")) or {}
        except Exception:
            raw = {}
        cfg = dict(DEFAULTS)
        cfg = _merge(cfg, raw)
        # settings should always be a complete dict
        cfg["settings"] = _merge(DEFAULTS["settings"], raw.get("settings", {}))
        return cfg


def save(cfg: dict[str, Any]) -> None:
    with _lock:
        paths.ensure_dirs()
        tmp = paths.CONFIG_PATH.with_suffix(".yaml.tmp")
        tmp.write_text(
            yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
        tmp.replace(paths.CONFIG_PATH)


def update_settings(partial: dict[str, Any]) -> dict[str, Any]:
    cfg = load()
    cfg["settings"] = _merge(cfg["settings"], partial or {})
    save(cfg)
    return cfg["settings"]
