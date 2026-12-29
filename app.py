"""CyberNews - a private, security-first news dashboard.

Launches a chromeless native window hosting the local dashboard. A background
thread keeps feeds fresh; article bodies are reader-extracted and sanitised,
so no page JavaScript ever runs inside the app.
"""
from __future__ import annotations

import sys

import webview

from backend import db, paths, service
from backend.api import Api


def main() -> int:
    paths.ensure_dirs()
    db.init()
    service.start_scheduler()

    api = Api()
    index = str(paths.WEB_DIR / "index.html")

    window = webview.create_window(
        "CyberNews",
        url=index,
        js_api=api,
        width=1280,
        height=860,
        min_size=(900, 600),
        background_color="#0b1120",
        text_select=True,
    )
    # gui=None lets pywebview pick the best backend (EdgeChromium on Win11).
    webview.start(debug=("--debug" in sys.argv))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
