"""The JS<->Python bridge exposed to the webview as window.pywebview.api.*

Every method returns JSON-serialisable data. All of this runs locally; nothing
here opens a network page inside the app - article bodies are pre-sanitised
reader text, and the only way to reach the live web is open_external(), which
is restricted to http/https and launches your real browser.
"""
from __future__ import annotations

import os
import threading
import time
import webbrowser
from urllib.parse import urlparse

import yaml

from . import config, cves, db, iocs, opml, paths, sanitize, service


class Api:
    # ----- feed / reading -------------------------------------------------
    def get_feed(self, params=None):
        return service.build_feed(params or {})

    def get_status(self):
        return service.status()

    def get_refresh_report(self):
        """Read-only: what the last refresh muted/alerted, and why."""
        return service.last_report()

    def refresh_now(self):
        threading.Thread(target=service.refresh, kwargs={"force": True},
                         daemon=True).start()
        return {"ok": True}

    def open_article(self, article_id):
        art = service.ensure_extracted(article_id)
        if not art:
            return {"error": "not found"}
        try:
            db.add_history(art)
        except Exception:
            pass
        bm = db.bookmarked_ids()
        art = dict(art)
        # Security boundary: this is the ONLY path by which article HTML reaches
        # the window, so sanitise here unconditionally - whatever state the DB
        # row is in (raw feed body, legacy row, failed extraction). Idempotent.
        if art.get("content_html"):
            art["content_html"] = sanitize.clean_html(art["content_html"])
        art["bookmarked"] = article_id in bm
        art["fallback"] = art.get("extra", {}).get("fallback", {})
        db.set_read([article_id], True)
        art["read"] = True
        try:
            art["cve_details"] = cves.details((art.get("extra") or {}).get("cves") or [])
        except Exception:
            art["cve_details"] = []
        try:
            art["iocs"] = iocs.extract(art)
        except Exception:
            art["iocs"] = {"items": [], "counts": {}}
        return art

    # ----- read state -------------------------------------------------------
    def set_read(self, article_ids, read=True):
        if isinstance(article_ids, str):
            article_ids = [article_ids]
        return {"ok": True, "n": db.set_read(article_ids or [], bool(read))}

    # ----- IOC export ---------------------------------------------------------
    def export_iocs(self, article_id):
        """Write the article's indicators to a CSV in the data folder."""
        art = db.get_article(article_id)
        if not art:
            return {"error": "not found"}
        res = iocs.extract(art)
        if not res["items"]:
            return {"error": "no indicators in this article"}
        out_dir = paths.DATA_DIR / "ioc-exports"
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_id = "".join(ch for ch in str(article_id) if ch.isalnum())[:16]
        out = out_dir / f"iocs-{time.strftime('%Y%m%d-%H%M%S')}-{safe_id}.csv"
        out.write_text(iocs.to_csv(art, res), encoding="utf-8-sig")
        return {"ok": True, "path": str(out), "count": len(res["items"])}

    def open_ioc_folder(self):
        d = paths.DATA_DIR / "ioc-exports"
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.startfile(str(d))  # type: ignore[attr-defined]
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    # ----- feed health ----------------------------------------------------------
    def get_feed_health(self):
        return service.feed_health()

    def check_feed(self, url):
        return service.check_feed(url)

    def set_source_paused(self, url, paused):
        cfg = config.load()
        for s in cfg["sources"]:
            if s.get("url") == url:
                if paused:
                    s["paused"] = True
                else:
                    s.pop("paused", None)
                config.save(cfg)
                return {"ok": True}
        return {"error": "source not found"}

    def cve_refresh_now(self):
        threading.Thread(target=cves.run_once, args=(config.load()["settings"],),
                         daemon=True).start()
        return {"ok": True}

    def get_fallback(self, article_id):
        art = service.ensure_extracted(article_id)
        if not art:
            return {}
        from . import extract
        return art.get("extra", {}).get("fallback") or extract.fallback_links(art["url"])

    def open_external(self, url):
        """Open a link in the user's real browser. http/https only."""
        try:
            scheme = urlparse(url).scheme.lower()
        except Exception:
            return {"error": "bad url"}
        if scheme not in ("http", "https"):
            return {"error": "blocked scheme"}
        webbrowser.open(url, new=2)
        return {"ok": True}

    # ----- bookmarks / folders -------------------------------------------
    def list_folders(self):
        return db.list_folders()

    def add_folder(self, name):
        db.add_folder(name)
        return db.list_folders()

    def delete_folder(self, name):
        db.delete_folder(name)
        return db.list_folders()

    def add_bookmark(self, article_id, folder="Read later"):
        art = db.get_article(article_id)
        if not art:
            return {"error": "not found"}
        db.add_bookmark(art, folder)
        return {"ok": True}

    def remove_bookmark(self, article_id, folder=None):
        db.remove_bookmark(article_id, folder)
        return {"ok": True}

    def list_bookmarks(self, folder=None):
        return db.list_bookmarks(folder)

    # ----- history --------------------------------------------------------
    def list_history(self):
        return db.list_history()

    def clear_history(self):
        db.clear_history()
        return {"ok": True}

    # ----- config / settings ---------------------------------------------
    def get_settings_bundle(self):
        cfg = config.load()
        return {
            "settings": cfg["settings"],
            "tags": cfg.get("tags", []),
            "sources": cfg.get("sources", []),
            "mute": cfg.get("mute", []),
            "alerts": cfg.get("alerts", {}),
        }

    def update_setting(self, key, value):
        return config.update_settings({key: value})

    def set_theme(self, theme):
        config.update_settings({"theme": theme})
        return {"ok": True}

    def add_source(self, name, url, type="news", category="Custom"):
        cfg = config.load()
        if any(s.get("url") == url for s in cfg["sources"]):
            return {"error": "already exists"}
        cfg["sources"].append({"name": name or url, "url": url,
                               "type": type, "category": category})
        config.save(cfg)
        return {"ok": True, "sources": cfg["sources"]}

    def remove_source(self, url):
        cfg = config.load()
        cfg["sources"] = [s for s in cfg["sources"] if s.get("url") != url]
        config.save(cfg)
        return {"ok": True, "sources": cfg["sources"]}

    def update_source(self, old_url, name, url, type="news", category="Custom"):
        cfg = config.load()
        new_url = (url or "").strip()
        if not new_url:
            return {"error": "URL required"}
        # if the URL is changing, make sure it doesn't collide with another source
        if new_url != old_url and any(s.get("url") == new_url for s in cfg["sources"]):
            return {"error": "another source already uses that URL"}
        found = False
        for s in cfg["sources"]:
            if s.get("url") == old_url:
                s["name"] = name or new_url
                s["url"] = new_url
                s["type"] = type or "news"
                s["category"] = category or "Custom"
                found = True
                break
        if not found:
            return {"error": "source not found"}
        config.save(cfg)
        return {"ok": True, "sources": cfg["sources"]}

    def add_tag(self, name, color="#64748b", keywords=None):
        cfg = config.load()
        kws = keywords if isinstance(keywords, list) else \
            [k.strip() for k in (keywords or "").split(",") if k.strip()]
        for t in cfg["tags"]:
            if t.get("name", "").lower() == (name or "").lower():
                t["keywords"] = sorted(set(t.get("keywords", []) + kws))
                if color:
                    t["color"] = color
                config.save(cfg)
                return {"ok": True, "tags": cfg["tags"]}
        cfg["tags"].append({"name": name, "color": color, "keywords": kws})
        config.save(cfg)
        return {"ok": True, "tags": cfg["tags"]}

    def remove_tag(self, name):
        cfg = config.load()
        cfg["tags"] = [t for t in cfg["tags"] if t.get("name") != name]
        config.save(cfg)
        return {"ok": True, "tags": cfg["tags"]}

    def set_mute(self, rules):
        cfg = config.load()
        if isinstance(rules, str):
            rules = [r.strip() for r in rules.splitlines() if r.strip()]
        cfg["mute"] = rules or []
        config.save(cfg)
        return {"ok": True, "mute": cfg["mute"]}

    def set_alerts(self, enabled=None, digest=None, keywords=None):
        cfg = config.load()
        al = cfg.get("alerts", {})
        if enabled is not None:
            al["enabled"] = bool(enabled)
        if digest is not None:
            al["digest"] = bool(digest)
        if keywords is not None:
            if isinstance(keywords, str):
                keywords = [k.strip() for k in keywords.replace("\n", ",").split(",") if k.strip()]
            al["keywords"] = keywords
        cfg["alerts"] = al
        config.save(cfg)
        return {"ok": True, "alerts": al}

    # ----- advanced raw config -------------------------------------------
    def get_raw_config(self):
        try:
            return {"text": paths.CONFIG_PATH.read_text(encoding="utf-8")}
        except Exception as e:
            return {"error": str(e)}

    def save_raw_config(self, text):
        try:
            parsed = yaml.safe_load(text)
            if not isinstance(parsed, dict):
                return {"error": "config must be a YAML mapping"}
        except Exception as e:
            return {"error": f"YAML error: {e}"}
        paths.CONFIG_PATH.write_text(text, encoding="utf-8")
        return {"ok": True}

    def open_config_in_editor(self):
        try:
            os.startfile(str(paths.CONFIG_PATH))  # type: ignore[attr-defined]
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    def open_data_folder(self):
        try:
            os.startfile(str(paths.DATA_DIR))  # type: ignore[attr-defined]
            return {"ok": True}
        except Exception as e:
            return {"error": str(e)}

    # ----- OPML -----------------------------------------------------------
    def export_opml(self):
        text = opml.export_opml()
        out = paths.DATA_DIR / f"cybernews-sources-{time.strftime('%Y%m%d')}.opml"
        try:
            out.write_text(text, encoding="utf-8")
            return {"ok": True, "path": str(out), "text": text}
        except Exception as e:
            return {"error": str(e), "text": text}

    def import_opml(self, text):
        n = opml.import_opml(text)
        return {"ok": True, "added": n}
