"""Priority desktop alerts for items that hit your watch keywords."""
from __future__ import annotations

import json
import time

from . import classify, db

try:
    from plyer import notification as _notif
    _HAS_NOTIF = True
except Exception:  # pragma: no cover
    _HAS_NOTIF = False

_ALERTED_KEY = "alerted_ids"
_DIGEST_KEY = "last_digest_day"
_MAX_REMEMBER = 800


def _alerted() -> set[str]:
    raw = db.get_meta(_ALERTED_KEY, "[]") or "[]"
    try:
        return set(json.loads(raw))
    except Exception:
        return set()


def _remember(ids: set[str]) -> None:
    merged = list(_alerted() | ids)[-_MAX_REMEMBER:]
    db.set_meta(_ALERTED_KEY, json.dumps(merged))


def _match_keyword(article: dict, keywords: list[str]) -> str | None:
    """Return the first watch keyword found in the article, or None."""
    text = classify.haystack(article)
    for k in keywords or []:
        kk = (k or "").lower().strip()
        if kk and kk in text:
            return k.strip()
    return None


def _toast(title: str, message: str) -> None:
    if not _HAS_NOTIF:
        return
    try:
        _notif.notify(title=title[:64], message=message[:240],
                      app_name="CyberNews", timeout=8)
    except Exception:
        pass


def process(new_articles: list[dict], alerts_cfg: dict) -> list[tuple[dict, str]]:
    """Fire toasts (or a digest) for fresh matches.

    Returns the (article, matched_keyword) pairs that were alerted, so the UI
    can show exactly which items fired and why.
    """
    if not alerts_cfg.get("enabled"):
        return []
    keywords = alerts_cfg.get("keywords", []) or []
    if not keywords:
        return []

    already = _alerted()
    hits: list[tuple[dict, str]] = []
    for a in new_articles:
        if a.get("id") in already:
            continue
        kw = _match_keyword(a, keywords)
        if kw:
            hits.append((a, kw))
    if not hits:
        return []

    fresh_ids = {a["id"] for a, _ in hits}

    if alerts_cfg.get("digest"):
        today = time.strftime("%Y-%m-%d")
        if db.get_meta(_DIGEST_KEY) != today:
            titles = "\n".join(f"- {a['title']}" for a, _ in hits[:6])
            more = f"\n(+{len(hits) - 6} more)" if len(hits) > 6 else ""
            _toast(f"CyberNews: {len(hits)} priority items", titles + more)
            db.set_meta(_DIGEST_KEY, today)
            _remember(fresh_ids)
            return hits
        # already sent today's digest; just remember so tomorrow is clean
        _remember(fresh_ids)
        return []
    else:
        for a, _ in hits[:5]:
            _toast("CyberNews priority", f"{a['source']}: {a['title']}")
        _remember(fresh_ids)
        return hits
