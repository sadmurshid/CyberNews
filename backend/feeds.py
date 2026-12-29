"""Fetch & parse RSS/Atom feeds (incl. YouTube channel feeds) into article dicts."""
from __future__ import annotations

import re
import socket
import time
from calendar import timegm
from urllib.parse import parse_qs, urlparse

import feedparser
import requests

from . import extract, sanitize

# Safety net: cap any stray urllib/socket read (feedparser's own fetch path)
# so a single hung server can never stall a refresh for a minute+.
socket.setdefaulttimeout(12)

YT_ID_RE = re.compile(r"(?:v=|/watch\?v=|youtu\.be/|/videos/)([\w-]{11})")


def _entry_time(entry) -> float:
    for key in ("published_parsed", "updated_parsed"):
        t = entry.get(key)
        if t:
            try:
                return float(timegm(t))
            except Exception:
                pass
    return 0.0


def _entry_html(entry) -> str:
    # Prefer full <content>, fall back to summary/description.
    if entry.get("content"):
        try:
            return entry["content"][0].get("value", "") or ""
        except Exception:
            pass
    return entry.get("summary", "") or entry.get("description", "") or ""


def _youtube_video_id(url: str, entry) -> str:
    vid = entry.get("yt_videoid") or entry.get("yt_videoId")
    if vid:
        return vid
    m = YT_ID_RE.search(url or "")
    if m:
        return m.group(1)
    q = parse_qs(urlparse(url or "").query)
    if q.get("v"):
        return q["v"][0]
    return ""


def parse_source(source: dict, user_agent: str, timeout: int = 15) -> list[dict]:
    """Return a list of normalised article dicts for one feed source."""
    return fetch_source(source, user_agent, timeout)[0]


def _bot_challenge(resp) -> str:
    """Detect a WAF / anti-bot interstitial instead of the feed. These need the
    site's JavaScript to pass; CyberNews never runs it, so it just reports it."""
    h = resp.headers
    waf = (h.get("x-amzn-waf-action") or "").lower()
    if waf in ("challenge", "captcha"):
        return f"blocked by the site's bot check (AWS WAF {waf})"
    if (h.get("cf-mitigated") or "").lower() == "challenge":
        return "blocked by the site's bot check (Cloudflare challenge)"
    if resp.status_code == 202 and not resp.content_bytes:
        return "blocked: empty HTTP 202 reply (bot check or rate limit)"
    return ""


# Server-side hiccups worth one quick retry (rate limit / gateway / overload).
TRANSIENT_HTTP = frozenset({408, 425, 429, 500, 502, 503, 504})


def is_transient(info: dict) -> bool:
    """True if a failed fetch looks temporary (network blip, 5xx, 429).
    'too slow' is NOT retried: it already used its whole time budget.
    TLS/certificate errors are never "temporary": a bad certificate can mean
    interception, so it is reported as a failure straight away."""
    st = info.get("status")
    if st == "http_error":
        return int(info.get("http") or 0) in TRANSIENT_HTTP
    if st == "error":
        err = str(info.get("error", ""))
        return not (err.startswith("too slow") or err.startswith("TLS"))
    return False


def fetch_source(source: dict, user_agent: str, timeout: int = 15) -> tuple[list[dict], dict]:
    """Fetch + parse one feed. Returns (articles, info) where info describes
    the outcome for the feed-health panel:
      {"status": ok|empty|http_error|not_a_feed|blocked|error, "http": int,
       "error": str, "entries": int, "bytes": int, "seconds": float}
    """
    t0 = time.monotonic()
    url = source.get("url", "")
    stype = source.get("type", "news")
    out: list[dict] = []
    info = {"status": "error", "http": 0, "error": "", "entries": 0, "bytes": 0,
            "seconds": 0.0, "newest": 0}

    def done(status: str, error: str = ""):
        info["status"] = status
        info["error"] = error[:200]
        info["seconds"] = round(time.monotonic() - t0, 2)
        return out, info

    # bounded_get enforces a TOTAL time budget (a feed that trickles bytes is
    # cut off at the deadline instead of stalling the refresh). No untimed
    # fallback: a failed feed is just retried on the next refresh.
    diag: dict = {}
    resp = extract.bounded_get(
        url,
        {"User-Agent": user_agent,
         "Accept": "application/rss+xml,application/atom+xml,application/xml,text/xml,*/*"},
        deadline=12.0, max_bytes=15_000_000, diag=diag,
    )
    if resp is None:
        return done("error", diag.get("error", "request failed"))
    info["http"] = resp.status_code
    info["bytes"] = len(resp.content_bytes)
    challenge = _bot_challenge(resp)
    if challenge:          # reported, never "solved" (that would mean running site JS)
        return done("blocked", challenge)
    if resp.status_code >= 400:
        return done("http_error", f"HTTP {resp.status_code}")
    try:
        parsed = feedparser.parse(resp.content_bytes)
    except Exception as e:
        return done("not_a_feed", f"parse error: {type(e).__name__}")
    if not parsed.entries:
        if getattr(parsed, "bozo", 0) and not getattr(parsed, "version", ""):
            return done("not_a_feed", "response is not RSS/Atom (HTML page or bad XML?)")
        return done("empty", "feed has no entries")
    info["entries"] = len(parsed.entries)
    # newest real post date in the feed (lets the health panel tell a quiet
    # monthly blog apart from an abandoned feed)
    info["newest"] = min(max((_entry_time(e) for e in parsed.entries), default=0.0),
                         time.time())   # clamp bogus future dates

    for entry in parsed.entries:
        link = (entry.get("link") or "").strip()
        if not link:
            continue
        title = sanitize.clean_text(entry.get("title", "")) or "(untitled)"
        published = _entry_time(entry)
        author = sanitize.clean_text(entry.get("author", ""))
        raw_html = _entry_html(entry)
        summary = sanitize.clean_text(raw_html)[:400]

        base = {
            "id": extract.article_id(link),
            "url": link,
            "source": source.get("name", ""),
            "category": source.get("category", ""),
            "type": stype,
            "title": title,
            "author": author,
            "summary": summary,
            "published": published or time.time(),
            "fetched": time.time(),
            "tags": [],
            "extra": {},
            "content_html": "",
            "top_image": "",
            "word_count": 0,
            "fullness": "unknown",
        }

        if stype == "video":
            vid = _youtube_video_id(link, entry)
            base["fullness"] = "video"
            base["extra"] = {
                "video_id": vid,
                "thumbnail": f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg" if vid else "",
                "watch_url": f"https://www.youtube.com/watch?v={vid}" if vid else link,
            }
            base["top_image"] = base["extra"]["thumbnail"]
            base["summary"] = summary
        else:
            # Keep the RAW feed HTML (cheap); it is sanitised lazily the first
            # time the article is opened. Running bleach on every feed item here
            # saturates the CPU across the worker threads.
            wc = extract.word_count(sanitize.strip_tags(raw_html))
            base["content_html"] = raw_html
            base["word_count"] = wc
            # Flag EVERY raw feed body (teasers too): it must be sanitised before
            # it is ever shown. (The API boundary also sanitises unconditionally.)
            base["extra"] = {"needs_sanitize": True} if raw_html else {}
            if wc >= extract.FULL_MIN_WORDS:
                base["fullness"] = "full"
            # else leave as 'unknown' -> background extractor will fetch & verify

        out.append(base)
    return done("ok")
