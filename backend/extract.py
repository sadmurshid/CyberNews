"""Reader-extraction engine + paywall / partial-content detection.

Core idea (the security model you chose): we fetch the raw HTML, pull ONLY
the main article text/images out of it with trafilatura, and sanitise the
result. The page's JavaScript is never executed, so ads, pop-ups, redirects
and any shellcode embedded in the page simply have no runtime. Then we decide
whether what we extracted is the FULL article or just a paywalled teaser.
"""
from __future__ import annotations

import hashlib
import re
import time
from urllib.parse import parse_qsl, quote, urlencode, urlparse

import requests

try:
    import trafilatura
    _HAS_TRAF = True
except Exception:  # pragma: no cover
    _HAS_TRAF = False

from bs4 import BeautifulSoup

from . import sanitize

# Minimum words before we trust an article as "full".
FULL_MIN_WORDS = 180

# Phrases that strongly indicate a cut-off / subscription wall.
PAYWALL_MARKERS = [
    "subscribe to continue", "subscribe to read", "to continue reading",
    "this article is for subscribers", "subscribers only", "members only",
    "create a free account", "sign in to read", "register to continue",
    "become a member", "already a subscriber", "unlock this article",
    "this content is available to", "support our journalism",
    "to keep reading", "continue reading this", "you have reached your",
]

WORD_RE = re.compile(r"\b\w+\b")


# Query parameters that only track the click, never identify the content.
_TRACKING_PARAMS = frozenset({
    "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "yclid", "igshid",
    "mc_cid", "mc_eid", "_hsenc", "_hsmi", "mkt_tok", "ncid", "cmpid", "ref_src",
    "sr_share", "spm",
})
# Hosts where only specific parameters identify the item.
_KEEP_ONLY = {
    "youtube.com": {"v", "list"},
    "m.youtube.com": {"v", "list"},
}


def canonical_url(url: str) -> str:
    """Normalise a link so the same story dedupes to one id: drop the
    fragment, 'www.', a trailing slash and tracking parameters (utm_*, fbclid…)
    — but KEEP parameters that identify the content (youtube ?v=, HN ?id=,
    WordPress ?p=). Dropping the whole query used to give every
    youtube.com/watch?v=… video the same id."""
    try:
        p = urlparse(url.strip())
        netloc = p.netloc.lower()
        if netloc.startswith("www."):
            netloc = netloc[4:]
        keep_only = _KEEP_ONLY.get(netloc)
        params = []
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            kl = k.lower()
            if keep_only is not None:
                if kl in keep_only:
                    params.append((k, v))
            elif not (kl.startswith("utm_") or kl in _TRACKING_PARAMS):
                params.append((k, v))
        query = urlencode(sorted(params))
        base = f"{p.scheme}://{netloc}{p.path}".rstrip("/")
        return f"{base}?{query}" if query else base
    except Exception:
        return url.strip()


def article_id(url: str) -> str:
    return hashlib.sha1(canonical_url(url).encode("utf-8", "ignore")).hexdigest()


def word_count(text: str) -> int:
    return len(WORD_RE.findall(text or ""))


def _session(user_agent: str) -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    return s


def _err_name(e: Exception) -> str:
    if isinstance(e, requests.exceptions.SSLError):
        return "TLS/certificate error"
    if isinstance(e, requests.exceptions.ConnectTimeout):
        return "connect timeout"
    if isinstance(e, requests.exceptions.ReadTimeout):
        return "read timeout"
    if isinstance(e, requests.exceptions.ConnectionError):
        return "connection failed (DNS/refused/reset)"
    if isinstance(e, requests.exceptions.TooManyRedirects):
        return "too many redirects"
    return type(e).__name__


def bounded_get(url: str, headers: dict, deadline: float = 12.0,
                max_bytes: int = 6_000_000, diag: dict | None = None):
    """GET with a TOTAL time budget and a size cap.

    requests' own timeout is per-read, so a server that trickles bytes can hold
    a request open for minutes. We stream and stop at `deadline` seconds.
    Returns the (still-open-stream-consumed) Response with `.content_bytes`
    set, or None on error / deadline exceeded. If `diag` is given, it receives
    {"error": short reason} on failure (for the feed-health panel).
    """
    diag = diag if diag is not None else {}
    start = time.monotonic()
    try:
        r = requests.get(url, headers=headers, timeout=(5, 8), stream=True,
                         allow_redirects=True)
    except Exception as e:
        diag["error"] = _err_name(e)
        return None
    try:
        buf = bytearray()
        for chunk in r.iter_content(65536):
            if chunk:
                buf.extend(chunk)
            if len(buf) > max_bytes:
                break                      # enough; parse what we have
            if time.monotonic() - start > deadline:
                diag["error"] = f"too slow (>{deadline:.0f}s total)"
                return None                # too slow: give up, don't stall
        r.content_bytes = bytes(buf)
        return r
    except Exception as e:
        diag["error"] = _err_name(e)
        return None
    finally:
        r.close()


def _decode(r, data: bytes) -> str:
    ctype = (r.headers.get("content-type") or "").lower()
    if "charset=" in ctype and r.encoding:
        try:
            return data.decode(r.encoding, errors="replace")
        except LookupError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def fetch_html(url: str, user_agent: str, timeout: int = 15) -> str | None:
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    r = bounded_get(url, headers, deadline=min(float(timeout), 12.0))
    if r is None:
        return None
    ctype = r.headers.get("content-type", "")
    if r.status_code >= 400 or ("html" not in ctype and "xml" not in ctype and ctype):
        return None
    return _decode(r, r.content_bytes)


def _og_image(html: str) -> str:
    try:
        soup = BeautifulSoup(html, "lxml")
        for prop in ("og:image", "twitter:image", "og:image:url"):
            tag = soup.find("meta", attrs={"property": prop}) or soup.find(
                "meta", attrs={"name": prop}
            )
            if tag and tag.get("content"):
                return tag["content"].strip()
    except Exception:
        pass
    return ""


def _looks_paywalled(full_text: str, raw_html: str) -> bool:
    low = (full_text or "").lower()
    htlow = (raw_html or "").lower()
    if any(m in low for m in PAYWALL_MARKERS):
        return True
    # structural hints in the raw page
    if any(k in htlow for k in ("paywall", "meter-", "piano.io", "tp-modal", "regwall")):
        # only treat as paywalled if the extracted body is also short
        if word_count(full_text) < 400:
            return True
    return False


def extract_from_html(url: str, raw_html: str) -> dict:
    """Extract main content from already-fetched HTML. Returns a result dict."""
    top_image = _og_image(raw_html)
    content_html = ""
    text = ""

    if _HAS_TRAF and raw_html:
        try:
            content_html = trafilatura.extract(
                raw_html, output_format="html", include_images=True,
                include_links=True, include_tables=True, favor_recall=True,
                url=url, with_metadata=False,
            ) or ""
        except Exception:
            content_html = ""
        try:
            text = trafilatura.extract(
                raw_html, output_format="txt", favor_recall=True, url=url
            ) or ""
        except Exception:
            text = ""

    if not content_html and raw_html:
        content_html, text = _bs4_fallback(raw_html)

    wc = word_count(text or BeautifulSoup(content_html or "", "lxml").get_text(" "))
    clean = sanitize.clean_html(content_html)

    if wc >= FULL_MIN_WORDS and not _looks_paywalled(text or clean, raw_html):
        fullness = "full"
    elif wc == 0:
        fullness = "unknown"
    else:
        fullness = "partial"

    return {
        "content_html": clean,
        "text": text,
        "word_count": wc,
        "top_image": top_image,
        "fullness": fullness,
    }


def _bs4_fallback(raw_html: str) -> tuple[str, str]:
    """Very small readability fallback if trafilatura is unavailable/empty."""
    try:
        soup = BeautifulSoup(raw_html, "lxml")
        for bad in soup(["script", "style", "nav", "header", "footer", "aside", "form"]):
            bad.decompose()
        node = soup.find("article") or soup.find("main") or soup.body
        if not node:
            return "", ""
        return str(node), node.get_text(" ", strip=True)
    except Exception:
        return "", ""


def extract_url(url: str, user_agent: str, timeout: int = 15) -> dict:
    raw = fetch_html(url, user_agent, timeout)
    if not raw:
        return {"content_html": "", "text": "", "word_count": 0,
                "top_image": "", "fullness": "unknown"}
    return extract_from_html(url, raw)


def fallback_links(url: str) -> dict[str, str]:
    """Links the user can use when a source only serves a teaser.

    - freedium: Medium paywall bypass (you asked for this specifically)
    - archive:  archive.today snapshot (often full text, no JS)
    - reader:   jina.ai reader proxy (clean text). Note: sends the URL to a
                third party, so it is offered, never auto-used.
    """
    host = urlparse(url).netloc.lower()
    links: dict[str, str] = {}
    is_medium = ("medium.com" in host) or host.endswith(".medium.com") or _medium_hint(url)
    if is_medium:
        links["freedium"] = "https://freedium.cfd/" + url
    links["archive"] = "https://archive.ph/newest/" + url
    links["reader"] = "https://r.jina.ai/" + url
    return links


def _medium_hint(url: str) -> bool:
    # many publications are Medium-hosted on custom domains; cheap heuristic
    return "/@" in url or re.search(r"-[0-9a-f]{12}$", urlparse(url).path or "") is not None
