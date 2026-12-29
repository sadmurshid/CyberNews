"""Indicator-of-compromise extraction from article text.

Security model
--------------
* Purely local regex extraction over the article's *visible text* (sanitised,
  tags stripped). Nothing is resolved, pinged, looked up or visited.
* Values are returned **defanged** for display (hxxp://, [.] , [@]) so they can't
  become live links or be mis-clicked; the UI renders them as text.
* CSV export neutralises spreadsheet formula injection (cells starting with
  = + - @ TAB CR are prefixed with a quote).
* Inputs are length-capped; regexes are linear (no nested quantifiers).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from urllib.parse import urlparse

from . import cves, sanitize

MAX_TEXT = 300_000
MAX_PER_TYPE = 200

# --- refang (normalise already-defanged indicators so they're detected) -------
_REFANG = [
    (re.compile(r"\bhxxp(s?)://", re.I), r"http\1://"),
    (re.compile(r"\bhxxp(s?)\[:\]//", re.I), r"http\1://"),
    (re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}", re.I), "."),
    (re.compile(r"\[(?:@|at)\]|\((?:@|at)\)", re.I), "@"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
]

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]{3,2000}", re.I)
IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w]|\.\d)")
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}\b", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}\b", re.I)
HASH_RE = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])", re.I)
MITRE_RE = re.compile(r"\b(?:T1\d{3}(?:\.\d{3})?|TA00\d{2})\b")

# TLDs accepted for *bare* domains. Two-letter ccTLDs are accepted except those
# that are far more often file extensions in tech writing.
_GTLDS = set("""com net org info biz io co ai app dev xyz top site online club shop store
live tech cloud me tv cc ws pro name mobi asia tk ml ga cf gq pw su ru cn su icu
link click space website fun buzz rest bar win vip work today life world email
support services solutions network systems digital media news blog page host
""".split())
_FILEISH_2 = {"py", "js", "sh", "md", "rs", "so", "ps", "cs", "db", "gz", "xz", "pl",
              "rb", "go", "ts", "vb", "hs", "ml", "jl", "kt", "cc", "ai"}
_BARE_EXCLUDED_TLDS = {"zip", "mov"}           # real TLDs, but usually file names
# common share/reference hosts that are almost never the IOC in a news story
_REFERENCE_HOSTS = {"twitter.com", "x.com", "facebook.com", "linkedin.com", "t.co",
                    "youtube.com", "youtu.be", "reddit.com", "instagram.com",
                    "w3.org", "schema.org", "nvd.nist.gov", "cve.org", "mitre.org",
                    "attack.mitre.org", "cve.mitre.org", "first.org", "cisa.gov"}


def _refang(text: str) -> str:
    for rx, rep in _REFANG:
        text = rx.sub(rep, text)
    return text


def defang(kind: str, v: str) -> str:
    if kind == "url":
        v = re.sub(r"^http", "hxxp", v, flags=re.I)
        v = re.sub(r"^ftp", "fxp", v, flags=re.I)
        host = urlparse(re.sub(r"^hxxp|^fxp", "http", v, flags=re.I)).hostname or ""
        if host:
            v = v.replace(host, host.replace(".", "[.]"), 1)
        return v
    if kind in ("domain", "ipv4"):
        return v.replace(".", "[.]")
    if kind == "email":
        user, _, dom = v.partition("@")
        return f"{user}[@]{dom.replace('.', '[.]')}"
    return v


def _tld_ok(domain: str, defanged_ctx: bool) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower()
    if defanged_ctx:
        return tld.isalpha() and 2 <= len(tld) <= 24
    if tld in _BARE_EXCLUDED_TLDS:
        return False
    if len(tld) == 2:
        return tld not in _FILEISH_2
    return tld in _GTLDS


def _hash_kind(h: str) -> str | None:
    if not (re.search(r"[a-f]", h, re.I) and re.search(r"\d", h)):
        return None                         # all digits / all letters: not a hash
    if len(set(h.lower())) < 6:
        return None                         # 0000..., deadbeefdeadbeef...
    return {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(h))


def _host_of(u: str) -> str:
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def extract(article: dict) -> dict:
    """-> {"items": [{type, value, display, note}], "counts": {type: n}}"""
    raw = " ".join([article.get("title") or "", article.get("summary") or "",
                    sanitize.strip_tags(article.get("content_html") or "")])[:MAX_TEXT]
    text = _refang(raw)
    own_hosts = {h for h in (_host_of(article.get("url", "")),) if h}
    own_hosts |= {h[4:] for h in own_hosts if h.startswith("www.")}

    items: list[dict] = []
    seen: set[tuple[str, str]] = set()
    counts: dict[str, int] = {}

    def add(kind: str, value: str, note: str = ""):
        key = (kind, value.lower())
        if key in seen or counts.get(kind, 0) >= MAX_PER_TYPE:
            return
        seen.add(key)
        counts[kind] = counts.get(kind, 0) + 1
        items.append({"type": kind, "value": value, "display": defang(kind, value),
                      "note": note})

    # "Was it defanged in the source?" Build a pattern from the literal value in
    # which each '.', '@', ':' and 'http' may appear in any defanged spelling, find
    # it in the raw text, and check whether the spelling found differs from the
    # plain value. Only fixed-string alternations -> linear-time regex.
    _ALT = {".": r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\])", "@": r"(?:@|\[@\]|\[at\]|\(@\)|\(at\))",
            ":": r"(?::|\[:\])"}

    def defanged_in_source(kind: str, v: str) -> bool:
        body = v
        prefix = ""
        m = re.match(r"(https?|ftp)(.*)$", v, re.I | re.S)
        if kind == "url" and m:
            prefix = r"(?:" + re.escape(m.group(1)) + "|" + re.escape(m.group(1).replace("tt", "xx")) + ")"
            body = m.group(2)
        pat = prefix + "".join(_ALT.get(ch, re.escape(ch)) for ch in body[:300])
        try:
            for hit in re.finditer(pat, raw, re.I):
                if hit.group(0).lower() != v[:len(hit.group(0))].lower() or \
                        len(hit.group(0)) != len(v[:300]):
                    return True
        except re.error:
            return False
        return False

    url_hosts: set[str] = set()
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(").,;:!?'\"»”’")
        host = _host_of(u)
        if not host or host in own_hosts or host in _REFERENCE_HOSTS:
            continue
        url_hosts.add(host)
        add("url", u, "defanged in source" if defanged_in_source("url", u) else "")

    for m in IPV4_RE.finditer(text):
        ip = m.group(0)
        try:
            obj = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if obj.is_unspecified or obj.is_loopback:
            continue
        note = "private/reserved" if (obj.is_private or obj.is_reserved or obj.is_multicast) else ""
        if defanged_in_source("ipv4", ip):
            note = (note + ", " if note else "") + "defanged in source"
        add("ipv4", ip, note)

    emails: set[str] = set()
    for m in EMAIL_RE.finditer(text):
        e = m.group(0)
        emails.add(e.split("@", 1)[1].lower())
        add("email", e, "defanged in source" if defanged_in_source("email", e) else "")

    for m in DOMAIN_RE.finditer(text):
        d = m.group(0).lower().strip(".")
        if d in own_hosts or d in _REFERENCE_HOSTS or d in url_hosts or d in emails:
            continue
        if IPV4_RE.fullmatch(d):
            continue
        dfg = defanged_in_source("domain", d)
        if not _tld_ok(d, dfg):
            continue
        add("domain", d, "defanged in source" if dfg else "")

    for m in HASH_RE.finditer(text):
        h = m.group(0)
        kind = _hash_kind(h)
        if kind:
            add(kind, h.lower())

    for c in cves.find_cves(text):
        add("cve", c)
    for m in MITRE_RE.finditer(text):
        add("mitre", m.group(0))

    # strongest signals first: defanged-in-source, then by type
    order = {"sha256": 0, "sha1": 1, "md5": 2, "sha512": 3, "ipv4": 4, "domain": 5,
             "url": 6, "email": 7, "cve": 8, "mitre": 9}
    items.sort(key=lambda i: ("defanged" not in i["note"], order.get(i["type"], 99)))
    return {"items": items, "counts": counts}


def _csv_safe(v: str) -> str:
    v = str(v or "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def to_csv(article: dict, result: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL)
    w.writerow(["type", "value_defanged", "value", "note", "article_title", "article_url"])
    for it in result.get("items", []):
        w.writerow([_csv_safe(x) for x in (it["type"], it["display"], it["value"], it["note"],
                                          article.get("title", ""), article.get("url", ""))])
    return buf.getvalue()
