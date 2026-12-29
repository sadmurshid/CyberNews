"""CVE detection + enrichment (CVSS from NVD, EPSS from FIRST, CISA KEV).

Security / privacy model
------------------------
* Endpoints are fixed HTTPS URLs below - never taken from feed/article content.
* The only data sent out is CVE identifiers (validated by regex), e.g.
  ``?cveId=CVE-2024-3400``. No history, titles or URLs leave the machine.
* Responses are parsed as JSON and every field is type-checked, range-clamped
  and length-capped before it is stored; the UI renders them as text only.
* Can be switched off with settings.cve_enrichment = false.
"""
from __future__ import annotations

import json
import re
import threading
import time

from . import db, extract, sanitize

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # CISA's official GitHub mirror of the same catalog
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
_VALID_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_VECTOR_OK = re.compile(r"^[A-Za-z0-9:/.()_\-]{0,200}$")
_SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAX_PER_ARTICLE = 30

KEV_TTL = 12 * 3600
EPSS_TTL = 24 * 3600
NVD_RETRY_UNSCORED = 12 * 3600       # NVD often scores new CVEs days later
NVD_TTL_SCORED = 14 * 86400

_worker_lock = threading.Lock()
_wake = threading.Event()


# ----------------------------- detection -------------------------------------
def find_cves(text: str) -> list[str]:
    """Unique, validated CVE ids in order of first appearance (capped)."""
    out: list[str] = []
    seen: set[str] = set()
    max_year = time.gmtime().tm_year + 1
    for m in CVE_RE.finditer(text or ""):
        year = int(m.group(1))
        if year < 1999 or year > max_year:
            continue
        cid = f"CVE-{m.group(1)}-{m.group(2)}"
        if cid not in seen:
            seen.add(cid)
            out.append(cid)
            if len(out) >= MAX_PER_ARTICLE:
                break
    return out


def article_text(a: dict) -> str:
    return " ".join([a.get("title") or "", a.get("summary") or "",
                     sanitize.strip_tags(a.get("content_html") or "")[:300_000]])


# ----------------------------- presentation ----------------------------------
def severity_of(score) -> str:
    if score is None:
        return ""
    s = float(score)
    return ("CRITICAL" if s >= 9 else "HIGH" if s >= 7 else
            "MEDIUM" if s >= 4 else "LOW" if s > 0 else "NONE")


def card_summary(ids: list[str], info: dict[str, dict]) -> dict | None:
    if not ids:
        return None
    rows = []
    for c in ids:
        r = info.get(c) or {}
        rows.append({"cve": c, "cvss": r.get("cvss"), "severity": r.get("severity") or "",
                     "epss": r.get("epss"), "kev": bool(r.get("kev"))})
    scored = [r["cvss"] for r in rows if r["cvss"] is not None]
    epss = [r["epss"] for r in rows if r["epss"] is not None]
    max_cvss = max(scored) if scored else None
    rows.sort(key=lambda r: (not r["kev"], -(r["cvss"] or -1), -(r["epss"] or -1)))
    return {
        "count": len(ids),
        "kev": any(r["kev"] for r in rows),
        "kev_count": sum(1 for r in rows if r["kev"]),
        "max_cvss": max_cvss,
        "severity": severity_of(max_cvss),
        "max_epss": max(epss) if epss else None,
        "top": rows[:6],
    }


def details(ids: list[str]) -> list[dict]:
    info = db.cve_rows(ids) if ids else {}
    out = []
    for c in ids:
        r = info.get(c) or {}
        out.append({
            "cve": c, "cvss": r.get("cvss"), "severity": r.get("severity") or "",
            "vector": r.get("vector") or "", "description": r.get("description") or "",
            "epss": r.get("epss"), "epss_pct": r.get("epss_pct"),
            "kev": bool(r.get("kev")), "kev_added": r.get("kev_added") or "",
            "kev_ransomware": r.get("kev_ransomware") or "",
            "checked": bool(r.get("nvd_checked")),
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{c}" if _VALID_ID.match(c) else "",
        })
    out.sort(key=lambda r: (not r["kev"], -(r["cvss"] or -1)))
    return out


# ----------------------------- fetching helpers ------------------------------
def _get_json(url: str, ua: str, params: dict | None = None, headers: dict | None = None,
              deadline: float = 30.0, max_bytes: int = 25_000_000):
    from urllib.parse import urlencode
    full = url + ("?" + urlencode(params) if params else "")
    h = {"User-Agent": ua, "Accept": "application/json"}
    h.update(headers or {})
    r = extract.bounded_get(full, h, deadline=deadline, max_bytes=max_bytes)
    if r is None:
        return None, 0
    if r.status_code != 200:
        return None, r.status_code
    try:
        return json.loads(r.content_bytes.decode("utf-8", errors="replace")), 200
    except Exception:
        return None, 200


def _f01(v):
    try:
        x = float(v)
        return min(1.0, max(0.0, x)) if x == x else None
    except Exception:
        return None


# ----------------------------- KEV ---------------------------------------------
def _kev_catalog() -> dict[str, dict]:
    try:
        return json.loads(db.get_meta("kev_catalog", "{}") or "{}")
    except Exception:
        return {}


def refresh_kev(ua: str, force: bool = False) -> int:
    last = float(db.get_meta("kev_fetched", "0") or 0)
    if not force and time.time() - last < KEV_TTL:
        return -1
    for url in KEV_URLS:
        data, _ = _get_json(url, ua, deadline=60)
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulns, list) or len(vulns) < 100:
            continue                              # not the catalog; try the mirror
        cat: dict[str, dict] = {}
        for v in vulns:
            if not isinstance(v, dict):
                continue
            cid = str(v.get("cveID", "")).strip().upper()
            if not _VALID_ID.match(cid):
                continue
            cat[cid] = {"added": str(v.get("dateAdded", ""))[:10],
                        "ransomware": str(v.get("knownRansomwareCampaignUse", ""))[:20]}
        db.set_meta("kev_catalog", json.dumps(cat))
        db.set_meta("kev_fetched", str(time.time()))
        return len(cat)
    return 0


# ----------------------------- EPSS --------------------------------------------
def refresh_epss(ua: str, cves: list[str]) -> int:
    n = 0
    for i in range(0, len(cves), 50):
        batch = [c for c in cves[i:i + 50] if _VALID_ID.match(c)]
        if not batch:
            continue
        data, code = _get_json(EPSS_URL, ua, params={"cve": ",".join(batch)}, deadline=20)
        if data is None:
            if code in (429, 403):
                break
            continue
        got = {}
        for row in (data.get("data") or []) if isinstance(data, dict) else []:
            if isinstance(row, dict):
                cid = str(row.get("cve", "")).upper()
                if cid in batch:
                    got[cid] = (_f01(row.get("epss")), _f01(row.get("percentile")))
        now = time.time()
        for cid in batch:
            e, p = got.get(cid, (None, None))
            db.update_cve(cid, epss=e, epss_pct=p, epss_checked=now)
            n += 1
    return n


# ----------------------------- NVD ---------------------------------------------
def _parse_nvd(data) -> dict | None:
    try:
        vulns = data.get("vulnerabilities") or []
        if not vulns:
            return {}
        c = vulns[0]["cve"]
    except Exception:
        return None
    out = {"cvss": None, "severity": "", "vector": "", "description": ""}
    metrics = c.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        lst = metrics.get(key) or []
        if not isinstance(lst, list) or not lst:
            continue
        pick = next((m for m in lst if isinstance(m, dict) and m.get("type") == "Primary"), lst[0])
        d = pick.get("cvssData") or {}
        try:
            score = float(d.get("baseScore"))
        except Exception:
            continue
        if not (0.0 <= score <= 10.0):
            continue
        sev = str(d.get("baseSeverity") or pick.get("baseSeverity") or "").upper()
        vec = str(d.get("vectorString") or "")
        out.update(cvss=score, severity=sev if sev in _SEVERITIES else severity_of(score),
                   vector=vec if _VECTOR_OK.match(vec) else "")
        break
    for dsc in c.get("descriptions") or []:
        if isinstance(dsc, dict) and dsc.get("lang") == "en":
            out["description"] = sanitize.strip_tags(str(dsc.get("value", "")))[:700]
            break
    return out


def refresh_nvd(ua: str, cves: list[str], api_key: str = "", budget_s: float = 900) -> int:
    gap = 0.8 if api_key else 6.5        # NVD: 50 req/30s with key, 5 req/30s without
    headers = {"apiKey": api_key} if api_key else None
    start = time.time()
    n = 0
    for cid in cves:
        if not _VALID_ID.match(cid) or time.time() - start > budget_s:
            break
        data, code = _get_json(NVD_URL, ua, params={"cveId": cid}, headers=headers, deadline=20)
        if data is None:
            if code in (403, 429, 503):
                break                     # rate-limited: stop this run, retry later
            db.update_cve(cid, nvd_checked=time.time())
            time.sleep(gap)
            continue
        parsed = _parse_nvd(data)
        if parsed is not None:
            db.update_cve(cid, nvd_checked=time.time(), **parsed)
            n += 1
        time.sleep(gap)
    return n


# ----------------------------- worker ------------------------------------------
def backfill_article_cves(limit: int = 3000) -> int:
    n = 0
    for a in db.articles_missing_cve_scan(limit):
        extra = dict(a.get("extra") or {})
        extra["cves"] = find_cves(article_text(a))
        db.update_extra(a["id"], extra)
        n += 1
    return n


def referenced_cves() -> list[str]:
    """All CVE ids mentioned by stored articles, newest articles first."""
    seen: dict[str, None] = {}
    for a in db.list_cards(2000):
        for c in (a.get("extra") or {}).get("cves") or []:
            if _VALID_ID.match(c):
                seen.setdefault(c, None)
    return list(seen)


def run_once(settings: dict) -> dict:
    if not settings.get("cve_enrichment", True):
        return {"skipped": "disabled"}
    if not _worker_lock.acquire(blocking=False):
        return {"skipped": "running"}
    try:
        ua = settings.get("user_agent", "CyberNews/1.0")
        backfill_article_cves()
        ids = referenced_cves()
        db.ensure_cves(ids)
        refresh_kev(ua)
        db.set_kev_flags(_kev_catalog())
        now = time.time()
        info = db.cve_rows(ids)
        epss_due = [c for c in ids if (info.get(c) or {}).get("epss_checked", 0) < now - EPSS_TTL]
        e = refresh_epss(ua, epss_due[:2000])

        def nvd_due(c):
            r = info.get(c) or {}
            chk = r.get("nvd_checked") or 0
            ttl = NVD_TTL_SCORED if r.get("cvss") is not None else NVD_RETRY_UNSCORED
            return chk < now - ttl
        due = [c for c in ids if nvd_due(c)]
        due.sort(key=lambda c: (info.get(c) or {}).get("nvd_checked") or 0)  # never-checked first
        n = refresh_nvd(ua, due, (settings.get("nvd_api_key") or "").strip())
        return {"cves": len(ids), "epss": e, "nvd": n}
    except Exception as ex:  # pragma: no cover
        return {"error": type(ex).__name__}
    finally:
        _worker_lock.release()


def start_worker(get_settings) -> None:
    """Background loop: enrich when woken (after refresh) or every 6 hours."""
    def loop():
        time.sleep(3)
        while True:
            try:
                run_once(get_settings())
            except Exception:
                pass
            _wake.wait(timeout=6 * 3600)
            _wake.clear()
    threading.Thread(target=loop, name="cybernews-cve", daemon=True).start()


def wake() -> None:
    _wake.set()
