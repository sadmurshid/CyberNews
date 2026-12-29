"""Orchestration: refresh feeds, extract full text in the background, build the feed."""
from __future__ import annotations

import json
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed, wait
from urllib.parse import urlparse

from . import alerts, classify, config, cves, db, extract, feeds, sanitize

_scheduler_started = False
_refresh_lock = threading.Lock()
_status = {"state": "idle", "last_refresh": 0.0, "message": "",
           "counts": {}, "extracting": 0}

_REPORT_KEY = "last_report"
_REPORT_CAP = 200   # cap stored entries so a flood of matches can't bloat the db


def _report_entry(a: dict, rule: str) -> dict:
    """Plain-text record of one muted/alerted item and WHY it matched."""
    why = classify.explain_match(a, rule) or {}
    return {
        "id": a.get("id", ""),
        "title": (a.get("title") or "")[:300],
        "source": (a.get("source") or "")[:120],
        "url": (a.get("url") or "")[:600],
        "published": a.get("published", 0),
        "rule": (rule or "")[:200],
        "field": why.get("field", ""),
        "match": why.get("match", ""),
        "snippet": why.get("snippet", ""),
    }


def last_report() -> dict:
    try:
        return json.loads(db.get_meta(_REPORT_KEY, "{}") or "{}")
    except Exception:
        return {}


def status() -> dict:
    return dict(_status)


def _set_status(**kw) -> None:
    _status.update(kw)


# --------------------------- refresh pipeline --------------------------------
_PER_HOST = 4            # max simultaneous requests to one host (e.g. youtube.com)
_RETRY_DELAY = 2.0       # pause before the single retry of a temporary failure
_RETRY_NEEDS = 14.0      # a retry needs this much refresh time left (12s fetch budget)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _fetch_feed(src: dict, ua: str, timeout: int, deadline_at: float,
                sem: threading.Semaphore) -> tuple[list[dict], dict]:
    """Fetch one feed; retry ONCE if the failure looks temporary (network
    blip, 429/5xx) and the refresh deadline still leaves room. Requests to
    the same host are capped so many channels on one site don't burst it."""
    with sem:
        items, info = feeds.fetch_source(src, ua, timeout)
    if feeds.is_transient(info) and deadline_at - time.monotonic() > _RETRY_NEEDS + _RETRY_DELAY:
        time.sleep(_RETRY_DELAY)
        first = info.get("error") or info.get("status")
        with sem:
            items, info = feeds.fetch_source(src, ua, timeout)
        info = dict(info)
        info["retried"] = True
        if info.get("status") not in ("ok", "empty"):
            info["error"] = f"{info.get('error') or info.get('status')} (also failed on retry)"
        else:   # stored so the health panel can say "recovered on retry"
            info["error"] = f"recovered on retry after: {first}"
    return items, info


def refresh(force: bool = False) -> dict:
    """Pull all feeds, mute/tag, store. Returns a small summary."""
    if not _refresh_lock.acquire(blocking=False):
        return {"skipped": "already running"}
    try:
        cfg = config.load()
        settings = cfg["settings"]
        ua = settings.get("user_agent", "CyberNews/1.0")
        timeout = int(settings.get("request_timeout", 15))
        tags_cfg = cfg.get("tags", [])
        mute = cfg.get("mute", [])
        sources = cfg.get("sources", [])

        _set_status(state="refreshing", message="Fetching feeds...")
        new_count = 0
        muted_count = 0
        fresh_articles: list[dict] = []

        # Fetch all feeds concurrently with a hard wall-clock deadline for the
        # whole phase: a feed that trickles data slowly (e.g. CISA) is dropped
        # this round and retried next time, instead of stalling the refresh.
        fetch_deadline = int(settings.get("fetch_deadline_seconds", 25))
        all_items: list[dict] = []
        active = [s for s in sources if not s.get("paused")]
        outcomes: dict[str, tuple[dict, dict]] = {}       # url -> (source, info)
        ex = ThreadPoolExecutor(max_workers=16)
        deadline_at = time.monotonic() + max(8, fetch_deadline)
        host_sems: dict[str, threading.Semaphore] = {}
        for src in active:
            host_sems.setdefault(_host(src.get("url", "")), threading.Semaphore(_PER_HOST))
        try:
            fut_src = {ex.submit(_fetch_feed, src, ua, timeout, deadline_at,
                                 host_sems[_host(src.get("url", ""))]): src
                       for src in active}
            done, not_done = wait(list(fut_src), timeout=max(8, fetch_deadline))
            for fut in done:
                src = fut_src[fut]
                try:
                    items, info = fut.result()
                except Exception as e:
                    items, info = [], {"status": "error", "error": type(e).__name__}
                all_items.extend(items or [])
                outcomes[src.get("url", "")] = (src, info)
            for fut in not_done:
                src = fut_src[fut]
                outcomes[src.get("url", "")] = (src, {
                    "status": "slow", "seconds": float(fetch_deadline),
                    "error": f"skipped: still loading after the {fetch_deadline}s refresh deadline"})
            if not_done:
                _set_status(message=f"{len(not_done)} slow feed(s) skipped this round")
        finally:
            ex.shutdown(wait=False)   # don't block on stragglers; they finish in bg
        # newest first so dedup/UI keep the freshest copy
        all_items.sort(key=lambda a: a.get("published", 0), reverse=True)

        # Store everything in ONE transaction (per-row commits were the main
        # cost). Preload existing ids so "new?" is a set lookup, not a query.
        existing = db.all_ids()
        muted_items: list[dict] = []
        # Items older than the retention window would just be inserted and then
        # pruned again on every refresh (and miscounted as "new"). Skip them.
        cutoff = time.time() - int(settings.get("max_age_days", 14)) * 86400
        new_by_source: dict[str, int] = {}
        for a in all_items:
            if (a.get("published") or 0) < cutoff:
                continue
            rule = classify.mute_match(a, mute)
            if rule:
                muted_count += 1
                if len(muted_items) < _REPORT_CAP:
                    muted_items.append(_report_entry(a, rule))
                continue
            a["tags"] = classify.assign_tags(a, tags_cfg)
            if a.get("type") == "news":
                a["extra"]["cves"] = cves.find_cves(cves.article_text(a))
            db.upsert_article(a, commit=False)
            if a["id"] not in existing:
                existing.add(a["id"])
                new_count += 1
                fresh_articles.append(a)
                new_by_source[a.get("source", "")] = new_by_source.get(a.get("source", ""), 0) + 1
        for url, (src, info) in outcomes.items():
            db.record_feed_health(url, src.get("name", ""), info,
                                  new_by_source.get(src.get("name", ""), 0))
        db.commit()

        # Alerts for genuinely new items (returns (article, keyword) pairs)
        alert_hits: list = []
        try:
            alert_hits = alerts.process(fresh_articles, cfg.get("alerts", {}))
        except Exception:
            pass
        alerted = len(alert_hits)

        # Persist a read-only "what was muted/alerted and why" report
        db.set_meta(_REPORT_KEY, json.dumps({
            "time": time.time(),
            "new": new_count,
            "muted_total": muted_count,
            "alerted_total": alerted,
            "muted": muted_items,
            "alerted": [_report_entry(a, kw) for a, kw in alert_hits[:_REPORT_CAP]],
        }))

        removed = db.prune(int(settings.get("max_age_days", 14)))
        db.set_meta("last_refresh", str(time.time()))
        cves.wake()

        counts = {"new": new_count, "muted": muted_count,
                  "pruned": removed, "alerted": alerted,
                  "sources": len(sources)}
        _set_status(state="idle", last_refresh=time.time(),
                    message="Refreshed", counts=counts)

        # Full-text extraction runs in the background so the dashboard shows
        # feed-complete articles immediately and keeps filling in the rest until
        # EVERY recent item is verified (not just the newest batch).
        threading.Thread(
            target=drain_extraction,
            args=(int(settings.get("prefetch_count", 40)), ua, timeout, tags_cfg),
            name="cybernews-extract", daemon=True,
        ).start()
        return counts
    except Exception as e:  # pragma: no cover
        _set_status(state="error", message=str(e))
        traceback.print_exc()
        return {"error": str(e)}
    finally:
        _refresh_lock.release()


_EMPTY_RESULT = {"content_html": "", "text": "", "word_count": 0,
                 "top_image": "", "fullness": "unknown"}


def _apply_extraction(a: dict, res: dict, tags_cfg: list) -> str:
    """Persist one extraction result. Never leaves an attempted item 'unknown'."""
    fullness = res.get("fullness", "unknown")
    extra = dict(a.get("extra", {}))
    if res.get("content_html"):
        content = res["content_html"]            # sanitised by the extractor
        extra.pop("needs_sanitize", None)
        wc = res.get("word_count", 0)
    else:
        content = a.get("content_html", "")       # keep the (raw, flagged) feed body
        wc = a.get("word_count", 0)
    if fullness == "unknown":
        # site blocked us, timed out, or rendered nothing extractable: mark it
        # 'failed' so the drain moves on (it is retried later, with spacing)
        fullness = "failed"
    if fullness in ("partial", "failed"):
        extra["fallback"] = extract.fallback_links(a["url"])
    else:
        extra.pop("fallback", None)
    extra["cves"] = cves.find_cves(cves.article_text({**a, "content_html": content}))
    db.update_content(a["id"], content, fullness, wc, res.get("top_image", ""),
                      extra, attempted=True)
    merged = dict(a)
    merged["content_html"] = content
    tags = classify.assign_tags(merged, tags_cfg) or a.get("tags", [])
    if tags != a.get("tags"):
        db.update_tags(a["id"], tags)
    return fullness


def _extract_batch(pending: list[dict], ua: str, timeout: int, tags_cfg: list) -> int:
    """Reader-extract one batch of articles concurrently; write results."""
    done = 0

    def work(a):
        try:
            return a, extract.extract_url(a["url"], ua, timeout)
        except Exception:
            return a, dict(_EMPTY_RESULT)

    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(work, a) for a in pending]
        for fut in as_completed(futs):
            try:
                a, res = fut.result()
                _apply_extraction(a, res, tags_cfg)
                done += 1
            except Exception:
                continue
    return done


def extract_pending(limit: int, ua: str, timeout: int, tags_cfg: list) -> int:
    """Extract the newest `limit` unverified items (one batch)."""
    pending = db.articles_pending_extraction(limit)
    if not pending:
        _set_status(extracting=0)
        return 0
    _set_status(extracting=db.count_pending_extraction())
    n = _extract_batch(pending, ua, timeout, tags_cfg)
    _set_status(extracting=db.count_pending_extraction())
    return n


def drain_extraction(batch: int, ua: str, timeout: int, tags_cfg: list,
                     cap: int = 600) -> int:
    """Keep extracting batches until no unverified item remains (bounded).

    This is what ensures every recent article is checked — e.g. PortSwigger,
    whose feed ships only a teaser — rather than just the newest batch.
    """
    batch = max(10, int(batch or 40))
    processed = 0
    seen: set[str] = set()       # hard guarantee: no item is processed twice per drain
    while processed < cap:
        pending = [p for p in db.articles_pending_extraction(batch) if p["id"] not in seen]
        if not pending:
            break
        seen.update(p["id"] for p in pending)
        _set_status(extracting=db.count_pending_extraction())
        processed += _extract_batch(pending, ua, timeout, tags_cfg)
    _set_status(extracting=0)
    cves.wake()          # newly extracted bodies may mention new CVEs
    return processed


def ensure_extracted(article_id: str) -> dict | None:
    """On-demand: make sure a single article is fully extracted (for the reader)."""
    art = db.get_article(article_id)
    if not art:
        return None
    if art["type"] == "video":
        return art
    # Fetch now if never processed, or it failed before and the last attempt is
    # >10 min old (so re-opening a blocked site doesn't wait on it every time).
    retry_failed = art["fullness"] == "failed" and \
        (art.get("last_attempt") or 0) < time.time() - 600
    if art["fullness"] == "unknown" or retry_failed or not art.get("content_html"):
        cfg = config.load()
        s = cfg["settings"]
        try:
            res = extract.extract_url(art["url"], s.get("user_agent"),
                                      int(s.get("request_timeout", 15)))
        except Exception:
            res = dict(_EMPTY_RESULT)
        _apply_extraction(art, res, cfg.get("tags", []))
        art = db.get_article(article_id)
    if art.get("extra", {}).get("needs_sanitize") and art.get("content_html"):
        # raw feed body: sanitise once and persist the clean version
        extra = dict(art.get("extra", {}))
        extra.pop("needs_sanitize", None)
        db.update_content(article_id, sanitize.clean_html(art["content_html"]),
                          art["fullness"], art["word_count"], art.get("top_image", ""), extra)
        art = db.get_article(article_id)
    if art["fullness"] in ("partial", "failed") and "fallback" not in art.get("extra", {}):
        extra = dict(art.get("extra", {}))
        extra["fallback"] = extract.fallback_links(art["url"])
        db.update_content(article_id, art["content_html"], art["fullness"],
                          art["word_count"], art.get("top_image", ""), extra)
        art = db.get_article(article_id)
    return art


# --------------------------- feed building -----------------------------------
def build_feed(params: dict | None = None) -> dict:
    params = params or {}
    cfg = config.load()
    strict = bool(cfg["settings"].get("strict_full_content", True))

    query = (params.get("query") or "").strip().lower()
    ftype = params.get("type") or "all"            # all | news | video
    want_sources = set(params.get("sources") or [])
    tags_in = set(params.get("tags_in") or [])
    tags_out = set(params.get("tags_out") or [])
    bucket = params.get("bucket") or "main"         # main | paywalled
    exploited_only = bool(params.get("exploited"))  # CISA KEV only
    try:
        min_cvss = float(params.get("min_cvss") or 0)
    except (TypeError, ValueError):
        min_cvss = 0.0
    hide_read = bool(params.get("hide_read"))

    bm_ids = db.bookmarked_ids()
    rows = db.list_cards(1000)      # no article bodies: the cards don't need them
    cve_info = db.cve_rows() if any((a.get("extra") or {}).get("cves") for a in rows) else {}

    main: list[dict] = []
    for a in rows:
        if ftype != "all" and a["type"] != ftype:
            continue
        if want_sources and a["source"] not in want_sources:
            continue
        atags = set(a.get("tags", []))
        if tags_in and not (atags & tags_in):
            continue
        if tags_out and (atags & tags_out):
            continue
        if query:
            if query not in (a["title"] + " " + a.get("summary", "")).lower():
                continue

        f = a["fullness"]
        is_main = f in ("full", "video") or (not strict and f == "unknown")
        is_pay = f in ("partial", "failed")   # teaser/paywall, or site blocked the reader
        if bucket == "paywalled" and not is_pay:
            continue
        if bucket == "main" and not is_main:
            continue

        cs = cves.card_summary((a.get("extra") or {}).get("cves") or [], cve_info)
        if exploited_only and not (cs and cs["kev"]):
            continue
        if min_cvss and not (cs and cs["max_cvss"] is not None and cs["max_cvss"] >= min_cvss):
            continue
        if hide_read and a.get("read_at"):
            continue
        card = _card(a, bm_ids)
        card["cve"] = cs
        main.append(card)

    main = classify.dedup(main)

    # counts for the UI: paywalled bucket, exploited stories, unread per tag
    pay_count = sum(1 for a in rows if a["fullness"] in ("partial", "failed"))
    unread_tags: dict[str, int] = {}
    unread_total = 0
    kev_count = 0
    for a in rows:
        if a["fullness"] not in ("full", "video"):
            continue
        if not a.get("read_at"):
            unread_total += 1
            for t in a.get("tags", []):
                unread_tags[t] = unread_tags.get(t, 0) + 1
        ids = (a.get("extra") or {}).get("cves") or []
        if any((cve_info.get(c) or {}).get("kev") for c in ids):
            kev_count += 1
    return {"items": main, "paywalled_count": pay_count, "kev_count": kev_count,
            "unread_total": unread_total, "unread_tags": unread_tags,
            "strict": strict, "status": status()}


def _card(a: dict, bm_ids: set[str]) -> dict:
    return {
        "id": a["id"],
        "url": a["url"],
        "source": a["source"],
        "category": a["category"],
        "type": a["type"],
        "title": a["title"],
        "author": a["author"],
        "summary": a["summary"],
        "top_image": a.get("top_image", ""),
        "published": a.get("published", 0),
        "fullness": a["fullness"],
        "word_count": a.get("word_count", 0),
        "tags": a.get("tags", []),
        "extra": a.get("extra", {}),
        "bookmarked": a["id"] in bm_ids,
        "read": bool(a.get("read_at")),
    }


# --------------------------- feed health -------------------------------------
_HEALTH_ORDER = {"fail": 0, "slow": 1, "warn": 2, "quiet": 3, "never": 4, "ok": 5, "paused": 6}
_FAIL_AFTER = 3            # temporary errors only count as "failing" after N refreshes in a row
_RECENT_OK = 3 * 86400     # ...and only if the feed worked within this window
_ABANDONED = 90 * 86400    # newest post older than this -> feed may be abandoned
_MIN_FULL_SHARE = 0.2      # warn when fewer than 20% of a feed's articles can be shown


def _days(sec: float) -> str:
    d = int(sec // 86400)
    return "today" if d <= 0 else ("1 day ago" if d == 1 else f"{d} days ago")


def _assess(src: dict, h: dict | None, st: dict | None, max_age: int) -> tuple[str, str]:
    """-> (level, plain-English reason)"""
    if src.get("paused"):
        return "paused", "Paused — not fetched on refresh"
    if not h:
        return "never", "Not fetched yet — press Refresh"
    now = time.time()
    status = h.get("last_status")
    err = h.get("error") or status
    if status in ("error", "http_error", "not_a_feed", "blocked"):
        n = h.get("consecutive_failures", 1)
        last_ok = h.get("last_success") or 0
        temporary = status == "blocked" or feeds.is_transient(
            {"status": status, "http": h.get("http"), "error": h.get("error")})
        if temporary and n < _FAIL_AFTER and last_ok and now - last_ok < _RECENT_OK:
            return "warn", (f"Temporary problem: {err} — worked {_days(now - last_ok)}; "
                            f"it will be tried again next refresh")
        times = f" ({n} refreshes in a row)" if n > 1 else ""
        return "fail", f"{err}{times}"
    if status == "slow":
        return "slow", h.get("error") or "Too slow — skipped this round"
    if status == "empty":
        return "warn", "Feed returned no entries"
    st = st or {}
    n = st.get("n") or 0
    if (h.get("entries") or 0) > 0 and n == 0:
        newest = h.get("newest_entry") or 0
        if newest and now - newest > _ABANDONED:
            return "warn", f"Last post {_days(now - newest)} — feed may be abandoned"
        when = f" — last post {_days(now - newest)}" if newest else ""
        return "quiet", f"Working, but nothing new in your {max_age}-day window{when}"
    is_video = src.get("type") == "video"
    blocked = (st.get("failed_n") or 0) + (st.get("partial_n") or 0)
    full = st.get("full_n") or 0
    decided = full + blocked              # ignore items still being checked
    if not is_video and decided >= 5 and full / decided < _MIN_FULL_SHARE:
        return "warn", (f"Only {full} of {decided} articles can be shown in full — the rest are "
                        f"teaser-only or block the reader (they go to Paywalled)")
    reason = "Healthy"
    if blocked and not is_video:
        reason += f" — {full} of {decided} shown in full; {blocked} teaser/blocked go to Paywalled"
    if str(h.get("error", "")).startswith("recovered on retry"):
        reason += f" ({h['error']})"
    return "ok", reason


def feed_health() -> dict:
    cfg = config.load()
    max_age = int(cfg["settings"].get("max_age_days", 14))
    hrows = db.feed_health_rows()
    stats = db.article_stats_by_source()
    out = []
    for src in cfg.get("sources", []):
        url = src.get("url", "")
        h = hrows.get(url)
        st = stats.get(src.get("name", ""), {})
        level, reason = _assess(src, h, st, max_age)
        out.append({
            "name": src.get("name", ""), "url": url, "type": src.get("type", "news"),
            "category": src.get("category", ""), "paused": bool(src.get("paused")),
            "level": level, "reason": reason,
            "last_attempt": (h or {}).get("last_attempt", 0),
            "last_success": (h or {}).get("last_success", 0),
            "http": (h or {}).get("http", 0),
            "entries": (h or {}).get("entries", 0),
            "new_items": (h or {}).get("new_items", 0),
            "seconds": (h or {}).get("seconds", 0),
            "attempts": (h or {}).get("attempts", 0),
            "failures": (h or {}).get("failures", 0),
            "stored": st.get("n") or 0, "full": st.get("full_n") or 0,
            "blocked": (st.get("failed_n") or 0) + (st.get("partial_n") or 0),
            "pending": st.get("unknown_n") or 0, "newest": st.get("newest") or 0,
            "newest_entry": (h or {}).get("newest_entry", 0),
        })
    out.sort(key=lambda r: (_HEALTH_ORDER.get(r["level"], 9), r["name"].lower()))
    summary: dict[str, int] = {}
    for r in out:
        summary[r["level"]] = summary.get(r["level"], 0) + 1
    return {"sources": out, "summary": summary,
            "last_refresh": float(db.get_meta("last_refresh", "0") or 0),
            "deadline": int(cfg["settings"].get("fetch_deadline_seconds", 25))}


def check_feed(url: str) -> dict:
    """Fetch ONE configured feed now (no storing) and report the outcome."""
    cfg = config.load()
    src = next((s for s in cfg.get("sources", []) if s.get("url") == url), None)
    if not src:                    # only feeds already in your config can be tested
        return {"error": "not a configured source"}
    s = cfg["settings"]
    items, info = feeds.fetch_source(src, s.get("user_agent", ""), int(s.get("request_timeout", 15)))
    max_age = int(s.get("max_age_days", 14))
    cutoff = time.time() - max_age * 86400
    info = dict(info)
    info["recent"] = sum(1 for a in items if (a.get("published") or 0) >= cutoff)
    info["sample"] = [a.get("title", "")[:160] for a in items[:3]]
    db.record_feed_health(url, src.get("name", ""), info, 0)
    db.commit()
    return info


# --------------------------- background scheduler ----------------------------
def start_scheduler() -> None:
    global _scheduler_started
    if _scheduler_started:
        return
    _scheduler_started = True

    def loop():
        time.sleep(1.0)
        # Only fetch at startup if the user opted in; otherwise show cached news
        # and wait for a manual Refresh (or the next periodic tick).
        if config.load()["settings"].get("fetch_on_launch", False):
            try:
                refresh()
            except Exception:
                pass
        while True:
            mins = int(config.load()["settings"].get("refresh_minutes", 20))
            time.sleep(max(2, mins) * 60)
            if config.load()["settings"].get("auto_refresh", True):
                try:
                    refresh()
                except Exception:
                    pass

    threading.Thread(target=loop, name="cybernews-scheduler", daemon=True).start()
    cves.start_worker(lambda: config.load()["settings"])
