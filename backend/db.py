"""SQLite persistence: article cache, read history, bookmark folders.

A single connection guarded by a lock (pywebview calls arrive on a few
threads; SQLite with check_same_thread=False + a lock is plenty here).
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any, Iterable

from . import paths

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None


SCHEMA = """
CREATE TABLE IF NOT EXISTS articles (
    id            TEXT PRIMARY KEY,      -- sha1 of canonical url
    url           TEXT NOT NULL,
    source        TEXT,
    category      TEXT,
    type          TEXT,                  -- news | video
    title         TEXT,
    author        TEXT,
    summary       TEXT,
    content_html  TEXT,                  -- sanitised full text (news) or ''
    top_image     TEXT,
    published     REAL,                  -- epoch seconds
    fetched       REAL,
    fullness      TEXT,                  -- full | partial | failed | unknown | video
    word_count    INTEGER DEFAULT 0,
    tags          TEXT DEFAULT '[]',     -- json array
    extra         TEXT DEFAULT '{}',     -- json object (video_id, thumbnail, fallback_url...)
    extract_attempts INTEGER DEFAULT 0,  -- how many times full-text extraction ran
    last_attempt  REAL DEFAULT 0         -- epoch of the last extraction attempt
);
CREATE INDEX IF NOT EXISTS idx_articles_pub ON articles(published DESC);

CREATE TABLE IF NOT EXISTS history (
    article_id TEXT,
    url        TEXT,
    title      TEXT,
    source     TEXT,
    opened_at  REAL
);
CREATE INDEX IF NOT EXISTS idx_history_time ON history(opened_at DESC);

CREATE TABLE IF NOT EXISTS folders (
    name       TEXT PRIMARY KEY,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS bookmarks (
    article_id TEXT,
    folder     TEXT,
    url        TEXT,
    title      TEXT,
    source     TEXT,
    added_at   REAL,
    PRIMARY KEY (article_id, folder)
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- per-source fetch outcomes (feed-health panel)
CREATE TABLE IF NOT EXISTS feed_health (
    url                  TEXT PRIMARY KEY,
    name                 TEXT,
    last_attempt         REAL DEFAULT 0,
    last_success         REAL DEFAULT 0,
    last_status          TEXT DEFAULT '',   -- ok|empty|http_error|not_a_feed|error|slow
    http                 INTEGER DEFAULT 0,
    error                TEXT DEFAULT '',
    entries              INTEGER DEFAULT 0,
    new_items            INTEGER DEFAULT 0,
    seconds              REAL DEFAULT 0,
    consecutive_failures INTEGER DEFAULT 0,
    attempts             INTEGER DEFAULT 0,
    failures             INTEGER DEFAULT 0,
    last_new             REAL DEFAULT 0,     -- last time this feed produced a new item
    newest_entry         REAL DEFAULT 0      -- date of the newest post the feed listed
);

-- cached CVE intelligence (NVD CVSS, FIRST EPSS, CISA KEV)
CREATE TABLE IF NOT EXISTS cve_info (
    cve            TEXT PRIMARY KEY,
    cvss           REAL,                -- NULL = unknown / not yet scored
    severity       TEXT DEFAULT '',
    vector         TEXT DEFAULT '',
    description    TEXT DEFAULT '',
    epss           REAL,                -- probability 0..1
    epss_pct       REAL,                -- percentile 0..1
    kev            INTEGER DEFAULT 0,
    kev_added      TEXT DEFAULT '',
    kev_ransomware TEXT DEFAULT '',
    nvd_checked    REAL DEFAULT 0,
    epss_checked   REAL DEFAULT 0
);
"""


def init() -> None:
    global _conn
    with _lock:
        paths.ensure_dirs()
        _conn = sqlite3.connect(str(paths.DB_PATH), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(SCHEMA)
        # migrate older databases: add extraction-attempt tracking columns
        cols = {r["name"] for r in _conn.execute("PRAGMA table_info(articles)")}
        if "extract_attempts" not in cols:
            _conn.execute("ALTER TABLE articles ADD COLUMN extract_attempts INTEGER DEFAULT 0")
        if "last_attempt" not in cols:
            _conn.execute("ALTER TABLE articles ADD COLUMN last_attempt REAL DEFAULT 0")
        fh_cols = {r["name"] for r in _conn.execute("PRAGMA table_info(feed_health)")}
        if "newest_entry" not in fh_cols:
            _conn.execute("ALTER TABLE feed_health ADD COLUMN newest_entry REAL DEFAULT 0")
        if _meta_raw("id_scheme") != "2":
            _rekey_query_urls()
            _conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('id_scheme', '2')")
        if "read_at" not in cols:
            _conn.execute("ALTER TABLE articles ADD COLUMN read_at REAL DEFAULT 0")
            # anything already opened (history) counts as read
            _conn.execute("UPDATE articles SET read_at = COALESCE((SELECT MAX(opened_at) "
                          "FROM history h WHERE h.article_id = articles.id), 0)")
        # default bookmark folder
        _conn.execute(
            "INSERT OR IGNORE INTO folders(name, created_at) VALUES(?, ?)",
            ("Read later", time.time()),
        )
        _conn.commit()


def _meta_raw(key: str) -> str | None:
    row = _conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def _rekey_query_urls() -> None:
    """One-time fix for the old id scheme, which ignored the query string, so
    every youtube.com/watch?v=… video (and HN item?id=…) shared ONE id: one
    row got overwritten again and again with mixed-up url/title. Re-key such
    rows with the new canonical id. Unbookmarked collapsed rows are simply
    dropped — the next refresh stores each item properly. Bookmarked ones are
    kept and moved to their correct id."""
    from .extract import article_id          # local: avoid import cycle
    ids = {r["id"] for r in _conn.execute("SELECT id FROM articles")}
    marked = {r["article_id"] for r in _conn.execute("SELECT DISTINCT article_id FROM bookmarks")}
    for r in _conn.execute("SELECT id, url FROM articles WHERE url LIKE '%?%'").fetchall():
        old, new = r["id"], article_id(r["url"])
        if new == old:
            continue
        if old in marked and new not in ids:
            _conn.execute("UPDATE articles SET id=? WHERE id=?", (new, old))
            ids.add(new)
        else:
            _conn.execute("DELETE FROM articles WHERE id=?", (old,))
        ids.discard(old)
    # history / bookmarks keep their own url: recompute each id from it
    for tbl in ("history", "bookmarks"):
        for r in _conn.execute(f"SELECT DISTINCT article_id, url FROM {tbl} "
                               "WHERE url LIKE '%?%'").fetchall():
            new = article_id(r["url"] or "")
            if new != r["article_id"]:
                _conn.execute(f"UPDATE OR IGNORE {tbl} SET article_id=? "
                              "WHERE article_id=? AND url=?", (new, r["article_id"], r["url"]))


def _c() -> sqlite3.Connection:
    assert _conn is not None, "db.init() not called"
    return _conn


# ----------------------------- articles --------------------------------------
def all_ids() -> set[str]:
    with _lock:
        rows = _c().execute("SELECT id FROM articles").fetchall()
        return {r["id"] for r in rows}


def commit() -> None:
    with _lock:
        _c().commit()


def upsert_article(a: dict[str, Any], commit: bool = True) -> None:
    with _lock:
        _c().execute(
            """INSERT INTO articles
               (id,url,source,category,type,title,author,summary,content_html,
                top_image,published,fetched,fullness,word_count,tags,extra)
               VALUES (:id,:url,:source,:category,:type,:title,:author,:summary,
                       :content_html,:top_image,:published,:fetched,:fullness,
                       :word_count,:tags,:extra)
               ON CONFLICT(id) DO UPDATE SET
                 title=excluded.title, summary=excluded.summary,
                 fetched=excluded.fetched,
                 top_image=COALESCE(NULLIF(excluded.top_image,''), articles.top_image),
                 -- Once an article has been processed (extracted / judged), a
                 -- feed refresh must NOT overwrite it with the feed's teaser.
                 -- Only still-'unknown' rows take the fresh feed values.
                 content_html=CASE WHEN articles.fullness='unknown'
                              THEN excluded.content_html ELSE articles.content_html END,
                 fullness=CASE WHEN articles.fullness='unknown'
                              THEN excluded.fullness ELSE articles.fullness END,
                 word_count=CASE WHEN articles.fullness='unknown'
                              THEN excluded.word_count ELSE articles.word_count END,
                 extra=CASE WHEN articles.fullness='unknown'
                              THEN excluded.extra ELSE articles.extra END,
                 tags=CASE WHEN articles.fullness='unknown'
                              THEN excluded.tags ELSE articles.tags END
            """,
            {
                "id": a["id"],
                "url": a["url"],
                "source": a.get("source", ""),
                "category": a.get("category", ""),
                "type": a.get("type", "news"),
                "title": a.get("title", ""),
                "author": a.get("author", ""),
                "summary": a.get("summary", ""),
                "content_html": a.get("content_html", ""),
                "top_image": a.get("top_image", ""),
                "published": float(a.get("published") or 0.0),
                "fetched": float(a.get("fetched") or time.time()),
                "fullness": a.get("fullness", "unknown"),
                "word_count": int(a.get("word_count") or 0),
                "tags": json.dumps(a.get("tags", [])),
                "extra": json.dumps(a.get("extra", {})),
            },
        )
        if commit:
            _c().commit()


def article_exists(article_id: str) -> bool:
    with _lock:
        row = _c().execute("SELECT 1 FROM articles WHERE id=?", (article_id,)).fetchone()
        return row is not None


def get_article(article_id: str) -> dict | None:
    with _lock:
        row = _c().execute("SELECT * FROM articles WHERE id=?", (article_id,)).fetchone()
        return _row_to_article(row) if row else None


def update_content(article_id: str, content_html: str, fullness: str,
                   word_count: int, top_image: str = "", extra: dict | None = None,
                   attempted: bool = False) -> None:
    """Write extraction results. attempted=True records an extraction attempt
    (count + timestamp) so failures are not retried in a tight loop."""
    att_sql = ", extract_attempts=COALESCE(extract_attempts,0)+1, last_attempt=?" if attempted else ""
    att_args = (time.time(),) if attempted else ()
    with _lock:
        if extra is None:
            _c().execute(
                "UPDATE articles SET content_html=?, fullness=?, word_count=?, "
                "top_image=COALESCE(NULLIF(?,''), top_image)" + att_sql + " WHERE id=?",
                (content_html, fullness, word_count, top_image, *att_args, article_id),
            )
        else:
            _c().execute(
                "UPDATE articles SET content_html=?, fullness=?, word_count=?, "
                "top_image=COALESCE(NULLIF(?,''), top_image), extra=?" + att_sql + " WHERE id=?",
                (content_html, fullness, word_count, top_image, json.dumps(extra),
                 *att_args, article_id),
            )
        _c().commit()


def update_tags(article_id: str, tags: list[str]) -> None:
    with _lock:
        _c().execute("UPDATE articles SET tags=? WHERE id=?", (json.dumps(tags), article_id))
        _c().commit()


# Columns the dashboard cards need (everything except the heavy article body).
_CARD_COLS = ("id,url,source,category,type,title,author,summary,top_image,"
              "published,fetched,fullness,word_count,tags,extra,read_at")


# ----------------------------- read state ------------------------------------
def set_read(article_ids: list[str], read: bool = True) -> int:
    ids = [i for i in (article_ids or []) if isinstance(i, str)][:5000]
    if not ids:
        return 0
    with _lock:
        ts = time.time() if read else 0
        n = 0
        for chunk in range(0, len(ids), 500):
            part = ids[chunk:chunk + 500]
            q = ",".join("?" * len(part))
            n += _c().execute(f"UPDATE articles SET read_at=? WHERE id IN ({q})",
                              (ts, *part)).rowcount
        _c().commit()
        return n


def update_extra(article_id: str, extra: dict) -> None:
    with _lock:
        _c().execute("UPDATE articles SET extra=? WHERE id=?", (json.dumps(extra), article_id))
        _c().commit()


def articles_missing_cve_scan(limit: int = 2000) -> list[dict]:
    with _lock:
        rows = _c().execute(
            "SELECT id,title,summary,content_html,extra FROM articles "
            "WHERE type='news' AND extra NOT LIKE '%\"cves\"%' LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_article(r) for r in rows]


# ----------------------------- feed health -----------------------------------
def record_feed_health(url: str, name: str, info: dict, new_items: int) -> None:
    ok = info.get("status") in ("ok", "empty")
    now = time.time()
    with _lock:
        _c().execute(
            """INSERT INTO feed_health(url,name,last_attempt,last_success,last_status,http,
                   error,entries,new_items,seconds,consecutive_failures,attempts,failures,last_new,
                   newest_entry)
               VALUES(:url,:name,:now,:succ,:st,:http,:err,:ent,:new,:sec,:cf,1,:f,:ln,:newest)
               ON CONFLICT(url) DO UPDATE SET
                 name=:name, last_attempt=:now,
                 last_success=CASE WHEN :ok THEN :now ELSE feed_health.last_success END,
                 last_status=:st, http=:http, error=:err,
                 entries=CASE WHEN :ok THEN :ent ELSE feed_health.entries END,
                 new_items=:new, seconds=:sec,
                 consecutive_failures=CASE WHEN :ok THEN 0
                                      ELSE feed_health.consecutive_failures+1 END,
                 attempts=feed_health.attempts+1,
                 failures=feed_health.failures+(CASE WHEN :ok THEN 0 ELSE 1 END),
                 last_new=CASE WHEN :new>0 THEN :now ELSE feed_health.last_new END,
                 newest_entry=CASE WHEN :ok AND :newest>0 THEN :newest
                                   ELSE feed_health.newest_entry END""",
            {"url": url, "name": name, "now": now, "succ": now if ok else 0, "ok": 1 if ok else 0,
             "st": info.get("status", "error"), "http": int(info.get("http") or 0),
             "err": (info.get("error") or "")[:200], "ent": int(info.get("entries") or 0),
             "new": int(new_items or 0), "sec": float(info.get("seconds") or 0),
             "cf": 0 if ok else 1, "f": 0 if ok else 1, "ln": now if new_items else 0,
             "newest": float(info.get("newest") or 0) if ok else 0.0},
        )


def feed_health_rows() -> dict[str, dict]:
    with _lock:
        rows = _c().execute("SELECT * FROM feed_health").fetchall()
        return {r["url"]: dict(r) for r in rows}


def article_stats_by_source() -> dict[str, dict]:
    with _lock:
        rows = _c().execute(
            "SELECT source, COUNT(*) n, "
            "SUM(fullness IN ('full','video')) full_n, "
            "SUM(fullness='partial') partial_n, SUM(fullness='failed') failed_n, "
            "SUM(fullness='unknown') unknown_n, MAX(published) newest "
            "FROM articles GROUP BY source").fetchall()
        return {r["source"]: dict(r) for r in rows}


# ----------------------------- CVE cache -------------------------------------
def cve_rows(cves: list[str] | None = None) -> dict[str, dict]:
    with _lock:
        if cves is None:
            rows = _c().execute("SELECT * FROM cve_info").fetchall()
        else:
            out = []
            for i in range(0, len(cves), 500):
                part = cves[i:i + 500]
                out += _c().execute(
                    f"SELECT * FROM cve_info WHERE cve IN ({','.join('?' * len(part))})",
                    part).fetchall()
            rows = out
        return {r["cve"]: dict(r) for r in rows}


def ensure_cves(cves: list[str]) -> None:
    if not cves:
        return
    with _lock:
        _c().executemany("INSERT OR IGNORE INTO cve_info(cve) VALUES(?)", [(c,) for c in cves])
        _c().commit()


def update_cve(cve: str, **fields) -> None:
    allowed = {"cvss", "severity", "vector", "description", "epss", "epss_pct", "kev",
               "kev_added", "kev_ransomware", "nvd_checked", "epss_checked"}
    fields = {k: v for k, v in fields.items() if k in allowed}
    if not fields:
        return
    sets = ",".join(f"{k}=?" for k in fields)       # keys are from the allowlist above
    with _lock:
        _c().execute(f"INSERT OR IGNORE INTO cve_info(cve) VALUES(?)", (cve,))
        _c().execute(f"UPDATE cve_info SET {sets} WHERE cve=?", (*fields.values(), cve))
        _c().commit()


def set_kev_flags(kev: dict[str, dict]) -> None:
    """Replace KEV flags from the catalog: kev = {cve: {added, ransomware}}."""
    with _lock:
        c = _c()
        c.execute("UPDATE cve_info SET kev=0")
        c.executemany(
            "UPDATE cve_info SET kev=1, kev_added=?, kev_ransomware=? WHERE cve=?",
            [(v.get("added", ""), v.get("ransomware", ""), k) for k, v in kev.items()])
        c.commit()


def list_cards(limit: int = 1000) -> list[dict]:
    with _lock:
        rows = _c().execute(
            f"SELECT {_CARD_COLS} FROM articles ORDER BY published DESC, fetched DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row_to_article(r) for r in rows]


def list_articles(limit: int = 500) -> list[dict]:
    with _lock:
        rows = _c().execute(
            "SELECT * FROM articles ORDER BY published DESC, fetched DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row_to_article(r) for r in rows]


# An item needs extraction if it was never processed ('unknown'), or it failed
# before but is due a retry: at most 3 attempts, spaced >= 6 hours apart. The
# spacing also guarantees a single drain can never re-pick the same item.
RETRY_MAX_ATTEMPTS = 3
RETRY_SPACING_SECONDS = 6 * 3600
_PENDING_SQL = (
    "type='news' AND (fullness='unknown' OR "
    "(fullness='failed' AND COALESCE(extract_attempts,0) < ? AND COALESCE(last_attempt,0) < ?))"
)


def _pending_args() -> tuple:
    return (RETRY_MAX_ATTEMPTS, time.time() - RETRY_SPACING_SECONDS)


def articles_pending_extraction(limit: int) -> list[dict]:
    with _lock:
        rows = _c().execute(
            f"SELECT * FROM articles WHERE {_PENDING_SQL} ORDER BY published DESC LIMIT ?",
            (*_pending_args(), limit),
        ).fetchall()
        return [_row_to_article(r) for r in rows]


def count_pending_extraction() -> int:
    with _lock:
        row = _c().execute(
            f"SELECT COUNT(*) c FROM articles WHERE {_PENDING_SQL}", _pending_args()
        ).fetchone()
        return int(row["c"]) if row else 0


def prune(max_age_days: int) -> int:
    cutoff = time.time() - max_age_days * 86400
    with _lock:
        cur = _c().execute(
            "DELETE FROM articles WHERE COALESCE(NULLIF(published,0), fetched) < ? "
            "AND id NOT IN (SELECT article_id FROM bookmarks)",
            (cutoff,),
        )
        _c().commit()
        return cur.rowcount


def _row_to_article(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["tags"] = json.loads(d.get("tags") or "[]")
    d["extra"] = json.loads(d.get("extra") or "{}")
    return d


# ----------------------------- history ---------------------------------------
def add_history(a: dict) -> None:
    with _lock:
        _c().execute(
            "INSERT INTO history(article_id,url,title,source,opened_at) VALUES(?,?,?,?,?)",
            (a.get("id"), a.get("url"), a.get("title"), a.get("source"), time.time()),
        )
        _c().commit()


def list_history(limit: int = 300) -> list[dict]:
    with _lock:
        rows = _c().execute(
            "SELECT article_id,url,title,source,MAX(opened_at) opened_at "
            "FROM history GROUP BY url ORDER BY opened_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def clear_history() -> None:
    with _lock:
        _c().execute("DELETE FROM history")
        _c().commit()


# ----------------------------- bookmarks / folders ---------------------------
def list_folders() -> list[dict]:
    with _lock:
        rows = _c().execute(
            "SELECT f.name, f.created_at, "
            "(SELECT COUNT(*) FROM bookmarks b WHERE b.folder=f.name) AS count "
            "FROM folders f ORDER BY f.created_at",
        ).fetchall()
        return [dict(r) for r in rows]


def add_folder(name: str) -> None:
    name = (name or "").strip()
    if not name:
        return
    with _lock:
        _c().execute("INSERT OR IGNORE INTO folders(name,created_at) VALUES(?,?)",
                     (name, time.time()))
        _c().commit()


def delete_folder(name: str) -> None:
    with _lock:
        _c().execute("DELETE FROM bookmarks WHERE folder=?", (name,))
        _c().execute("DELETE FROM folders WHERE name=?", (name,))
        _c().commit()


def add_bookmark(a: dict, folder: str) -> None:
    folder = (folder or "Read later").strip() or "Read later"
    add_folder(folder)
    with _lock:
        _c().execute(
            "INSERT OR REPLACE INTO bookmarks(article_id,folder,url,title,source,added_at) "
            "VALUES(?,?,?,?,?,?)",
            (a.get("id"), folder, a.get("url"), a.get("title"), a.get("source"), time.time()),
        )
        _c().commit()


def remove_bookmark(article_id: str, folder: str | None = None) -> None:
    with _lock:
        if folder:
            _c().execute("DELETE FROM bookmarks WHERE article_id=? AND folder=?",
                         (article_id, folder))
        else:
            _c().execute("DELETE FROM bookmarks WHERE article_id=?", (article_id,))
        _c().commit()


def list_bookmarks(folder: str | None = None) -> list[dict]:
    with _lock:
        if folder:
            rows = _c().execute(
                "SELECT * FROM bookmarks WHERE folder=? ORDER BY added_at DESC", (folder,)
            ).fetchall()
        else:
            rows = _c().execute(
                "SELECT * FROM bookmarks ORDER BY added_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]


def bookmarked_ids() -> set[str]:
    with _lock:
        rows = _c().execute("SELECT DISTINCT article_id FROM bookmarks").fetchall()
        return {r["article_id"] for r in rows}


# ----------------------------- meta ------------------------------------------
def set_meta(key: str, value: str) -> None:
    with _lock:
        _c().execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, value))
        _c().commit()


def get_meta(key: str, default: str | None = None) -> str | None:
    with _lock:
        row = _c().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default
