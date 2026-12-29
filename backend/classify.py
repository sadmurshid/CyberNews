"""Tagging, keyword muting, and cross-source de-duplication."""
from __future__ import annotations

import re

_word_cache: dict[str, re.Pattern] = {}


def _kw_pattern(keyword: str) -> re.Pattern:
    kw = keyword.lower().strip()
    if kw not in _word_cache:
        # match as a loose substring but respect word-ish boundaries for short kws
        esc = re.escape(kw)
        if kw.isalnum() and len(kw) <= 4:
            pat = re.compile(rf"(?i)\b{esc}\b")
        else:
            pat = re.compile(rf"(?i){esc}")
        _word_cache[kw] = pat
    return _word_cache[kw]


def haystack(article: dict) -> str:
    parts = [
        article.get("title", ""),
        article.get("summary", ""),
        article.get("source", ""),
        article.get("category", ""),
    ]
    # include a slice of the body text if present (cheap)
    body = article.get("content_html", "")
    if body:
        parts.append(re.sub(r"(?s)<[^>]+>", " ", body)[:2000])
    return " ".join(p for p in parts if p).lower()


def assign_tags(article: dict, tags_cfg: list[dict]) -> list[str]:
    text = haystack(article)
    matched: list[str] = []
    for tag in tags_cfg:
        name = tag.get("name")
        if not name:
            continue
        for kw in tag.get("keywords", []):
            if _kw_pattern(kw).search(text):
                matched.append(name)
                break
    return matched


def mute_match(article: dict, mute_list: list[str]) -> str | None:
    """Return the first mute rule that matches this article, or None."""
    text = haystack(article)
    for rule in mute_list or []:
        rule = (rule or "").strip()
        if not rule:
            continue
        if rule.startswith("re:"):
            try:
                if re.search(rule[3:], text):
                    return rule
            except re.error:
                continue
        else:
            if rule.lower() in text:
                return rule
    return None


def is_muted(article: dict, mute_list: list[str]) -> bool:
    return mute_match(article, mute_list) is not None


def _fields(article: dict) -> list[tuple[str, str]]:
    from .sanitize import strip_tags  # local import: avoid import-time cycles
    body = strip_tags(article.get("content_html", "") or "")[:4000]
    return [
        ("title", article.get("title", "") or ""),
        ("summary", article.get("summary", "") or ""),
        ("source", article.get("source", "") or ""),
        ("category", article.get("category", "") or ""),
        ("body", body),
    ]


def explain_match(article: dict, rule: str) -> dict | None:
    """Explain WHY a rule/keyword matched: which field, the matched text, and
    a short plain-text snippet around it. Output is plain text only."""
    rule = (rule or "").strip()
    if not rule:
        return None
    try:
        pat = re.compile(rule[3:], re.I) if rule.startswith("re:") \
            else re.compile(re.escape(rule), re.I)
    except re.error:
        return None
    for field, text in _fields(article):
        m = pat.search(text)
        if m and m.group(0):
            s, e = max(0, m.start() - 70), min(len(text), m.end() + 70)
            snippet = " ".join(text[s:e].split())
            snippet = ("…" if s > 0 else "") + snippet + ("…" if e < len(text) else "")
            return {"field": field, "match": m.group(0)[:120], "snippet": snippet[:400]}
    return None


_NORM_RE = re.compile(r"[^a-z0-9]+")


def _norm_title(title: str) -> str:
    t = _NORM_RE.sub(" ", (title or "").lower()).strip()
    # collapse to the significant words to catch minor rewording
    words = [w for w in t.split() if len(w) > 2]
    return " ".join(words[:12])


def dedup(articles: list[dict]) -> list[dict]:
    """Collapse the same story across sources.

    Keeps the first occurrence (callers pass newest/priority first) and records
    the duplicate sources under extra['also_on'].
    """
    seen_url: dict[str, dict] = {}
    seen_title: dict[str, dict] = {}
    result: list[dict] = []
    for a in articles:
        from .extract import canonical_url  # local import to avoid cycle at import time
        cu = canonical_url(a.get("url", ""))
        nt = _norm_title(a.get("title", ""))
        keeper = seen_url.get(cu) or (seen_title.get(nt) if nt else None)
        if keeper is not None:
            also = keeper["extra"].setdefault("also_on", [])
            label = a.get("source", "")
            if label and label != keeper.get("source") and label not in also:
                also.append(label)
            continue
        seen_url[cu] = a
        if nt:
            seen_title[nt] = a
        result.append(a)
    return result
