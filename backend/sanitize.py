"""HTML sanitisation - defence in depth.

The reader engine already discards page JavaScript (we never execute it),
but article HTML can still carry <script>, inline event handlers,
javascript: URLs, iframes, forms, etc. We strip all of that before the
content is ever handed to the webview. This is what makes "shellcode / SQLi
in the news can't run" true: the dashboard only ever sees inert markup.
"""
from __future__ import annotations

import re

import bleach

# Tags we allow in rendered article bodies. No <script>, <iframe>, <object>,
# <embed>, <form>, <input>, <style>, <link>, <meta>, <svg>, event handlers.
ALLOWED_TAGS = [
    "p", "br", "hr", "span", "div", "blockquote", "pre", "code", "kbd", "samp",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "ul", "ol", "li", "dl", "dt", "dd",
    "strong", "b", "em", "i", "u", "s", "mark", "sub", "sup", "small",
    "a", "img", "figure", "figcaption",
    "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption",
]

ALLOWED_ATTRS = {
    "a": ["href", "title"],
    "img": ["src", "alt", "title", "width", "height"],
    "td": ["colspan", "rowspan"],
    "th": ["colspan", "rowspan"],
    "*": ["class"],
}

# Only safe URL schemes. Note: we deliberately drop "javascript:", "data:"
# (except images handled below), "vbscript:", "file:" etc.
ALLOWED_PROTOCOLS = ["http", "https", "mailto"]

# Note: inline CSS is removed wholesale because `style` is not in ALLOWED_ATTRS,
# so no separate CSS sanitiser (tinycss2) is required.

_SCRIPTISH = re.compile(r"(?is)<\s*(script|style|iframe|object|embed|form|svg|math).*?</\s*\1\s*>")
_SELFCLOSE = re.compile(r"(?is)<\s*(script|link|meta|base|input)[^>]*>")


def clean_html(html: str) -> str:
    if not html:
        return ""
    # pre-strip the most dangerous blocks before bleach (belt & braces)
    html = _SCRIPTISH.sub("", html)
    html = _SELFCLOSE.sub("", html)
    cleaned = bleach.clean(
        html,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRS,
        protocols=ALLOWED_PROTOCOLS,
        strip=True,
        strip_comments=True,
    )
    return cleaned


_TAG_RE = re.compile(r"(?s)<[^>]+>")


def strip_tags(text: str) -> str:
    """Fast plain-text extraction (regex, no bleach).

    Used for titles/summaries and word counting on the bulk path, where running
    bleach on every one of ~1000 feed items would saturate the CPU. The result
    is plain text that is never rendered as HTML, so it needs no sanitiser.
    """
    if not text:
        return ""
    import html as _html
    return _html.unescape(_TAG_RE.sub(" ", text)).strip()


def clean_text(text: str) -> str:
    """Strip every tag - used for titles / summaries shown in cards."""
    return strip_tags(text)
