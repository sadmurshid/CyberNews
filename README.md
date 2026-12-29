# CyberNews

A private, **security-first** news dashboard for Windows. It aggregates your
chosen feeds (cybersecurity by default, plus dev / cloud / movies), shows them
in a Google-News-style card UI, and lets you **read the full article inside the
app** — never a page that can run ads, pop-ups, redirects, or shellcode.

Built for the way you work: pentest / VAPT, firmware RE, SOC + Wazuh/n8n, with
software-dev, cloud, and movie feeds ready to toggle on.

---

## Why it's safe by design

The core requirement was *security first, full content only*. This app meets
that by **construction**, not by a blockable filter list:

1. **No page JavaScript ever runs.** Instead of embedding a browser, the backend
   fetches each article's HTML and extracts only the main text + images
   (`trafilatura`). There is no runtime for ads, trackers, pop-ups, redirects,
   or any `shellcode` / `SQLi` / inline `<script>` embedded in a page.
2. **Everything is sanitised** (`backend/sanitize.py`): `<script>`, `<iframe>`,
   `<form>`, `on*=` handlers, `javascript:`/`data:` script URLs, and inline CSS
   are stripped before the content reaches the window.
3. **Strict Content-Security-Policy** in `web/index.html`: `default-src 'none'`,
   no inline scripts, no frames, no form posts — a second wall around the UI.
4. **Full-content-only** (`strict_full_content`, default ON): articles that only
   returned a teaser/paywall are detected and moved to a separate **Paywalled**
   bucket instead of cluttering the dashboard.
5. **The only path to the live web** is the "Open original ↗" button, which
   launches *your real browser* — nothing untrusted renders in-app.

> You never need to run anything a news item tells you to. Code in an article is
> shown as inert, non-executable text.

---

## Features

| Your request | How it's delivered |
|---|---|
| Google/MS-News-style GUI, double-click / startup | pywebview chromeless window; `run.bat`, silent `.vbs`, `Add to Startup.ps1` |
| Tag filter in / out | Sidebar tag chips: **click = include, right-click = exclude** |
| Only non-paywalled, full news | Reader extraction + paywall detection → Paywalled bucket |
| Built-in ad-block | No JS execution = no ads to block (stronger than a filter list) |
| Block pop-ups / redirects | Same: nothing from the page runs |
| Learns your preferences | Default tags/sources seeded from your security profile & CV |
| Modifiable (add cloud/dev/movies) | `config/config.yaml` + full in-app Settings editor |
| Filter by type / media | Top bar All/News/Video; sidebar per-source chips |
| Background load, drop violations | Scheduler fetches + verifies in the background; only clean/full items surface |
| History + bookmarks + folders | SQLite history; bookmark folders ("Read later" + your own) |
| Medium → Freedium | Paywalled reader shows Freedium (Medium), archive.today, reader-proxy buttons |
| **Extras you picked** | Keyword **mute** + cross-source **dedup**, **priority desktop alerts**, **universal paywall fallback**, **dark mode + OPML** import/export |
| Why was it muted / alerted? | Click the **N muted / N alerts** counts → read-only report (rule + matched text) |
| Feed health | 🩺 panel: per-feed status, error reason, last success, speed, blocked-article ratio; **Test now** and **Pause**. Temporary errors are retried once and only count as *failing* after 3 refreshes in a row; quiet blogs are told apart from abandoned feeds; anti-bot challenges are reported, never solved |
| CVE intelligence | **CVSS** (NVD), **EPSS** (FIRST), **CISA KEV** badges on cards; 🔥 **Exploited** filter; CVE panel in the reader. Sends CVE ids only |
| IOC extraction | Reader panel with hashes, IPs, domains, URLs, emails, CVEs, ATT&CK ids — **defanged**, copy / formula-safe CSV only, never resolved |
| Read / unread + shortcuts | Unread counts per tag, **Unread** filter, mark-all-read with undo; `j/k o s m v u e / r 1-6 ?` |

Planned work lives in [BACKLOG.md](BACKLOG.md).

---

## Run it

Clone and launch — no manual setup needed:

```bat
git clone https://github.com/sadmurshid/CyberNews.git
cd CyberNews
run.bat
```

First launch creates a private `.venv`, installs dependencies (~1–2 min), seeds
`config/config.yaml` from `config.example.yaml`, then opens the window. After
that it starts instantly.

- **Silent launch (no console):** `Launch CyberNews (silent).vbs`
- **Start at login:** right-click `Add to Startup.ps1` → *Run with PowerShell*
  (remove later with `-Remove`).
- **Standalone .exe:** `build.ps1` → `dist\CyberNews\CyberNews.exe`.

**Requirements:** Windows 10/11 with Python 3.10+ on PATH, and the WebView2
runtime (already present on Win11; on Win10 install "Microsoft Edge WebView2
Runtime" if the window is blank).

---

## Make it yours

Everything is in **`config/config.yaml`** — your private, git-ignored config,
created from **`config.example.yaml`** on first run (edit either, or use the
in-app **Settings** tab):

- **`sources:`** — add any RSS/Atom URL. YouTube channels use
  `https://www.youtube.com/feeds/videos.xml?channel_id=<ID>`.
- **`tags:`** — a tag matches when any keyword appears in an item. Add
  `Cloud Security`, `Software Dev`, `Movies` (already included) or your own.
- **`mute:`** — hide junk; prefix a line with `re:` for a regex.
- **`alerts:`** — desktop toast when fresh items hit your watch keywords
  (Wazuh, Burp, Flipper, "actively exploited", …).
- **`settings:`** — refresh interval, strict mode, theme, prefetch count.

Changes apply on the next refresh (or hit **⟳ Refresh**). The **Advanced** panel
in Settings edits the raw YAML with validation, or opens it in your editor.

---

## Architecture

```
app.py                     # entry: window + background scheduler
backend/
  paths.py                 # source vs. frozen paths, data dir
  config.py                # load/save YAML, defaults
  db.py                    # SQLite: cache, history, bookmarks, folders
  feeds.py                 # feedparser -> normalised articles (RSS/Atom/YouTube)
  extract.py               # reader extraction + paywall detection + fallbacks
  sanitize.py              # HTML allow-list sanitiser (bleach)
  classify.py              # tagging, keyword mute, cross-source dedup
  alerts.py                # priority desktop notifications (plyer)
  opml.py                  # OPML import/export
  service.py               # refresh pipeline, on-demand extract, feed builder
  api.py                   # window.pywebview.api.* bridge
web/                       # the dashboard (index.html / styles.css / app.js)
config/config.example.yaml # shipped template (seeds config.yaml)
config/config.yaml         # YOUR live config (git-ignored, created on first run)
data/                      # SQLite db: cache/history/bookmarks (git-ignored)
```

Data flow: **scheduler → feeds.parse_source → mute/tag → SQLite → background
reader-extract + paywall check → build_feed → UI**. The dashboard only shows
items verified as full (or videos); partial ones wait in the Paywalled bucket
with fallback links.

---

## Phase 2 — Android (planned)

The whole `backend/` is pure Python with no desktop dependency except the
window host. For mobile, the plan is to run the same `feeds` / `extract` /
`sanitize` / `classify` logic behind a small **FastAPI** service (or on-device
via Chaquopy) and point a React Native / Flutter client at the same
`config.yaml` + article schema. The reader-extraction security model carries
over unchanged.

---

## Notes & limits

- A few default sources (especially YouTube channel IDs and some publisher
  feeds) are examples — edit them in Settings to your taste.
- Extraction quality varies by site; `trafilatura` is strong but not perfect.
  If something full is mis-flagged as partial, it still sits one click away in
  the Paywalled bucket.
- The "reader proxy" fallback (`r.jina.ai`) sends the URL to a third party, so
  it is offered, never used automatically. Freedium/archive are one click too.
- All data is local (SQLite + YAML). Nothing about you is sent anywhere except
  when you click a fallback/original link, which opens your own browser.

---

## Contributing

Issues and PRs welcome — new source presets, extraction fixes, and the Phase 2
Android work especially. Keep the core rule intact: **article content is
reader-extracted and sanitised; the app never executes a remote page's
JavaScript.**

## License

Copyright (C) 2026 Sad Murshid Khan Adon.

CyberNews is free software: you can redistribute it and/or modify it under the
terms of the **GNU General Public License v3.0** as published by the Free
Software Foundation. It is distributed in the hope that it will be useful, but
**WITHOUT ANY WARRANTY**; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See the full text in [`LICENSE`](LICENSE).
