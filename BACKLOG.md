# CyberNews — Backlog / Roadmap

Ideas agreed as worth doing, kept here so they aren't lost. Every item must keep
the two **core choices**:

1. **Whole articles only** — anything partial stays out of the main feed.
2. **Security first** — never execute anything from a feed or article; render
   untrusted data as text; no remote scripts; nothing leaves the machine unless
   the user explicitly opts in.

Legend: 🟢 local-only (no new network/data exposure) · 🟡 makes outbound requests ·
🔴 sends user data out (opt-in only, needs explicit approval of the destination)

---

## In progress / done

| Feature | Status |
|---|---|
| Clickable "muted / alerts" report (read-only) | ✅ done |
| Refresh performance fix (no re-extraction loop, bounded fetches) | ✅ done |
| Feed health panel | ✅ done |
| CVE badges (CVSS / EPSS / CISA KEV) + "exploited only" filter | ✅ done |
| IOC panel in reader (defanged, copy/CSV only) | ✅ done |
| Read/unread + keyboard shortcuts | ✅ done |
| Feed fixes: one retry for temporary errors, per-host request cap, "temporary" vs "failing" and "quiet" vs "abandoned" in health, bot-check detection, InfoQ → GitHub Blog | ✅ done |
| Bug: YouTube `watch?v=` videos (and HN `item?id=`) all shared one article id — fixed + one-time DB re-key | ✅ done |

### Follow-ups found while building

- **IPv6 + Bitcoin-address + file-path IOCs** 🟢 — skipped in v1 to keep false
  positives low; add with tighter validation.
- **Short-but-complete posts** 🟢 — posts under 180 words (e.g. short SANS ISC
  diaries) are treated as teasers. Loosening this risks letting real teasers into
  the main feed (core choice 1), so it needs a careful rule, e.g. per-source
  "this feed is full-text" trust. Discuss before building.
- **Per-source refresh interval** 🟡 — let slow / rate-limited sites (hnrss.org,
  Check Point's WAF) be fetched less often than the rest.
- **CVE watchlist** 🟢 — alert when a CVE you care about (or any CVE affecting a
  product keyword) lands on KEV or crosses an EPSS threshold.

---

## Backlog

### Reading & discovery

- **Local full-text search (SQLite FTS5)** 🟢
  Search article bodies, not just headlines; saved searches as smart folders.
  *Security:* use parameterised FTS queries only (FTS5 `MATCH` syntax can throw
  on crafted input — catch and fall back to a plain phrase query).

- **Daily Briefing page** 🟢
  Top stories per tag + "N actively exploited CVEs today" + new IOCs, as a
  single morning page. Builds on the CVE and IOC features.

- **"For you" ranking** 🟢
  Re-rank the feed from local signals only (opened, saved, read time, muted
  sources). No profile ever leaves the machine. Explainable: show *why* an item
  ranked high.

- **Reader niceties** 🟢
  Reading time, progress bar, serif/sepia theme, "continue where I left off".

- **Notes & highlights** 🟢
  Highlight passages and attach notes to articles; export to Markdown.
  *Security:* store highlights as text offsets, never as HTML; render notes as
  text only.

### Desktop integration

- **Tray icon + unread badge + global hotkey** 🟢
  Minimise to tray, show unread count, hotkey to open/hide the window.

- **Update checker via GitHub Releases** 🟡
  Check the repo's latest release tag and *notify only*. Never auto-download
  or auto-run an installer; link to the release page in the external browser.
  Verify the tag format strictly.

### Export & automation

- **Daily digest export** 🟢 / 🔴
  - Markdown/HTML file export of the day's briefing — 🟢 local.
  - Optional push to an **n8n webhook** (fits the Wazuh/n8n SOC workflows) — 🔴
    opt-in, destination URL typed by the user, HTTPS only, shows exactly what
    will be sent, payload contains titles/URLs/IOCs only (no history).

### Privacy & hardening

- **App lock / encrypted database** 🟢
  History, bookmarks and reading patterns reveal interests. Options: Windows
  DPAPI-protected key + SQLCipher, or a simple app PIN with DPAPI.

- **Feed-level allow/deny of image hosts** 🟢
  Images are the only remote content the reader loads (tracking pixels are a
  privacy leak). Option to block remote images entirely or allowlist hosts.

### AI (optional)

- **Local-LLM summaries (e.g. Ollama on localhost)** 🟢 if local / 🔴 if cloud
  *Security:* articles may contain prompt-injection text. The summariser must be
  **text-in / text-out only** — no tools, no browsing, no file or shell access —
  and its output rendered as plain text. Cloud LLMs would send article text out:
  not recommended; if ever added, strictly opt-in.

### Phase 2

- **Android app** — reuse the backend logic (Python via BeeWare/Kivy, or port to
  Kotlin) with the same security model: reader extraction, sanitised rendering,
  no in-app web navigation.
