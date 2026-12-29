/* CyberNews dashboard - vanilla JS front-end.
 * Talks to Python via window.pywebview.api.*  (see backend/api.py).
 * Article bodies arrive already sanitised; we still build all of our own UI
 * with textContent (never innerHTML) except for the one sanitised body block.
 */
"use strict";

const state = {
  view: "feed",
  type: "all",
  query: "",
  tagsIn: new Set(),
  tagsOut: new Set(),
  sources: new Set(),
  bucket: "main",
  tags: [],
  allSources: [],
  settings: {},
  alerts: {},
  mute: [],
  exploited: false,     // CISA KEV only
  hideRead: false,      // unread only
  items: [],            // cards currently shown (for keyboard nav / mark-all)
  selId: null,          // keyboard-selected card id
};

let apiReady = false;
const pending = [];

function api(method, ...args) {
  return new Promise((resolve, reject) => {
    const run = () => {
      try {
        const p = window.pywebview.api[method](...args);
        Promise.resolve(p).then(resolve).catch(reject);
      } catch (e) { reject(e); }
    };
    if (apiReady) run(); else pending.push(run);
  });
}

window.addEventListener("pywebviewready", () => {
  apiReady = true;
  pending.splice(0).forEach((fn) => fn());
});

/* ----------------------------- helpers ---------------------------------- */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k === "html") n.innerHTML = v;          // only for pre-sanitised content
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (k === "style") n.style.cssText = v;
    else if (v !== null && v !== undefined) n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid == null) continue;
    n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return n;
}

function relTime(epoch) {
  if (!epoch) return "";
  const s = Math.max(0, Date.now() / 1000 - epoch);
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  if (s < 604800) return Math.floor(s / 86400) + "d ago";
  return new Date(epoch * 1000).toLocaleDateString();
}

function tagColor(name) {
  const t = state.tags.find((t) => t.name === name);
  return t ? t.color : "#64748b";
}

let toastTimer = null;
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 2600);
}
function toastAction(msg, label, fn) {
  const t = $("#toast");
  t.textContent = msg + "  ";
  t.append(el("button", { class: "toast-btn", onclick: () => { t.classList.add("hidden"); fn(); } }, label));
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 6000);
}

function setStatus(msg, spin = false) {
  const s = $("#statusLine");
  s.innerHTML = "";
  if (spin) s.append(el("span", { class: "spinner" }), document.createTextNode(" "));
  s.append(document.createTextNode(msg));
}

/* Status built from parts (strings or nodes), joined with " · ". */
function setStatusParts(parts) {
  const s = $("#statusLine");
  s.innerHTML = "";
  parts.filter(Boolean).forEach((p, i) => {
    if (i) s.append(document.createTextNode(" · "));
    s.append(p.nodeType ? p : document.createTextNode(String(p)));
  });
}

/* "N muted" / "N alerts" - a clickable chip when there is something to show. */
function reportChip(kind, n) {
  const label = kind === "muted" ? `${n} muted` : `${n} alert${n === 1 ? "" : "s"}`;
  if (!n) return label;
  return el("button", { class: "status-chip " + kind, title: "Show which items and why",
    onclick: () => openReport(kind) }, label);
}

/* ----------------------------- boot ------------------------------------- */
async function boot() {
  const b = await api("get_settings_bundle");
  state.settings = b.settings || {};
  state.tags = b.tags || [];
  state.allSources = b.sources || [];
  state.alerts = b.alerts || {};
  state.mute = b.mute || [];

  applyTheme(state.settings.theme || "dark");
  $("#strictToggle").checked = !!state.settings.strict_full_content;
  state.hideRead = !!state.settings.hide_read;
  $("#unreadBtn").classList.toggle("active", state.hideRead);

  renderTagChips();
  renderSourceChips();
  wireTopbar();
  wireNav();
  wireReader();
  wireShortcuts();

  await loadFeed();
  pollStatus(true);   // track the initial background refresh and fill in live
  updateHealthBadge();
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  $("#themeBtn").textContent = theme === "dark" ? "🌙" : "☀️";
}

/* ----------------------------- sidebar ---------------------------------- */
function renderTagChips() {
  const box = $("#tagChips");
  box.innerHTML = "";
  state.tags.forEach((t) => {
    const chip = el("div", { class: "chip", title: "click include · right-click exclude" },
      el("span", { class: "dot", style: `background:${t.color}` }), t.name,
      el("span", { class: "chip-count", "data-tag": t.name }));
    const sync = () => {
      chip.classList.toggle("include", state.tagsIn.has(t.name));
      chip.classList.toggle("exclude", state.tagsOut.has(t.name));
    };
    chip.addEventListener("click", () => {
      if (state.tagsOut.has(t.name)) state.tagsOut.delete(t.name);
      if (state.tagsIn.has(t.name)) state.tagsIn.delete(t.name);
      else state.tagsIn.add(t.name);
      sync(); loadFeed();
    });
    chip.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      if (state.tagsIn.has(t.name)) state.tagsIn.delete(t.name);
      if (state.tagsOut.has(t.name)) state.tagsOut.delete(t.name);
      else state.tagsOut.add(t.name);
      sync(); loadFeed();
    });
    sync();
    box.append(chip);
  });
}

function renderSourceChips() {
  const box = $("#sourceChips");
  box.innerHTML = "";
  const names = [...new Set(state.allSources.map((s) => s.name))].sort();
  names.forEach((name) => {
    const chip = el("div", { class: "chip source", text: name });
    chip.addEventListener("click", () => {
      if (state.sources.has(name)) state.sources.delete(name);
      else state.sources.add(name);
      chip.classList.toggle("active", state.sources.has(name));
      loadFeed();
    });
    box.append(chip);
  });
}

/* ----------------------------- topbar ----------------------------------- */
function wireTopbar() {
  let deb;
  $("#searchInput").addEventListener("input", (e) => {
    clearTimeout(deb);
    deb = setTimeout(() => { state.query = e.target.value.trim(); loadFeed(); }, 220);
  });

  $$("#typeSeg button").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$("#typeSeg button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.type = btn.dataset.type;
      state.bucket = "main";
      state.view = state.type === "video" ? "videos" : "feed";
      syncNav();
      loadFeed();
    });
  });

  $("#paywallBtn").addEventListener("click", () => {
    state.bucket = state.bucket === "paywalled" ? "main" : "paywalled";
    $("#paywallBtn").classList.toggle("active", state.bucket === "paywalled");
    setView("feed");
    loadFeed();
  });

  $("#strictToggle").addEventListener("change", async (e) => {
    await api("update_setting", "strict_full_content", e.target.checked);
    state.settings.strict_full_content = e.target.checked;
    loadFeed();
  });

  $("#themeBtn").addEventListener("click", async () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    state.settings.theme = next;
    await api("set_theme", next);
  });

  $("#refreshBtn").addEventListener("click", doRefresh);

  $("#kevBtn").addEventListener("click", toggleExploited);
  $("#unreadBtn").addEventListener("click", toggleHideRead);
  $("#markAllBtn").addEventListener("click", markAllRead);
  $("#shortcutsBtn").addEventListener("click", showShortcuts);
}

async function doRefresh() {
  setStatus("Refreshing feeds…", true);
  await api("refresh_now");
  pollStatus(true);
}
function toggleExploited() {
  state.exploited = !state.exploited;
  $("#kevBtn").classList.toggle("active", state.exploited);
  if (state.view !== "feed") setView("feed"); else loadFeed();
}
async function toggleHideRead() {
  state.hideRead = !state.hideRead;
  $("#unreadBtn").classList.toggle("active", state.hideRead);
  api("update_setting", "hide_read", state.hideRead);
  if (state.view !== "feed" && state.view !== "videos") setView("feed"); else loadFeed();
}
async function markAllRead() {
  const ids = state.items.filter((a) => !a.read).map((a) => a.id);
  if (!ids.length) { toast("Nothing unread here"); return; }
  await api("set_read", ids, true);
  await loadFeed();
  toastAction(`Marked ${ids.length} as read`, "Undo", async () => {
    await api("set_read", ids, false); await loadFeed();
  });
}

let pollTimer = null;
async function pollStatus(aggressive = false) {
  // One poller at a time; keeps going while the backend is busy (no give-up
  // cap), but refreshes the grid at most every ~6s so the UI stays smooth.
  clearTimeout(pollTimer);
  let idleTries = aggressive ? 4 : 1;   // grace for a refresh that is just starting
  let lastGrid = 0;
  const onGrid = () => state.view === "feed" || state.view === "videos";
  const tick = async () => {
    let st = {};
    try { st = (await api("get_status")) || {}; } catch (e) {}
    const ext = st.extracting || 0;
    const busy = st.state === "refreshing" || ext > 0;
    if (st.state === "refreshing") {
      setStatus("Fetching feeds…", true);
    } else if (ext > 0) {
      // feeds are stored; show what we have and keep filling in full text
      setStatus(`Reading full articles in the background — ${ext} left (you can keep reading)`, true);
      if (onGrid() && Date.now() - lastGrid > 6000) { lastGrid = Date.now(); await loadFeed(); }
    } else if (idleTries-- > 1) {
      pollTimer = setTimeout(tick, 1500);   // refresh may not have flipped state yet
      return;
    } else {
      // Counts come from the persisted last-refresh report, so the muted /
      // alerts chips stay clickable even after an app restart.
      let rep = {};
      try { rep = (await api("get_refresh_report")) || {}; } catch (e) {}
      const parts = [];
      if (st.last_refresh) {
        parts.push(`Updated ${relTime(st.last_refresh)}`);
        if (rep.time) parts.push(`${rep.new || 0} new`);
      } else if (rep.time) {
        parts.push(`Showing saved news (last refresh ${relTime(rep.time)})`);
      } else {
        parts.push("Showing saved news — press ⟳ Refresh for the latest");
      }
      if (rep.time) {
        parts.push(reportChip("muted", rep.muted_total || 0));
        parts.push(reportChip("alerted", rep.alerted_total || 0));
      }
      setStatusParts(parts);
      if (onGrid()) await loadFeed();
      else if (state.view === "health") renderHealth();
      updateHealthBadge();
      return;   // done
    }
    if (busy) pollTimer = setTimeout(tick, st.state === "refreshing" ? 1000 : 2500);
  };
  tick();
}

/* ----------------------------- nav -------------------------------------- */
function wireNav() {
  $$(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => setView(btn.dataset.view));
  });
}
function syncNav() {
  $$(".nav-item").forEach((b) =>
    b.classList.toggle("active", b.dataset.view === state.view));
  const tagBlock = $("#tagFilterBlock"), srcBlock = $("#sourceFilterBlock");
  const showFilters = state.view === "feed" || state.view === "videos";
  tagBlock.style.display = showFilters ? "" : "none";
  srcBlock.style.display = showFilters ? "" : "none";
}
function setView(view) {
  state.view = view;
  if (view === "videos") { state.type = "video"; }
  if (view === "feed" && state.type === "video") state.type = "all";
  syncNav();
  if (view === "feed" || view === "videos") loadFeed();
  else if (view === "bookmarks") renderBookmarks();
  else if (view === "history") renderHistory();
  else if (view === "health") renderHealth();
  else if (view === "settings") renderSettings();
}

/* ----------------------------- feed ------------------------------------- */
async function loadFeed() {
  syncNav();
  const params = {
    query: state.query,
    type: state.view === "videos" ? "video" : state.type,
    sources: [...state.sources],
    tags_in: [...state.tagsIn],
    tags_out: [...state.tagsOut],
    bucket: state.bucket,
    exploited: state.exploited,
    hide_read: state.hideRead,
  };
  const data = await api("get_feed", params);
  if (state.view !== "feed" && state.view !== "videos") return;   // user navigated away
  $("#paywallCount").textContent = data.paywalled_count || 0;
  $("#kevCount").textContent = data.kev_count || 0;
  $("#unreadCount").textContent = data.unread_total || 0;
  const ut = data.unread_tags || {};
  $$(".chip-count").forEach((c) => {
    const n = ut[c.dataset.tag] || 0;
    c.textContent = n ? String(n) : "";
  });
  state.items = data.items || [];
  renderGrid(state.items);
  syncSelection(false);
}

/* Grid rendering is incremental: cards are cached by id and reused, and an
 * identical result is not re-rendered at all. Background polling therefore
 * doesn't rebuild hundreds of DOM nodes / reload thumbnails / jump the scroll. */
const cardCache = new Map();      // id -> { node, sig }
let lastGridKey = "";

const cardSig = (a) => [a.fullness, a.bookmarked ? 1 : 0, a.read ? 1 : 0,
  (a.tags || []).join(","), a.top_image || "", a.title,
  (a.extra && a.extra.also_on || []).join(","), JSON.stringify(a.cve || null)].join("|");

function renderGrid(items) {
  const root = $("#viewRoot");
  if (!items.length) {
    lastGridKey = "";
    root.innerHTML = "";
    root.append(emptyState(
      state.bucket === "paywalled" ? "No paywalled items right now." :
      "No stories match these filters yet. Try Refresh, or loosen your tags."));
    return;
  }
  const sigs = items.map(cardSig);
  const key = items.map((a, i) => a.id + "~" + sigs[i]).join("\n");
  let grid = root.querySelector(":scope > .grid");
  if (grid && key === lastGridKey) return;            // nothing changed
  lastGridKey = key;

  const keep = new Set();
  const nodes = items.map((a, i) => {
    keep.add(a.id);
    const hit = cardCache.get(a.id);
    if (hit && hit.sig === sigs[i]) return hit.node;
    const node = card(a);
    cardCache.set(a.id, { node, sig: sigs[i] });
    return node;
  });
  for (const id of cardCache.keys()) if (!keep.has(id)) cardCache.delete(id);

  if (!grid) {
    root.innerHTML = "";
    grid = el("div", { class: "grid" });
    root.append(grid);
  }
  const top = root.scrollTop;
  grid.replaceChildren(...nodes);                      // reuses existing nodes
  root.scrollTop = top;
}

/* Thumbnails load only when a card scrolls near the viewport. */
const thumbObserver = ("IntersectionObserver" in window)
  ? new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        const t = e.target;
        if (t.dataset.bg) { t.style.backgroundImage = `url('${t.dataset.bg}')`; delete t.dataset.bg; }
        thumbObserver.unobserve(t);
      }
    }, { rootMargin: "800px 0px" })
  : null;

function emptyState(msg) {
  return el("div", { class: "empty" }, el("div", { class: "big" }, "🗞️"), msg);
}

function card(a) {
  const isVideo = a.type === "video";
  let thumb = null;
  if (a.top_image) {
    thumb = el("div", { class: "thumb" }, isVideo ? el("div", { class: "play" }, "▶") : null);
    if (thumbObserver) { thumb.dataset.bg = cssUrl(a.top_image); thumbObserver.observe(thumb); }
    else thumb.style.backgroundImage = `url('${cssUrl(a.top_image)}')`;
  }

  const tags = el("div", { class: "tags" },
    (a.tags || []).slice(0, 4).map((t) =>
      el("span", { class: "tag-pill", style: `background:${tagColor(t)}` }, t)));

  const also = (a.extra && a.extra.also_on && a.extra.also_on.length)
    ? el("div", { class: "also" }, `also on ${a.extra.also_on.slice(0, 3).join(", ")}`)
    : null;

  const open = () => { state.selId = a.id; isVideo ? openVideo(a) : openReader(a.id); };
  const title = el("h3", { onclick: open }, a.title);

  const readBtn = el("button", { class: "ghost-btn", onclick: open }, isVideo ? "▶ Watch" : "Read");
  const bmBtn = el("button", { class: "ghost-btn bm-btn" + (a.bookmarked ? " bookmark-on" : "") },
    a.bookmarked ? "🔖 Saved" : "🔖 Save");
  bmBtn.addEventListener("click", () => toggleBookmark(a, bmBtn));
  const extBtn = el("button", { class: "ghost-btn",
    onclick: () => api("open_external", a.url) }, "↗");
  const readToggle = el("button", { class: "ghost-btn rd-btn",
    title: a.read ? "Mark as unread (m)" : "Mark as read (m)",
    onclick: () => toggleRead(a) }, a.read ? "○" : "✓");

  return el("div", { class: "card" + (a.read ? " read" : ""), "data-id": a.id },
    thumb,
    el("div", { class: "body" },
      el("div", { class: "meta" },
        a.read ? null : el("span", { class: "unread-dot", title: "unread" }),
        el("span", { class: "src" }, a.source),
        el("span", {}, "·"),
        el("span", {}, relTime(a.published)),
        a.fullness === "partial" ? el("span", { title: "teaser only" }, "· 🔒")
        : a.fullness === "failed" ? el("span", { title: "site blocked the reader — fallbacks available" }, "· ⛔")
        : null),
      title,
      cveBadges(a.cve),
      a.summary ? el("div", { class: "summary" }, a.summary) : null,
      also,
      tags,
      el("div", { class: "actions" }, readBtn, bmBtn, readToggle, extBtn)));
}

/* --- CVE badges (all values rendered as text) --- */
function sevClass(sev) { return "sev-" + String(sev || "none").toLowerCase(); }
function pct(p) { return p == null ? "" : (p * 100).toFixed(p < 0.1 ? 1 : 0) + "%"; }

function cveBadges(cs) {
  if (!cs || !cs.count) return null;
  const tip = (cs.top || []).map((r) =>
    `${r.cve}${r.cvss != null ? "  CVSS " + r.cvss.toFixed(1) : "  (not scored yet)"}` +
    `${r.epss != null ? "  EPSS " + pct(r.epss) : ""}${r.kev ? "  KEV" : ""}`).join("\n");
  const row = el("div", { class: "cve-row", title: tip });
  if (cs.kev) row.append(el("span", { class: "cve-b kev" },
    `🔥 Exploited${cs.kev_count > 1 ? " ×" + cs.kev_count : ""}`));
  if (cs.max_cvss != null) row.append(el("span", { class: "cve-b " + sevClass(cs.severity) },
    `CVSS ${cs.max_cvss.toFixed(1)}`));
  if (cs.max_epss != null) row.append(el("span", { class: "cve-b epss" }, `EPSS ${pct(cs.max_epss)}`));
  const first = (cs.top && cs.top[0]) ? cs.top[0].cve : "";
  row.append(el("span", { class: "cve-b id" }, first + (cs.count > 1 ? ` +${cs.count - 1}` : "")));
  return row;
}

/* --- read state --- */
async function toggleRead(a) {
  const next = !a.read;
  await api("set_read", [a.id], next);
  a.read = next;
  if (state.hideRead && next) { loadFeed(); return; }
  const hit = cardCache.get(a.id);
  if (hit) {
    const fresh = card(a);
    hit.node.replaceWith(fresh);
    cardCache.set(a.id, { node: fresh, sig: cardSig(a) });
    lastGridKey = "";
    syncSelection(false);
  }
}
function markReadLocally(id) {
  const a = state.items.find((x) => x.id === id);
  if (!a || a.read) return;
  a.read = true;
  const hit = cardCache.get(id);
  if (hit) {
    hit.node.classList.add("read");
    const dot = hit.node.querySelector(".unread-dot");
    if (dot) dot.remove();
  }
  const uc = $("#unreadCount");
  uc.textContent = Math.max(0, (parseInt(uc.textContent, 10) || 1) - 1);
}

function cssUrl(u) { return String(u).replace(/['")]/g, ""); }

function openVideo(a) {
  // We never autoplay video inside the app (no embedded ads/trackers).
  const url = (a.extra && a.extra.watch_url) || a.url;
  api("open_external", url);
  api("open_article", a.id); // record history
  toast("Opening video in your browser");
}

/* ----------------------------- reader ----------------------------------- */
let readerZoom = 1;
const ZOOM_MIN = 0.8, ZOOM_MAX = 1.8, ZOOM_STEP = 0.1;

function applyZoom() {
  const body = $("#readerBody");
  if (body) body.style.setProperty("--reader-scale", readerZoom.toFixed(2));
  const lvl = $("#zoomLevel");
  if (lvl) lvl.textContent = Math.round(readerZoom * 100) + "%";
  try { localStorage.setItem("cn_reader_zoom", String(readerZoom)); } catch (e) {}
}
function setZoom(z) {
  readerZoom = Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Math.round(z * 100) / 100));
  applyZoom();
}

function wireReader() {
  $("#readerClose").addEventListener("click", closeReader);
  $(".reader-scrim").addEventListener("click", closeReader);
  try {
    const saved = parseFloat(localStorage.getItem("cn_reader_zoom"));
    if (!isNaN(saved)) readerZoom = Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, saved));
  } catch (e) {}
  applyZoom();

  $("#zoomIn").addEventListener("click", () => setZoom(readerZoom + ZOOM_STEP));
  $("#zoomOut").addEventListener("click", () => setZoom(readerZoom - ZOOM_STEP));
  $("#readerMax").addEventListener("click", () => {
    $(".reader-panel").classList.toggle("max");
  });

  document.addEventListener("keydown", (e) => {
    if ($("#reader").classList.contains("hidden")) return;
    if (e.key === "Escape") {
      if (!$("#modal").classList.contains("hidden")) return;   // Esc closes the popup first
      closeReader(); syncSelection(true); return;
    }
    // Ctrl +/- to zoom the reader
    if (e.ctrlKey && (e.key === "=" || e.key === "+")) { e.preventDefault(); setZoom(readerZoom + ZOOM_STEP); }
    else if (e.ctrlKey && e.key === "-") { e.preventDefault(); setZoom(readerZoom - ZOOM_STEP); }
    else if (e.ctrlKey && e.key === "0") { e.preventDefault(); setZoom(1); }
  });
}
function closeReader() { $("#reader").classList.add("hidden"); }

/* ----------------------------- keyboard shortcuts ------------------------ */
const SHORTCUTS = [
  ["j / k", "Next / previous story (also inside the reader)"],
  ["o or Enter", "Open selected story"],
  ["s", "Save / bookmark"],
  ["m", "Toggle read / unread"],
  ["v", "Open original in your browser"],
  ["Shift + A", "Mark all visible as read"],
  ["u", "Unread only on/off"],
  ["e", "Exploited (CISA KEV) only on/off"],
  ["/", "Search"],
  ["r", "Refresh feeds"],
  ["1 – 6", "Top stories · Videos · Bookmarks · History · Feed health · Settings"],
  ["Ctrl + / Ctrl − / Ctrl 0", "Reader text size"],
  ["Esc", "Close reader / popup"],
  ["?", "This help"],
];

function showShortcuts() {
  const box = $("#modalBox");
  box.innerHTML = "";
  box.append(el("div", { class: "report-head" }, el("h3", {}, "⌨ Keyboard shortcuts"),
    el("button", { class: "icon-btn", onclick: closeModal }, "✕")));
  const list = el("div", { class: "kbd-list" });
  SHORTCUTS.forEach(([k, d]) => list.append(el("div", { class: "kbd-row" },
    el("kbd", {}, k), el("span", {}, d))));
  box.append(list);
  openModal();
}

function selIndex() { return state.items.findIndex((a) => a.id === state.selId); }
function syncSelection(scroll = true) {
  $$("#viewRoot .card.selected").forEach((n) => n.classList.remove("selected"));
  const hit = state.selId && cardCache.get(state.selId);
  if (!hit || !hit.node.isConnected) return;
  hit.node.classList.add("selected");
  if (scroll) hit.node.scrollIntoView({ block: "nearest", behavior: "smooth" });
}
function moveSel(delta) {
  if (!state.items.length) return null;
  let i = selIndex();
  i = i < 0 ? (delta > 0 ? 0 : state.items.length - 1)
            : Math.min(state.items.length - 1, Math.max(0, i + delta));
  state.selId = state.items[i].id;
  syncSelection(true);
  return state.items[i];
}
function selected() { const i = selIndex(); return i >= 0 ? state.items[i] : null; }
function openItem(a) {
  if (!a) return;
  state.selId = a.id;
  a.type === "video" ? openVideo(a) : openReader(a.id);
}

function wireShortcuts() {
  document.addEventListener("keydown", (e) => {
    const t = e.target;
    const typing = t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" ||
                         t.tagName === "SELECT" || t.isContentEditable);
    if (typing) { if (e.key === "Escape") t.blur(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (!$("#modal").classList.contains("hidden")) return;     // popup has focus
    const readerOpen = !$("#reader").classList.contains("hidden");
    const onGrid = state.view === "feed" || state.view === "videos";
    const k = e.key;

    if (k === "?") { e.preventDefault(); showShortcuts(); return; }
    if (k === "/") { e.preventDefault(); if (readerOpen) closeReader(); $("#searchInput").focus(); return; }
    if (k === "r" && !readerOpen) { e.preventDefault(); doRefresh(); return; }
    if (!readerOpen && /^[1-6]$/.test(k)) {
      e.preventDefault();
      setView(["feed", "videos", "bookmarks", "history", "health", "settings"][+k - 1]);
      return;
    }
    if (!onGrid) return;
    if (k === "u") { e.preventDefault(); toggleHideRead(); return; }
    if (k === "e") { e.preventDefault(); toggleExploited(); return; }
    if (k === "A" && e.shiftKey) { e.preventDefault(); markAllRead(); return; }

    if (k === "j" || k === "k") {
      e.preventDefault();
      const a = moveSel(k === "j" ? 1 : -1);
      if (readerOpen && a) openItem(a);
      return;
    }
    const a = selected();
    if (!a) return;
    if (k === "o" || (k === "Enter" && !readerOpen)) { e.preventDefault(); openItem(a); }
    else if (k === "s") {
      e.preventDefault();
      const hit = cardCache.get(a.id);
      const btn = hit && hit.node.querySelector(".bm-btn");
      if (btn) toggleBookmark(a, btn); else chooseFolder(a, () => { a.bookmarked = true; });
    }
    else if (k === "m") { e.preventDefault(); toggleRead(a); }
    else if (k === "v") { e.preventDefault(); api("open_external", a.url); }
  });
}

/* ----------------------------- feed health view -------------------------- */
const HEALTH_META = {
  fail:   { icon: "⛔", label: "Failing" },
  slow:   { icon: "🐢", label: "Too slow" },
  warn:   { icon: "⚠️", label: "Needs attention" },
  quiet:  { icon: "💤", label: "Quiet" },
  never:  { icon: "…",  label: "Not fetched yet" },
  ok:     { icon: "✅", label: "Healthy" },
  paused: { icon: "⏸", label: "Paused" },
};

async function updateHealthBadge() {
  try {
    const h = await api("get_feed_health");
    const n = (h.summary.fail || 0) + (h.summary.slow || 0);
    const b = $("#healthBadge");
    b.textContent = n ? String(n) : "";
    b.classList.toggle("hidden", !n);
  } catch (e) {}
}

async function renderHealth() {
  syncNav();
  const h = await api("get_feed_health");
  if (state.view !== "health") return;
  const root = $("#viewRoot");
  root.innerHTML = "";
  const wrap = el("div", { class: "health" });
  const sum = el("div", { class: "health-sum" });
  ["ok", "quiet", "warn", "slow", "fail", "never", "paused"].forEach((lv) => {
    if (!h.summary[lv]) return;
    sum.append(el("span", { class: "hs-chip lv-" + lv },
      `${HEALTH_META[lv].icon} ${h.summary[lv]} ${HEALTH_META[lv].label.toLowerCase()}`));
  });
  wrap.append(el("div", { class: "health-head" },
    el("div", {},
      el("h2", {}, "🩺 Feed health"),
      el("div", { class: "desc" },
        `${h.sources.length} sources · last refresh ${h.last_refresh ? relTime(h.last_refresh) : "never"}` +
        ` · feeds slower than ${h.deadline}s are skipped for that round`)),
    el("div", { class: "btn-row" },
      el("button", { class: "ghost-btn", onclick: renderHealth }, "↻ Reload"),
      el("button", { class: "primary-btn", onclick: doRefresh }, "⟳ Refresh all feeds"))));
  wrap.append(sum);

  const list = el("div", { class: "health-list" });
  h.sources.forEach((s) => list.append(healthRow(s)));
  wrap.append(list);
  root.append(wrap);
}

function healthRow(s) {
  const m = HEALTH_META[s.level] || HEALTH_META.never;
  const result = el("div", { class: "hr-test hidden" });
  const testBtn = el("button", { class: "ghost-btn mini" }, "▶ Test now");
  testBtn.addEventListener("click", async () => {
    testBtn.disabled = true; testBtn.textContent = "Testing…";
    result.classList.remove("hidden");
    result.innerHTML = "";
    result.append(el("span", { class: "spinner" }), " fetching…");
    const r = await api("check_feed", s.url);
    testBtn.disabled = false; testBtn.textContent = "▶ Test now";
    result.innerHTML = "";
    if (r.error && !r.status) { result.append(r.error); return; }
    const ok = r.status === "ok" || r.status === "empty";
    result.append(
      el("div", { class: ok ? "ok" : "bad" },
        `${ok ? "✅" : "⛔"} ${r.status}` + (r.http ? ` · HTTP ${r.http}` : "") +
        ` · ${r.entries || 0} entries (${r.recent || 0} recent) · ${r.seconds}s` +
        (r.bytes ? ` · ${Math.round(r.bytes / 1024)} KB` : "") + (r.error ? ` · ${r.error}` : "")),
      ...(r.sample || []).map((t) => el("div", { class: "sml" }, "• " + t)));
  });
  const pauseBtn = el("button", { class: "ghost-btn mini", onclick: async () => {
    await api("set_source_paused", s.url, !s.paused);
    toast(s.paused ? `Resumed ${s.name}` : `Paused ${s.name}`);
    renderHealth();
  } }, s.paused ? "▶ Resume" : "⏸ Pause");

  const facts = [];
  if (s.last_success) facts.push(`last OK ${relTime(s.last_success)}`);
  else if (s.last_attempt) facts.push("never succeeded");
  if (s.last_attempt) facts.push(`${s.entries} in feed`, `${s.new_items} new last time`, `${s.seconds}s`);
  if (s.attempts) facts.push(`${s.failures}/${s.attempts} failed`);
  if (s.newest_entry) facts.push(`newest post ${relTime(s.newest_entry)}`);
  const stored = s.type === "video"
    ? `${s.stored} stored`
    : `${s.stored} stored · ${s.full} full · ${s.blocked} paywalled/blocked` +
      (s.pending ? ` · ${s.pending} checking` : "");

  return el("div", { class: "health-row lv-" + s.level },
    el("div", { class: "hr-status", title: m.label }, m.icon),
    el("div", { class: "hr-main" },
      el("div", { class: "hr-title" }, el("strong", {}, s.name),
        el("span", { class: "sml" }, `  ${s.category} · ${s.type}`)),
      el("div", { class: "hr-reason" }, s.reason),
      el("div", { class: "hr-facts sml" }, facts.join(" · ")),
      el("div", { class: "hr-facts sml" }, stored),
      el("code", { class: "hr-url", title: s.url }, s.url),
      result),
    el("div", { class: "hr-actions" }, testBtn, pauseBtn,
      el("button", { class: "ghost-btn mini", title: "Edit in Settings → Sources",
        onclick: () => setView("settings") }, "✎ Edit")));
}

async function openReader(id) {
  const body = $("#readerBody");
  body.innerHTML = "";
  body.append(el("p", { class: "sml" }, el("span", { class: "spinner" }), " Loading reader…"));
  $("#reader").classList.remove("hidden");

  const a = await api("open_article", id);
  if (a.error) { body.innerHTML = ""; body.append(el("p", {}, "Could not load this article.")); return; }

  $("#readerSource").textContent = a.source || "";
  const origBtn = $("#readerOriginal");
  origBtn.onclick = () => api("open_external", a.url);
  const bmBtn = $("#readerBookmark");
  bmBtn.textContent = a.bookmarked ? "🔖 Saved" : "🔖 Save";
  bmBtn.onclick = () => chooseFolder(a, () => { bmBtn.textContent = "🔖 Saved"; });

  body.innerHTML = "";
  const wrap = el("div", { class: "r-wrap" });
  wrap.append(el("h1", { class: "r-title" }, a.title));
  wrap.append(el("div", { class: "r-meta" },
    el("span", { class: "src" }, a.source),
    a.author ? el("span", {}, "· " + a.author) : null,
    el("span", {}, "· " + relTime(a.published)),
    a.word_count ? el("span", {}, `· ${a.word_count} words`) : null));

  markReadLocally(a.id);
  const intel = cvePanel(a.cve_details || []);
  if (intel) wrap.append(intel);
  const iocBox = iocPanel(a);
  if (iocBox) wrap.append(iocBox);

  if (a.fullness === "partial" || a.fullness === "failed" || !a.content_html) {
    wrap.append(paywallNote(a));
  }
  if (a.content_html) {
    wrap.append(el("div", { class: "r-content", html: a.content_html }));
  } else if (a.summary) {
    wrap.append(el("div", { class: "r-content" }, el("p", {}, a.summary)));
  }
  body.append(wrap);
  applyZoom();
  body.scrollTop = 0;
}

/* ---- CVE intelligence panel (reader). All values are text. ---- */
function cvePanel(list) {
  if (!list.length) return null;
  const kev = list.filter((c) => c.kev).length;
  const det = el("details", { class: "r-intel" });
  if (kev) det.open = true;
  det.append(el("summary", {},
    `🛡️ CVEs mentioned (${list.length})`,
    kev ? el("span", { class: "cve-b kev" }, `🔥 ${kev} on CISA KEV`) : null));
  const tbl = el("div", { class: "cve-table" });
  list.forEach((c) => {
    const badges = el("div", { class: "cve-badges" },
      c.kev ? el("span", { class: "cve-b kev",
        title: `Added to KEV ${c.kev_added}${c.kev_ransomware === "Known" ? " · used in ransomware campaigns" : ""}` },
        "🔥 KEV" + (c.kev_ransomware === "Known" ? " · ransomware" : "")) : null,
      c.cvss != null
        ? el("span", { class: "cve-b " + sevClass(c.severity) }, `CVSS ${c.cvss.toFixed(1)} ${c.severity}`)
        : el("span", { class: "cve-b none" }, c.checked ? "not scored by NVD yet" : "looking up…"),
      c.epss != null ? el("span", { class: "cve-b epss",
        title: "FIRST EPSS: probability of exploitation in the next 30 days" },
        `EPSS ${pct(c.epss)}` + (c.epss_pct != null ? ` (top ${pct(Math.max(0.001, 1 - c.epss_pct))})` : "")) : null);
    tbl.append(el("div", { class: "cve-item" },
      el("div", { class: "cve-head" },
        el("code", { class: "cve-id" }, c.cve), badges,
        c.nvd_url ? el("button", { class: "ghost-btn mini", title: "Open the NVD entry in your browser",
          onclick: () => api("open_external", c.nvd_url) }, "NVD ↗") : null),
      c.description ? el("div", { class: "cve-desc" }, c.description) : null,
      c.vector ? el("code", { class: "cve-vec" }, c.vector) : null));
  });
  det.append(tbl);
  return det;
}

/* ---- IOC panel (reader). Defanged, copy/export only - nothing is clickable. ---- */
const IOC_LABEL = { sha256: "SHA-256", sha1: "SHA-1", md5: "MD5", sha512: "SHA-512",
  ipv4: "IPv4", domain: "Domain", url: "URL", email: "Email", cve: "CVE", mitre: "MITRE ATT&CK" };

function iocPanel(a) {
  const res = a.iocs || {};
  const items = res.items || [];
  if (!items.length) return null;
  const counts = res.counts || {};
  const det = el("details", { class: "r-intel ioc" });
  det.append(el("summary", {}, `🧪 Indicators (${items.length})`,
    el("span", { class: "sml" }, "  " + Object.entries(counts)
      .map(([k, n]) => `${IOC_LABEL[k] || k} ${n}`).join(" · "))));
  det.append(el("div", { class: "report-desc" },
    "Extracted locally from the article text. Shown defanged; nothing here is opened, " +
    "resolved or looked up. Verify before using in detections."));
  const groups = {};
  items.forEach((it) => { (groups[it.type] = groups[it.type] || []).push(it); });
  Object.keys(groups).forEach((k) => {
    const g = el("div", { class: "ioc-group" }, el("div", { class: "ioc-gh" }, IOC_LABEL[k] || k));
    groups[k].forEach((it) => g.append(el("div", { class: "ioc-row" },
      el("code", { class: "ioc-val", title: it.display }, it.display),
      it.note ? el("span", { class: "ioc-note" }, it.note) : null,
      el("button", { class: "ghost-btn mini", title: "Copy (defanged)", onclick: async () => {
        toast((await copyText(it.display)) ? "Copied (defanged)" : "Copy failed");
      } }, "📋"))));
    det.append(g);
  });
  det.append(el("div", { class: "btn-row" },
    el("button", { class: "ghost-btn", onclick: async () => {
      const txt = items.map((i) => `${i.type}\t${i.display}`).join("\n");
      toast((await copyText(txt)) ? `Copied ${items.length} indicators (defanged)` : "Copy failed");
    } }, "📋 Copy all (defanged)"),
    el("button", { class: "ghost-btn", title: "CSV with defanged and raw values, formula-safe",
      onclick: async () => {
        const r = await api("export_iocs", a.id);
        if (r.error) { toast(r.error); return; }
        toastAction(`Exported ${r.count} indicators to CSV`, "Open folder", () => api("open_ioc_folder"));
      } }, "⬇ Export CSV")));
  return det;
}

function paywallNote(a) {
  const fb = (a.fallback && Object.keys(a.fallback).length) ? a.fallback : {};
  const box = el("div", { class: "paywall-note" },
    el("h4", {}, "🔒 This source only served a teaser"),
    el("div", { class: "sml" },
      "The full article is behind a wall. Try a reader fallback (opens in your browser):"));
  const row = el("div", { class: "fb" });
  if (fb.freedium) row.append(el("button", { class: "primary-btn",
    onclick: () => api("open_external", fb.freedium) }, "Freedium (Medium)"));
  if (fb.archive) row.append(el("button", { class: "ghost-btn",
    onclick: () => api("open_external", fb.archive) }, "archive.today"));
  if (fb.reader) row.append(el("button", { class: "ghost-btn",
    title: "Sends the URL to r.jina.ai to render clean text",
    onclick: () => api("open_external", fb.reader) }, "Reader proxy"));
  row.append(el("button", { class: "ghost-btn", onclick: () => api("open_external", a.url) }, "Original ↗"));
  box.append(row);
  return box;
}

/* ----------------------------- bookmarks -------------------------------- */
async function toggleBookmark(a, btn) {
  if (a.bookmarked) {
    await api("remove_bookmark", a.id, null);
    a.bookmarked = false;
    btn.classList.remove("bookmark-on");
    btn.textContent = "🔖 Save";
    toast("Removed from bookmarks");
  } else {
    chooseFolder(a, () => {
      a.bookmarked = true;
      btn.classList.add("bookmark-on");
      btn.textContent = "🔖 Saved";
    });
  }
}

async function chooseFolder(a, onDone) {
  const folders = await api("list_folders");
  const box = $("#modalBox");
  box.innerHTML = "";
  box.append(el("h3", {}, "Save to folder"));
  const list = el("div", { class: "m-list" });
  folders.forEach((f) => {
    list.append(el("button", { class: "ghost-btn", onclick: async () => {
      await api("add_bookmark", a.id, f.name);
      closeModal(); toast(`Saved to “${f.name}”`); onDone && onDone();
    } }, `${f.name}  (${f.count})`));
  });
  box.append(list);
  const input = el("input", { type: "text", placeholder: "New folder name…" });
  const addBtn = el("button", { class: "primary-btn", onclick: async () => {
    const name = input.value.trim(); if (!name) return;
    await api("add_folder", name);
    await api("add_bookmark", a.id, name);
    closeModal(); toast(`Saved to “${name}”`); onDone && onDone();
  } }, "Create & save");
  box.append(el("div", { class: "m-row" }, input, addBtn));
  openModal();
}

function openModal(wide = false) {
  $("#modalBox").classList.toggle("wide", !!wide);
  $("#modal").classList.remove("hidden");
}
function closeModal() { $("#modal").classList.add("hidden"); }
// Escape closes any open modal (works whether or not the reader is open)
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("#modal").classList.contains("hidden")) {
    closeModal();
    e.stopImmediatePropagation();     // don't also close the reader underneath
  }
});

/* ------------- read-only "muted / alerts" report popup --------------------
 * Security: everything here is untrusted feed data. It is rendered ONLY as
 * text (textContent / text nodes, never innerHTML), URLs are shown as plain
 * non-clickable text (copy-only), and the domain is shown on its own line so
 * a lookalike/homoglyph link is easy to spot. No action here can open a page
 * or execute anything.
 */
function hostOf(u) { try { return new URL(u).host; } catch (e) { return ""; } }

function highlight(snippet, match) {
  const frag = document.createDocumentFragment();
  const i = match ? snippet.toLowerCase().indexOf(match.toLowerCase()) : -1;
  if (i < 0) { frag.append(document.createTextNode(snippet)); return frag; }
  frag.append(document.createTextNode(snippet.slice(0, i)));
  const m = document.createElement("mark");
  m.textContent = snippet.slice(i, i + match.length);
  frag.append(m, document.createTextNode(snippet.slice(i + match.length)));
  return frag;
}

function reportItem(it, kind) {
  const isRe = (it.rule || "").startsWith("re:");
  const label = kind === "muted" ? (isRe ? "Mute regex" : "Mute rule") : "Alert keyword";
  const host = hostOf(it.url || "");
  const why = it.field
    ? el("div", { class: "ri-why" },
        el("span", { class: "ri-field" }, `matched in ${it.field}: `),
        highlight(it.snippet || "", it.match || ""))
    : el("div", { class: "ri-why sml" }, "Matched (exact location unavailable).");
  return el("div", { class: "report-item" },
    el("div", { class: "ri-title" }, it.title || "(untitled)"),
    el("div", { class: "ri-meta" }, it.source || "",
      it.published ? ` · ${relTime(it.published)}` : "",
      host ? el("span", { class: "ri-host" }, ` · ${host}`) : null),
    el("div", { class: "ri-reason" },
      el("span", { class: "ri-badge " + kind }, label), " ",
      el("code", {}, it.rule || "")),
    why,
    el("div", { class: "ri-url-row" },
      el("code", { class: "ri-url", title: it.url || "" }, it.url || ""),
      el("button", { class: "ghost-btn ri-copy", onclick: async () => {
        toast((await copyText(it.url || "")) ? "Link copied" : "Copy failed");
      } }, "📋 Copy link")));
}

async function openReport(kind) {
  let rep = {};
  try { rep = (await api("get_refresh_report")) || {}; } catch (e) {}
  const items = (kind === "muted" ? rep.muted : rep.alerted) || [];
  const total = (kind === "muted" ? rep.muted_total : rep.alerted_total) || items.length;
  const box = $("#modalBox");
  box.innerHTML = "";
  box.append(el("div", { class: "report-head" },
    el("h3", {}, kind === "muted" ? `🔇 Muted in last refresh (${total})`
                                  : `🔔 Alerts in last refresh (${total})`),
    el("button", { class: "icon-btn", title: "Close", onclick: closeModal }, "✕")));
  box.append(el("div", { class: "report-desc" },
    kind === "muted"
      ? "Hidden from your dashboard because they matched one of your mute rules."
      : "New items that matched your priority-alert keywords.",
    " Read-only — nothing here can be opened or executed.",
    rep.time ? ` Refreshed ${relTime(rep.time)}.` : ""));
  if (total > items.length) {
    box.append(el("div", { class: "report-desc" }, `Showing the first ${items.length} of ${total}.`));
  }
  const list = el("div", { class: "report-list" });
  if (!items.length) list.append(el("div", { class: "sml" }, "Nothing to show."));
  items.forEach((it) => list.append(reportItem(it, kind)));
  box.append(list);
  box.append(el("div", { class: "btn-row" },
    el("button", { class: "ghost-btn", onclick: () => { closeModal(); setView("settings"); } },
      kind === "muted" ? "Manage mute rules" : "Manage alert keywords"),
    el("button", { class: "primary-btn", onclick: closeModal }, "Close")));
  openModal(true);
}
$("#modal") && $(".modal-scrim") && document.addEventListener("click", (e) => {
  if (e.target && e.target.dataset && e.target.dataset.close) closeModal();
});

async function renderBookmarks() {
  syncNav();
  const root = $("#viewRoot");
  root.innerHTML = "";
  const folders = await api("list_folders");
  const wrap = el("div", { class: "settings" });
  const head = el("div", { class: "field" },
    el("h2", { style: "margin:0" }, "🔖 Bookmarks"),
    el("button", { class: "ghost-btn", onclick: async () => {
      const name = prompt("New folder name:"); if (name) { await api("add_folder", name); renderBookmarks(); }
    } }, "+ Folder"));
  wrap.append(head);

  for (const f of folders) {
    const items = await api("list_bookmarks", f.name);
    const sec = el("div", { class: "card-sec" });
    sec.append(el("div", { class: "field" },
      el("h2", { style: "margin:0;flex:1" }, `${f.name}  `, el("span", { class: "sml" }, `(${items.length})`)),
      f.name !== "Read later" ? el("button", { class: "ghost-btn", onclick: async () => {
        if (confirm(`Delete folder “${f.name}” and its bookmarks?`)) { await api("delete_folder", f.name); renderBookmarks(); }
      } }, "Delete folder") : null));
    if (!items.length) sec.append(el("div", { class: "sml" }, "Empty."));
    const rows = el("div", { class: "rows" });
    items.forEach((it) => {
      rows.append(el("div", { class: "row" },
        el("div", { class: "r-title", onclick: () => openReader(it.article_id) }, it.title || it.url),
        el("span", { class: "r-src" }, it.source || ""),
        el("button", { class: "ghost-btn", onclick: () => api("open_external", it.url) }, "↗"),
        el("button", { class: "ghost-btn", onclick: async () => {
          await api("remove_bookmark", it.article_id, f.name); renderBookmarks();
        } }, "Remove")));
    });
    sec.append(rows);
    wrap.append(sec);
  }
  root.append(wrap);
}

/* ----------------------------- history ---------------------------------- */
async function renderHistory() {
  syncNav();
  const root = $("#viewRoot");
  root.innerHTML = "";
  const items = await api("list_history");
  const wrap = el("div", { class: "settings" });
  wrap.append(el("div", { class: "field" },
    el("h2", { style: "margin:0;flex:1" }, "🕘 Reading history"),
    el("button", { class: "ghost-btn", onclick: async () => {
      if (confirm("Clear all history?")) { await api("clear_history"); renderHistory(); }
    } }, "Clear history")));
  if (!items.length) wrap.append(el("div", { class: "sml" }, "No history yet."));
  const rows = el("div", { class: "rows" });
  items.forEach((it) => {
    rows.append(el("div", { class: "row" },
      el("div", { class: "r-title", onclick: () => openReader(it.article_id) }, it.title || it.url),
      el("span", { class: "r-src" }, it.source || ""),
      el("span", { class: "r-time" }, relTime(it.opened_at)),
      el("button", { class: "ghost-btn", onclick: () => api("open_external", it.url) }, "↗")));
  });
  wrap.append(rows);
  root.append(wrap);
}

/* ----------------------------- settings --------------------------------- */
async function renderSettings() {
  syncNav();
  const b = await api("get_settings_bundle");
  state.settings = b.settings; state.tags = b.tags; state.allSources = b.sources;
  state.alerts = b.alerts; state.mute = b.mute;
  const root = $("#viewRoot");
  root.innerHTML = "";
  const wrap = el("div", { class: "settings" });

  /* behaviour */
  const beh = section("⚙️ Behaviour", "How the dashboard fetches and filters.");
  beh.append(
    toggleField("Fetch news at startup", "fetch_on_launch", state.settings.fetch_on_launch),
    toggleField("Auto-refresh in background", "auto_refresh", state.settings.auto_refresh),
    numberField("Refresh every (minutes)", "refresh_minutes", state.settings.refresh_minutes),
    numberField("Extraction batch size", "prefetch_count", state.settings.prefetch_count),
    numberField("Keep items for (days)", "max_age_days", state.settings.max_age_days),
    toggleField("Only show full articles", "strict_full_content", state.settings.strict_full_content),
    toggleField("Open videos in real browser", "open_videos_externally", state.settings.open_videos_externally),
    toggleRaw("Hide read articles (u)", state.hideRead, async (v) => {
      state.hideRead = v; $("#unreadBtn").classList.toggle("active", v);
      await api("update_setting", "hide_read", v);
    }),
  );
  wrap.append(beh);

  /* CVE intelligence */
  const cv = section("🛡️ CVE intelligence",
    "CVSS (NVD), EPSS (FIRST) and CISA KEV badges for CVE ids found in articles. " +
    "Only the CVE ids are sent to those public APIs — never your history, titles or URLs.");
  const keyInp = el("input", { type: "password", placeholder: "optional — free key from nvd.nist.gov",
    autocomplete: "off", value: state.settings.nvd_api_key || "" });
  keyInp.addEventListener("change", async () => {
    await api("update_setting", "nvd_api_key", keyInp.value.trim());
    toast("NVD API key saved (stored only in your local config.yaml)");
  });
  cv.append(
    toggleField("Look up CVE scores", "cve_enrichment", state.settings.cve_enrichment),
    el("div", { class: "field" }, el("label", {}, "NVD API key (10× faster scoring)"), keyInp),
    el("div", { class: "btn-row" }, el("button", { class: "ghost-btn", onclick: async () => {
      await api("cve_refresh_now"); toast("Updating CVE data in the background…");
    } }, "↻ Update CVE data now")));
  wrap.append(cv);

  /* alerts */
  const al = section("🔔 Priority alerts",
    "Desktop toast when fresh items hit these keywords (your stack / targets).");
  al.append(
    toggleRaw("Alerts enabled", state.alerts.enabled, (v) => api("set_alerts", v, null, null)),
    toggleRaw("Daily digest (one toast/day)", state.alerts.digest, (v) => api("set_alerts", null, v, null)),
  );
  const alTa = el("textarea", { placeholder: "one keyword per line" });
  alTa.value = (state.alerts.keywords || []).join("\n");
  al.append(el("div", { class: "field" }, el("label", {}, "Keywords"), alTa),
    el("div", { class: "btn-row" }, el("button", { class: "primary-btn", onclick: async () => {
      await api("set_alerts", null, null, alTa.value); toast("Alert keywords saved");
    } }, "Save keywords")));
  wrap.append(al);

  /* mute */
  const mute = section("🔇 Muted keywords",
    "Any item matching is hidden everywhere. Prefix a line with 're:' for regex.");
  const muteTa = el("textarea", { placeholder: "sponsored webinar\nre:(?i)crypto airdrop" });
  muteTa.value = (state.mute || []).join("\n");
  mute.append(el("div", { class: "field" }, muteTa),
    el("div", { class: "btn-row" }, el("button", { class: "primary-btn", onclick: async () => {
      await api("set_mute", muteTa.value); state.mute = muteTa.value.split("\n").filter(Boolean); toast("Mute list saved");
    } }, "Save mute list")));
  wrap.append(mute);

  /* sources */
  const src = section("📡 Sources", "Add any RSS/Atom URL. YouTube: use the channel feed URL.");
  const sList = el("div", { class: "inline-list" });
  state.allSources.forEach((s) => sList.append(sourceRow(s)));
  const sName = el("input", { type: "text", placeholder: "Name" });
  const sUrl = el("input", { type: "text", placeholder: "Feed URL (https://…/rss)" });
  const sType = el("select", {}, el("option", { value: "news" }, "news"), el("option", { value: "video" }, "video"));
  const sCat = el("input", { type: "text", placeholder: "Category" });
  src.append(sList, el("div", { class: "field" }, sName, sUrl, sType, sCat,
    el("button", { class: "primary-btn", onclick: async () => {
      if (!sUrl.value.trim()) return;
      const r = await api("add_source", sName.value.trim(), sUrl.value.trim(), sType.value, sCat.value.trim() || "Custom");
      if (r.error) toast(r.error); else { toast("Source added"); renderSettings(); }
    } }, "+ Add")));
  src.append(el("div", { class: "btn-row" },
    el("button", { class: "ghost-btn", onclick: exportOpml }, "⬇ Export OPML"),
    el("button", { class: "ghost-btn", onclick: importOpml }, "⬆ Import OPML")));
  wrap.append(src);

  /* tags */
  const tg = section("🏷️ Tags", "Tags match when any keyword appears in an item. Fully editable.");
  const tList = el("div", { class: "inline-list" });
  state.tags.forEach((t) => {
    tList.append(el("div", { class: "li" },
      el("span", { class: "dot", style: `width:10px;height:10px;border-radius:50%;background:${t.color};display:inline-block` }),
      el("span", { class: "grow" }, `${t.name} `, el("span", { class: "muted" }, `· ${(t.keywords || []).length} keywords`)),
      el("button", { class: "ghost-btn", onclick: async () => {
        await api("remove_tag", t.name); renderSettings();
      } }, "Remove")));
  });
  const tName = el("input", { type: "text", placeholder: "Tag name" });
  const tColor = el("input", { type: "text", placeholder: "#38bdf8" });
  const tKw = el("input", { type: "text", placeholder: "keywords, comma, separated" });
  tg.append(tList, el("div", { class: "field" }, tName, tColor, tKw,
    el("button", { class: "primary-btn", onclick: async () => {
      if (!tName.value.trim()) return;
      await api("add_tag", tName.value.trim(), tColor.value.trim() || "#64748b", tKw.value);
      toast("Tag saved"); renderSettings();
    } }, "+ Add / merge")));
  wrap.append(tg);

  /* advanced raw */
  const adv = section("🧩 Advanced (raw config.yaml)",
    "Edit everything at once. Saved on validation. You can also open the file in your editor.");
  const ta = el("textarea", { id: "rawCfg" });
  const r = await api("get_raw_config");
  ta.value = r.text || "";
  adv.append(ta, el("div", { class: "btn-row" },
    el("button", { class: "primary-btn", onclick: async () => {
      const res = await api("save_raw_config", ta.value);
      if (res.error) toast(res.error); else { toast("Config saved"); boot(); }
    } }, "Save YAML"),
    el("button", { class: "ghost-btn", onclick: () => api("open_config_in_editor") }, "Open in editor"),
    el("button", { class: "ghost-btn", onclick: () => api("open_data_folder") }, "Open data folder")));
  wrap.append(adv);

  root.append(wrap);
}

function sourceRow(s) {
  const li = el("div", { class: "li" });
  const renderView = () => {
    li.className = "li";
    li.innerHTML = "";
    li.append(
      el("span", { class: "grow" }, `${s.name} `,
        el("span", { class: "muted" }, `· ${s.type} · ${s.category}`)),
      el("button", { class: "ghost-btn", onclick: renderEdit }, "Edit"),
      el("button", { class: "ghost-btn", onclick: async () => {
        if (!confirm(`Remove source “${s.name}”?`)) return;
        await api("remove_source", s.url); renderSettings();
      } }, "Remove"));
  };
  const renderEdit = () => {
    li.className = "li editing";
    li.innerHTML = "";
    const name = el("input", { type: "text", value: s.name });
    const url = el("input", { type: "text", class: "e-url", value: s.url });
    const type = el("select", {}, el("option", { value: "news" }, "news"),
                                   el("option", { value: "video" }, "video"));
    type.value = s.type || "news";
    const cat = el("input", { type: "text", value: s.category || "" });
    const save = el("button", { class: "primary-btn", onclick: async () => {
      const r = await api("update_source", s.url, name.value.trim(),
                          url.value.trim(), type.value, cat.value.trim());
      if (r.error) { toast(r.error); return; }
      toast("Source updated"); renderSettings();
    } }, "Save");
    li.append(el("div", { class: "edit-fields" }, name, url, type, cat),
              save, el("button", { class: "ghost-btn", onclick: renderView }, "Cancel"));
    name.focus();
  };
  renderView();
  return li;
}

function section(title, desc) {
  return el("div", { class: "card-sec" }, el("h2", {}, title), el("div", { class: "desc" }, desc));
}
function numberField(label, key, val) {
  const inp = el("input", { type: "number", value: val });
  inp.addEventListener("change", async () => {
    await api("update_setting", key, Number(inp.value));
    state.settings[key] = Number(inp.value); toast("Saved");
  });
  return el("div", { class: "field" }, el("label", {}, label), inp);
}
function toggleField(label, key, val) {
  return toggleRaw(label, val, async (v) => {
    await api("update_setting", key, v); state.settings[key] = v;
    if (key === "strict_full_content") { $("#strictToggle").checked = v; }
  });
}
function toggleRaw(label, val, onChange) {
  const inp = el("input", { type: "checkbox" });
  inp.checked = !!val;
  inp.addEventListener("change", () => onChange(inp.checked));
  return el("div", { class: "field" },
    el("label", {}, label),
    el("label", { class: "switch" }, inp, el("span", {}, "on")));
}

async function exportOpml() {
  const r = await api("export_opml");
  if (r.path) toast("Exported to " + r.path);
  else toast(r.error || "Export failed");
}
async function importOpml() {
  const text = prompt("Paste OPML XML to import its feeds:");
  if (!text) return;
  const r = await api("import_opml", text);
  toast(`Imported ${r.added || 0} feeds`); renderSettings();
}

/* --------------------- global link handling (core safety) ----------------
 * A hyperlink must NEVER navigate the app itself to a live web page - that
 * would run the page's JS/ads/popups and break the no-live-page security
 * model (and could strand the user with no back button). Every http(s) link
 * is intercepted and opened in the real external browser instead.
 */
function anchorFrom(target) {
  return target && target.closest ? target.closest("a[href]") : null;
}
function isHttp(href) { return /^https?:\/\//i.test(href || ""); }

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (e) { /* fall through to execCommand */ }
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.focus(); ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch (e) { return false; }
}

function showLinkHover(href) {
  const el = $("#linkHover");
  el.textContent = href;
  el.classList.remove("hidden");
}
function hideLinkHover() { $("#linkHover").classList.add("hidden"); }

function hideLinkMenu() { $("#linkMenu").classList.add("hidden"); }
function showLinkMenu(x, y, href) {
  const menu = $("#linkMenu");
  menu.innerHTML = "";
  menu.append(el("div", { class: "lm-url", text: href }));
  menu.append(el("button", { onclick: async () => {
    hideLinkMenu();
    toast((await copyText(href)) ? "Link copied to clipboard" : "Copy failed");
  } }, "📋 Copy link address"));
  menu.append(el("button", { onclick: () => { hideLinkMenu(); api("open_external", href); } },
    "↗ Open in browser"));
  menu.classList.remove("hidden");
  // position, keeping it on-screen
  const vw = window.innerWidth, vh = window.innerHeight;
  const r = menu.getBoundingClientRect();
  menu.style.left = Math.min(x, vw - r.width - 8) + "px";
  menu.style.top = Math.min(y, vh - r.height - 8) + "px";
}

function wireGlobalLinks() {
  const openExternal = (e) => {
    const a = anchorFrom(e.target);
    if (!a) return;
    const href = a.getAttribute("href") || "";
    if (isHttp(href)) {
      e.preventDefault(); e.stopPropagation();
      api("open_external", href);
    } else if (!href.startsWith("#")) {
      e.preventDefault();   // block non-http schemes outright
    }
  };
  // capture phase so we beat any default navigation
  document.addEventListener("click", openExternal, true);
  document.addEventListener("auxclick", openExternal, true); // middle-click etc.

  document.addEventListener("mouseover", (e) => {
    const a = anchorFrom(e.target);
    if (a && isHttp(a.getAttribute("href"))) showLinkHover(a.getAttribute("href"));
  });
  document.addEventListener("mouseout", (e) => {
    if (anchorFrom(e.target)) hideLinkHover();
  });

  document.addEventListener("contextmenu", (e) => {
    const a = anchorFrom(e.target);
    if (!a) return;                     // let tag-chip / default menus work elsewhere
    const href = a.getAttribute("href") || "";
    if (!isHttp(href)) return;
    e.preventDefault();
    showLinkMenu(e.clientX, e.clientY, href);
  });

  // dismiss the menu on any outside interaction
  document.addEventListener("click", (e) => {
    if (!e.target.closest || !e.target.closest("#linkMenu")) hideLinkMenu();
  });
  document.addEventListener("scroll", hideLinkMenu, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideLinkMenu(); });
}

/* ----------------------------- go --------------------------------------- */
wireGlobalLinks();   // active immediately, before any data loads
boot().catch((e) => setStatus("Startup error: " + e));
