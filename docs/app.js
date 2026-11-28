"use strict";
// CyberBrief – interfaz. Todo el contenido externo se inserta como texto (nunca innerHTML)
// para que un feed malicioso no pueda inyectar HTML/JS.

const DATA_URL = "data/news.json";
const PAGE = 150;

const TABS = [
  { id: "all",    label: "Todo",       test: () => true },
  { id: "urgent", label: "Urgente",    test: i => i.urgent },
  { id: "es",     label: "España",     test: i => i.region === "es" },
  { id: "global", label: "Global",     test: i => i.region === "global" && i.category === "noticias" },
  { id: "vulns",  label: "Vulns",      test: i => i.category === "vulnerabilidades" },
  { id: "avisos", label: "Avisos",     test: i => i.category === "avisos" },
];

// ---------- almacenamiento local (puede fallar en algunos navegadores) ----------
const store = {
  get(k, def) { try { const v = localStorage.getItem("cb." + k); return v === null ? def : JSON.parse(v); } catch { return def; } },
  set(k, v)   { try { localStorage.setItem("cb." + k, JSON.stringify(v)); } catch { /* sin almacenamiento */ } },
};

const state = {
  data: null,
  tab: store.get("tab", "all"),
  query: "",
  onlyUnread: store.get("onlyUnread", false),
  onlyKw: store.get("onlyKw", false),
  keywords: store.get("keywords", []),
  hidden: new Set(store.get("hiddenSources", [])),
  read: new Set(store.get("read", [])),
  prevVisit: store.get("lastVisit", null),
  limit: PAGE,
};
store.set("lastVisit", new Date().toISOString());

const $ = s => document.querySelector(s);

// ---------- helpers DOM ----------
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) n.append(k instanceof Node ? k : String(k));
  return n;
}

function safeUrl(u) {
  try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : null; } catch { return null; }
}

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

// Devuelve un fragmento con los términos resaltados en <mark>, sin usar innerHTML
function highlight(text, terms) {
  const frag = document.createDocumentFragment();
  const list = terms.filter(t => t.length > 1);
  if (!list.length) { frag.append(text); return frag; }
  const re = new RegExp("(" + list.map(escapeRe).join("|") + ")", "gi");
  let last = 0;
  for (const m of text.matchAll(re)) {
    frag.append(text.slice(last, m.index), el("mark", {}, m[0]));
    last = m.index + m[0].length;
  }
  frag.append(text.slice(last));
  return frag;
}

function timeAgo(iso) {
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 60) return "ahora";
  if (s < 3600) return `hace ${Math.floor(s / 60)} min`;
  if (s < 86400) return `hace ${Math.floor(s / 3600)} h`;
  return `hace ${Math.floor(s / 86400)} d`;
}

function dayLabel(iso) {
  const d = new Date(iso), today = new Date();
  const key = x => x.toDateString();
  const y = new Date(); y.setDate(today.getDate() - 1);
  if (key(d) === key(today)) return "Hoy";
  if (key(d) === key(y)) return "Ayer";
  return d.toLocaleDateString("es-ES", { weekday: "long", day: "numeric", month: "long" });
}

// ---------- filtros ----------
const haystack = i => (i.title + " " + i.summary + " " + i.source + " " + (i.cves || []).join(" ")).toLowerCase();
const kwHit = i => state.keywords.length && state.keywords.some(k => haystack(i).includes(k));

function baseFilter(i) {
  if (state.hidden.has(i.source)) return false;
  if (state.onlyUnread && state.read.has(i.id)) return false;
  if (state.onlyKw && !kwHit(i)) return false;
  if (state.query) {
    const h = haystack(i);
    if (!state.query.split(/\s+/).every(w => h.includes(w))) return false;
  }
  return true;
}

// ---------- render ----------
function renderTabs(base) {
  const nav = $("#tabs");
  nav.replaceChildren(...TABS.map(t => {
    const n = base.filter(t.test).length;
    return el("button", {
      class: "tab" + (t.id === "urgent" ? " urgent" : ""), role: "tab",
      "aria-selected": String(state.tab === t.id),
      onclick: () => { state.tab = t.id; store.set("tab", t.id); state.limit = PAGE; render(); window.scrollTo(0, 0); },
    }, t.label, el("span", { class: "n" }, n));
  }));
}

function card(i) {
  const url = safeUrl(i.link);
  const isNew = state.prevVisit && (i.first_seen || i.published) > state.prevVisit;
  const terms = [...state.keywords, ...(state.query ? state.query.split(/\s+/) : [])];
  const markRead = () => { state.read.add(i.id); saveRead(); node.classList.add("read"); };

  const meta = el("div", { class: "meta" },
    isNew && !state.read.has(i.id) ? el("span", { class: "new-dot", title: "Nuevo desde tu última visita" }) : null,
    i.urgent ? el("span", { class: "badge b-urgent" }, "URGENTE") : null,
    i.kev ? el("span", { class: "badge b-kev" }, "KEV") : null,
    i.cvss ? el("span", { class: "badge b-cvss" }, "CVSS " + i.cvss) : null,
    i.region === "es" ? el("span", { class: "badge b-es" }, "ES") : null,
    kwHit(i) ? el("span", { class: "badge b-kw" }, "KEYWORD") : null,
    el("span", {}, i.source),
    el("span", {}, "· " + timeAgo(i.published)),
  );

  const title = el("h3", {}, url
    ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer", onclick: markRead, onauxclick: markRead },
        highlight(i.title, terms))
    : highlight(i.title, terms));

  const summary = i.summary
    ? el("p", { onclick: e => e.currentTarget.classList.toggle("open") }, highlight(i.summary, terms))
    : null;

  const cves = (i.cves || []).length
    ? el("div", { class: "cves" }, i.cves.slice(0, 6).map(c =>
        el("a", { class: "cve", href: "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(c),
                  target: "_blank", rel: "noopener noreferrer" }, c)))
    : null;

  const node = el("article", { class: "card" + (i.urgent ? " urgent" : "") + (state.read.has(i.id) ? " read" : "") },
    meta, title, summary, cves);
  return node;
}

function render() {
  const d = state.data;
  if (!d) return;
  const base = d.items.filter(baseFilter);
  renderTabs(base);
  const tab = TABS.find(t => t.id === state.tab) || TABS[0];
  const items = base.filter(tab.test);

  const unread = items.filter(i => !state.read.has(i.id)).length;
  const fresh = state.prevVisit ? items.filter(i => (i.first_seen || i.published) > state.prevVisit).length : 0;
  $("#summary").textContent = `${items.length} noticias · ${unread} sin leer` + (fresh ? ` · ${fresh} nuevas desde tu última visita` : "");

  const list = $("#list");
  if (!items.length) { list.replaceChildren(el("div", { class: "empty" }, "Nada por aquí con estos filtros.")); return; }

  const out = [];
  let day = null;
  for (const i of items.slice(0, state.limit)) {
    const dl = dayLabel(i.published);
    if (dl !== day) { out.push(el("div", { class: "day" }, dl)); day = dl; }
    out.push(card(i));
  }
  if (items.length > state.limit) {
    out.push(el("button", { class: "more", onclick: () => { state.limit += PAGE; render(); } },
      `Ver ${Math.min(PAGE, items.length - state.limit)} más`));
  }
  list.replaceChildren(...out);
}

function renderMeta() {
  const d = state.data;
  const age = (Date.now() - new Date(d.generated_at)) / 3600000;
  const up = $("#updated");
  up.textContent = "act. " + timeAgo(d.generated_at);
  up.style.color = age > 3 ? "var(--warn)" : "";
  up.title = "Última actualización de datos: " + new Date(d.generated_at).toLocaleString("es-ES");

  const bad = d.sources.filter(s => !s.ok);
  $("#sources").replaceChildren(
    el("div", {}, `Fuentes: ${d.sources.length - bad.length}/${d.sources.length} OK`),
    ...bad.map(s => el("div", { class: "bad", title: s.error || "" }, `✗ ${s.name}: ${s.error || "error"}`)),
  );
}

function saveRead() {
  // guardamos como mucho 5000 ids para no llenar el almacenamiento
  store.set("read", [...state.read].slice(-5000));
}

// ---------- carga ----------
async function load() {
  const btn = $("#refresh");
  btn.classList.add("spin");
  try {
    const r = await fetch(DATA_URL + "?t=" + Date.now(), { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    state.data = await r.json();
    renderMeta();
    render();
  } catch (e) {
    if (!state.data) $("#list").replaceChildren(el("div", { class: "empty" }, "No se pudieron cargar las noticias (" + e.message + ")."));
  } finally {
    btn.classList.remove("spin");
  }
}

// ---------- ajustes ----------
function openSettings() {
  $("#keywords").value = state.keywords.join("\n");
  const names = [...new Set((state.data?.sources || []).map(s => s.name))].sort();
  $("#source-toggles").replaceChildren(...names.map(n =>
    el("label", {}, el("input", { type: "checkbox", value: n, checked: !state.hidden.has(n) }), n)));
  $("#settings").showModal();
}

$("#settings").addEventListener("close", () => {
  if ($("#settings").returnValue !== "ok") return;
  state.keywords = $("#keywords").value.split("\n").map(s => s.trim().toLowerCase()).filter(Boolean);
  state.hidden = new Set([...document.querySelectorAll("#source-toggles input")].filter(c => !c.checked).map(c => c.value));
  store.set("keywords", state.keywords);
  store.set("hiddenSources", [...state.hidden]);
  render();
});

$("#reset-read").addEventListener("click", () => { state.read.clear(); saveRead(); render(); });
$("#open-settings").addEventListener("click", openSettings);
$("#refresh").addEventListener("click", load);

let t;
$("#search").addEventListener("input", e => {
  clearTimeout(t);
  t = setTimeout(() => { state.query = e.target.value.trim().toLowerCase(); state.limit = PAGE; render(); }, 150);
});

for (const [id, key] of [["only-unread", "onlyUnread"], ["only-keywords", "onlyKw"]]) {
  const c = $("#" + id);
  c.checked = state[key];
  c.addEventListener("change", () => { state[key] = c.checked; store.set(key, c.checked); render(); });
}

$("#mark-all").addEventListener("click", () => {
  const tab = TABS.find(x => x.id === state.tab) || TABS[0];
  state.data.items.filter(baseFilter).filter(tab.test).forEach(i => state.read.add(i.id));
  saveRead(); render();
});

// Al volver a la app tras un rato, recarga sola
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && state.data &&
      Date.now() - new Date(state.data.generated_at) > 10 * 60000) load();
});

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
load();
