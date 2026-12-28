// Staff UI. Data is rendered with textContent only; nothing from the API is parsed as HTML.
"use strict";
const $ = (id) => document.getElementById(id);
const pageEl = $("page"), drawer = $("drawer"), scrim = $("scrim"), tip = $("tip");
let token = sessionStorage.getItem("staff-token") || "";
// The chosen site scopes every screen, export and feed; "" is all.
let site = localStorage.getItem("staff-site") || "";
function scoped(path) {
  if (!site) return path;
  return path + (path.includes("?") ? "&" : "?") + new URLSearchParams({ scope: site });
}
let status = null;
let cur = { page: "", key: "" };
const SVGNS = "http://www.w3.org/2000/svg";

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "on") for (const [ev, f] of Object.entries(v)) e.addEventListener(ev, f);
    else if (k === "style") for (const [p, x] of Object.entries(v)) e.style.setProperty(p, x);
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat(3)) if (k != null && k !== false) e.append(k instanceof Node ? k : String(k));
  return e;
}
function svg(tag, attrs, ...kids) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) e.setAttribute(k, v);
  for (const k of kids.flat()) if (k != null) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
function icon(d) { return svg("svg", { viewBox: "0 0 24 24" }, svg("path", { d })); }
const I = {
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
  dl: "M12 3v12M7 10l5 5 5-5M5 21h14",
  filter: "M3 5h18l-7 8v6l-4 2v-8z",
  bell: "M6 8a6 6 0 1 1 12 0c0 7 3 8 3 8H3s3-1 3-8M10 20a2 2 0 0 0 4 0",
  sync: "M21 12a9 9 0 0 1-15.5 6.2M3 12A9 9 0 0 1 18.5 5.8M21 4v5h-5M3 20v-5h5",
  print: "M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v7H6z",
};

async function api(path, opts) {
  const headers = { "X-Staff": "1" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(!opts || !opts.method ? scoped(path) : path, { ...opts, headers });
  if (r.status === 401) {
    const t = prompt("Staff API token");
    if (t) { token = t; sessionStorage.setItem("staff-token", t); return api(path, opts); }
  }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.message || r.statusText);
  return body;
}
function toast(msg) { const t = $("toast"); t.textContent = msg; t.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(() => (t.hidden = true), 2600); }

const fmt = (n) => (n || 0).toLocaleString("en-US");
const day = (s) => (!s || s.startsWith("0001") ? "" : s.slice(0, 10));
const when = (s) => (!s || s.startsWith("0001") ? "—" : s.replace("T", " ").slice(0, 16) + " UTC");
function ago(s) {
  if (!s || s.startsWith("0001")) return "—";
  const m = Math.round((Date.now() - Date.parse(s)) / 60000);
  return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago";
}
const pct = (x) => (x * 100 >= 10 ? (x * 100).toFixed(0) : (x * 100).toFixed(1)) + "%";
const tierName = { 1: "Act now", 2: "Urgent", 3: "Plan", 4: "Monitor" };
const tierHelp = {
  1: "Exploited in the wild, on a server or critical asset",
  2: "Exploited in the wild anywhere, or likely exploited (EPSS) on a server",
  3: "Likely exploited (EPSS), or critical CVSS on a server",
  4: "No exploitation signal",
};
const tierPill = (t) => el("span", { class: "tier p" + t, title: tierHelp[t] }, "P" + t);
const tcol = (t) => "var(--t" + t + ")";

// ---------- tooltip ----------
function showTip(e, title, rows) {
  tip.replaceChildren(el("b", {}, title), ...(rows || []).map(([c, l, v]) => el("div", { class: "r" }, c ? el("i", { style: { background: c } }) : null, l, v != null ? el("em", {}, v) : null)));
  tip.hidden = false;
  const x = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8), y = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
function hideTip() { tip.hidden = true; }
function tipOn(node, title, rows) {
  node.addEventListener("mousemove", (e) => showTip(e, title, typeof rows === "function" ? rows() : rows));
  node.addEventListener("mouseleave", hideTip);
  return node;
}

// ---------- routing ----------
function parseHash() {
  const h = location.hash.slice(1) || "/dashboard";
  const i = h.indexOf("?");
  const path = i < 0 ? h : h.slice(0, i);
  return { parts: path.split("/").filter(Boolean), p: new URLSearchParams(i < 0 ? "" : h.slice(i + 1)) };
}
let lastList = "#/dashboard";
function route() {
  hideTip();
  const { parts, p } = parseHash();
  if (parts[0] === "cve" && parts[1]) {
    if (!cur.page) render("dashboard", new URLSearchParams());
    openDrawer(decodeURIComponent(parts[1]));
    return;
  }
  closeDrawer(true);
  lastList = location.hash || "#/dashboard";
  render(parts[0] || "dashboard", p);
}
function nav(p) { location.hash = "#/" + cur.page + (p.toString() ? "?" + p : ""); }

// Tab title: "Page - Staff"; an open CVE reads "CVE-…: title - Staff".
let pageTitle = "", cveTitle = "";
function setTitle() { const t = cveTitle || pageTitle; document.title = (t ? t + " - " : "") + "Staff"; }

function frame(crumb, title, actions) {
  pageTitle = title; setTitle();
  const subEl = el("div", { class: "sub" });
  const body = el("div", { class: "pbody" });
  const head = el("div", { class: "pbody", style: { padding: "0" } });
  const errs = status ? status.jobs.filter((j) => j.error).map((j) => j.label) : [];
  const banner = errs.length && cur.page !== "sources" ? el("div", { class: "banner" }, "Sync problem: " + errs.join(", ") + ". ", el("a", { href: "#/sources" }, "See data sources")) : null;
  pageEl.replaceChildren(el("header", { class: "phead" },
    el("div", {}, el("div", { class: "crumb" }, "Staff / " + crumb), el("h1", {}, title), subEl),
    el("div", { class: "actions" }, actions || [])), banner ? el("div", { style: { padding: "16px 28px 0" } }, banner) : head, body);
  pageEl.scrollTop = 0;
  return { body, subEl };
}

function render(page, p) {
  const key = page + "?" + p.toString() + "@" + site;
  const qs = p.toString();
  const view = [...document.querySelectorAll(".nav > a.view")].find((a) => (a.dataset.vpage || "vulns") === page && a.dataset.view === qs);
  document.querySelectorAll(".nav > a").forEach((a) => a.classList.toggle("on", view ? a === view : a.dataset.page === page));
  if (key === cur.key && page !== "sources") return;
  cur = { page, key };
  if (page === "apps") { location.replace("#/fix"); return; }
  if (page === "signals") { location.replace("#/alerts" + location.hash.slice(10)); return; }
  const pages = { dashboard: pgDashboard, report: pgReport, vulns: pgVulns, fix: pgFix, hosts: pgHosts, eol: pgEOL, alerts: pgAlerts, sources: pgSources };
  (pages[page] || pgDashboard)(p);
}

function skeleton(n) { return el("div", { class: "card body" }, Array.from({ length: n || 6 }, (_, i) => el("div", { class: "skel", style: { width: 60 + ((i * 37) % 40) + "%" } }))); }

// When SentinelOne last scanned the endpoints; not the same as when Staff read the result.
function scanBar(sc, synced) {
  if (!sc || !sc.endpoints) return null;
  const item = (label, value, note, title) => el("div", { title }, el("span", {}, label), el("b", {}, value), el("small", {}, note));
  return el("section", { class: "scanbar", "aria-label": "SentinelOne scan times" },
    item("Last SentinelOne scan", longDay(sc.main_day), fmt(sc.main_count) + " of " + fmt(sc.endpoints) + " endpoints",
      "The day on which most endpoints had their last SentinelOne scan (UTC)"),
    item("Newest endpoint scan", when(sc.newest), ago(sc.newest), "The newest scan of any single endpoint"),
    item("Not scanned in " + sc.stale_days + " days", fmt(sc.stale), sc.stale === 1 ? "endpoint" : "endpoints", "Endpoints whose last SentinelOne scan is older than " + sc.stale_days + " days"),
    item("Read by Staff", when(synced), ago(synced), "When Staff last read SentinelOne Application Risk"));
}

// ---------- dashboard ----------
async function pgDashboard() {
  const { body, subEl } = frame("Overview", "Dashboard", []);
  body.append(skeleton(8));
  let d;
  try { d = await api("/api/v1/dashboard"); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "dashboard") return;
  subEl.textContent = "KEV " + (d.kev_version || "—") + " · EPSS " + (d.epss_date || "—");
  body.replaceChildren();
  const scan = scanBar(d.scan, d.s1_synced);
  if (scan) body.append(scan);
  if (!d.cves) body.append(el("div", { class: "card", style: { "margin-bottom": "14px" } }, el("div", { class: "empty" },
    status && !status.sentinelone ? "SentinelOne is not configured. See Data sources." : "The first SentinelOne sync is still running. Numbers appear as CVE lists arrive.")));
  const kpi = (lbl, val, foot, c, href) => el("div", { class: "kpi", style: c ? { "--c": c } : null, role: "link", tabindex: "0", on: { click: () => (location.hash = href) } },
    el("div", { class: "lbl" }, c ? el("i", { class: "sw", style: { background: c } }) : null, lbl), el("div", { class: "val" }, val), el("div", { class: "foot" }, foot));
  body.append(el("div", { class: "kpis" },
    kpi("P1 · Act now", fmt(d.tiers[1]), "Exploited, on servers", tcol(1), "#/vulns?tier=1"),
    kpi("P2 · Urgent", fmt(d.tiers[2]), "Exploited, or likely on a server", tcol(2), "#/vulns?tier=2"),
    kpi("P3 · Plan", fmt(d.tiers[3]), "Likely exploited or critical", tcol(3), "#/vulns?tier=3"),
    kpi("In CISA KEV", fmt(d.kev), fmt(d.ransomware) + " used by ransomware", null, "#/vulns?exploit=kev"),
    kpi("Endpoints at P1/P2", fmt(d.hosts), fmt(d.servers) + " servers or critical", null, "#/vulns?tier=1&tier=2&asset=server"),
    kpi("Versions to update", fmt(d.act_apps), "Carrying P1/P2 CVEs", null, "#/fix?tier=1&tier=2"),
  ));
  const legend = (tiers) => el("div", { class: "legend" }, tiers.map((t) => el("span", {}, el("i", { class: "sw", style: { background: tcol(t) } }), "P" + t + " " + tierName[t])));
  const card = (cls, title, right, ...kids) => el("section", { class: "card " + cls }, el("header", {}, el("h3", {}, title), right || null), el("div", { class: "body" }, kids));
  const grid = el("div", { class: "grid" });
  body.append(grid);
  grid.append(card("c7", "Health score", el("span", { class: "muted" }, "Based on CISA KEV and ransomware use"), healthCard(d.health, d.history || [])));
  grid.append(card("c5", "Exposure age", legend([1, 2, 3]), ageChart(d.age || [])));
  const multi = (d.sites || []).length > 1;
  grid.append(card("c7", "Update first", el("a", { href: "#/fix" }, "Remediation plan"),
    hbars((d.products || []).map((x) => ({ label: x.name, small: x.vendor, tiers: x.tiers, href: "#/fix?" + new URLSearchParams({ q: x.name }) })), [1, 2, 3]),
    el("div", { class: "note", style: { "margin-top": "10px" } }, "Products whose update closes the most P1, P2 and P3 CVEs. Bars count distinct CVEs across all vulnerable versions."),
    el("div", { style: { "margin-top": "10px" } }, legend([1, 2, 3]))));
  const vendorsCard = (cls) => card(cls, "Vendors", el("span", { class: "muted" }, "P1–P3 CVEs"),
    hbars((d.vendors || []).map((s) => ({ label: s.name, tiers: s.tiers, href: "#/vulns?" + new URLSearchParams({ vendor: s.name }) })), [1, 2, 3]),
    el("div", { style: { "margin-top": "12px" } }, legend([1, 2, 3])));
  if (multi) grid.append(card("c5", "By site", el("span", { class: "muted" }, "P1–P3 CVEs"),
    hbars((d.sites || []).map((s) => ({ label: s.name, tiers: s.tiers, href: "#/vulns?" + new URLSearchParams({ site: s.name }) })), [1, 2, 3]),
    el("div", { style: { "margin-top": "12px" } }, legend([1, 2, 3]))));
  else grid.append(vendorsCard("c5"));
  grid.append(card("c6", "Recently added to CISA KEV", el("span", { class: "muted" }, "by date added, not CVE year · ", el("a", { href: "#/vulns?exploit=kev&sort=kev" }, "All KEV")), kevTable(d.new_kev || [])));
  grid.append(card("c6", "Latest alerts", el("a", { href: "#/alerts" }, "All alerts"), eventsMini(d.events || [])));
  if (multi) grid.append(vendorsCard("c12"));
}

// ---------- executive report ----------
// One A4 report for management: where we stand, what changed in the period, what to update
// first. The browser's print dialog saves it as PDF; print styles are in app.css and swiss.css.
const longDay = (s) => new Date(s.slice(0, 10) + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
async function pgReport(p) {
  const days = [7, 30, 90].includes(+p.get("days")) ? +p.get("days") : 30;
  const period = el("select", { class: "input", "aria-label": "Report period", on: { change: (e) => { p.set("days", e.target.value); nav(p); } } },
    [7, 30, 90].map((n) => el("option", { value: n, selected: n === days ? "" : null }, "Last " + n + " days")));
  const print = el("button", { class: "btn pri", type: "button", disabled: "", on: { click: () => window.print() } }, icon(I.print), "Print / Save as PDF");
  const { body, subEl } = frame("Overview", "Report", [period, print]);
  subEl.textContent = "A summary for management. Print it or save it as PDF from the print dialog.";
  body.append(skeleton(8));
  let r;
  try { r = await api("/api/v1/report?days=" + days); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "report") return;
  print.disabled = false;
  const d = r.dash, b = r.baseline, from = longDay(r.from), to = longDay(r.generated);
  const sheet = el("article", { class: "report" });
  body.replaceChildren(sheet);

  sheet.append(el("header", { class: "rhead" },
    el("div", {}, el("div", { class: "rkick" }, "Vulnerability management · Executive report"),
      el("h2", {}, from + " – " + to),
      el("div", { class: "muted" }, (r.sites.length ? "Sites: " + r.sites.join(", ") + " · " : "") + (d.scan && d.scan.endpoints ? "Last SentinelOne scan " + longDay(d.scan.main_day) + " · " : "") + "Prepared " + when(r.generated))),
    el("img", { src: "logo.svg", alt: "", width: 40, height: 40 })));
  if (!d.cves) { sheet.append(el("div", { class: "empty" }, "No SentinelOne data yet. The report fills in after the first sync.")); return; }

  // Summary in words.
  const sinceTxt = (n, unit) => (n > 0 ? "up " : "down ") + fmt(Math.abs(n)) + (unit || "") + " since " + from;
  const [bandLabel] = bandInfo[d.health.band] || ["—"];
  const sum = [];
  sum.push("Health score is " + d.health.score + " of 100 (" + bandLabel.toLowerCase() + ")" +
    (b && b.health && b.health !== d.health.score ? ", " + sinceTxt(d.health.score - b.health, " points") : "") + ".");
  sum.push(plural(d.tiers[1], "CVE") + (d.tiers[1] === 1 ? " is" : " are") + " exploited in the wild and installed on servers or critical assets (P1); " +
    fmt(d.tiers[2]) + " more need urgent action (P2).");
  sum.push(plural(d.hosts, "endpoint") + ", " + fmt(d.servers) + " of them servers or critical, carry a P1 or P2 CVE.");
  sum.push(fmt(d.kev) + " of our CVEs are in the CISA Known Exploited Vulnerabilities catalog; " + fmt(d.kev_overdue) + " are past CISA's remediation due date and " +
    fmt(d.ransomware) + " are used by ransomware.");
  const top = (d.products || [])[0];
  if (top && top.tiers[1] + top.tiers[2] > 0) sum.push("The most valuable update is " + top.name + (top.vendor ? " (" + top.vendor + ")" : "") + ": it closes " +
    fmt(top.tiers[1]) + " P1 and " + fmt(top.tiers[2]) + " P2 CVEs on " + plural(top.endpoints, "install") + ".");
  const ev = r.events || {};
  const act = [[ev.kev_added, "joined CISA KEV"], [ev.exposed, "P1/P2 CVEs appeared on new applications"], [ev.resolved, "P1/P2 CVEs were resolved"]].filter((x) => x[0]);
  sum.push(act.length ? "In the period " + act.map(([n, t]) => fmt(n) + " " + (t === "joined CISA KEV" ? (n === 1 ? "CVE " : "CVEs ") + t : t)).join(", ") + "." : "No alerts were raised in the period.");
  sheet.append(el("section", { class: "rsec rkeep" }, el("h3", {}, "Summary"), el("ul", { class: "rsum" }, sum.map((s) => el("li", {}, s)))));

  // Key figures with change since the start of the period.
  const fig = (lbl, val, base, c, note) => {
    let dl = b && base != null ? el("span", { class: "rdl" }, "no change") : null;
    if (b && base != null && base !== val) dl = el("span", { class: "rdl " + (val < base ? "good" : "bad") }, (val > base ? "▲ +" : "▼ ") + fmt(val - base));
    return el("div", { class: "rfig", style: c ? { "--c": c } : null }, el("span", {}, lbl), el("b", {}, fmt(val)), dl, note ? el("small", {}, note) : null);
  };
  sheet.append(el("section", { class: "rsec rkeep" }, el("h3", {}, "Key figures", el("small", {}, b ? "change since " + longDay(b.date) : "changes show once the daily trend reaches back into the period")),
    el("div", { class: "rfigs" },
      fig("P1 · Act now", d.tiers[1], b && b.tiers[1], tcol(1), "Exploited, on servers"),
      fig("P2 · Urgent", d.tiers[2], b && b.tiers[2], tcol(2), "Exploited, or likely on a server"),
      fig("P3 · Plan", d.tiers[3], b && b.tiers[3], tcol(3), "Likely exploited or critical"),
      fig("In CISA KEV", d.kev, b && b.kev, null, fmt(d.ransomware) + " used by ransomware"),
      fig("Endpoints at P1/P2", d.hosts, b && b.hosts, null, fmt(d.servers) + " servers or critical"),
      fig("Versions to update", d.act_apps, null, null, "Carrying P1/P2 CVEs"))));

  const legend = (tiers) => el("div", { class: "legend" }, tiers.map((t) => el("span", {}, el("i", { class: "sw", style: { background: tcol(t) } }), "P" + t + " " + tierName[t])));
  sheet.append(el("section", { class: "rsec rkeep" }, el("h3", {}, "Health score", el("small", {}, "based on CISA KEV and ransomware use")), healthCard(d.health, r.trend)));
  sheet.append(el("section", { class: "rsec rkeep" }, el("h3", {}, "P1–P3 CVEs over the period"), trendChart(r.trend), legend([1, 2, 3])));

  // Update first.
  const prods = (d.products || []).filter((x) => x.tiers[1] + x.tiers[2] + x.tiers[3] > 0);
  sheet.append(el("section", { class: "rsec" }, el("h3", {}, "Update first", el("small", {}, "products whose update closes the most P1, P2 and P3 CVEs")),
    prods.length ? el("table", { class: "rtbl" },
      el("thead", {}, el("tr", {}, el("th", {}, "#"), el("th", {}, "Product"), el("th", { class: "num" }, "P1"), el("th", { class: "num" }, "P2"), el("th", { class: "num" }, "P3"),
        el("th", { class: "num" }, "KEV"), el("th", { class: "num" }, "Installs"), el("th", { class: "num" }, "Servers"), el("th", {}, "Since"))),
      el("tbody", {}, prods.map((x, i) => el("tr", {},
        el("td", { class: "muted" }, i + 1),
        el("td", {}, el("b", {}, x.name), x.vendor ? el("span", { class: "muted" }, " · " + x.vendor) : null, el("div", { class: "muted" }, plural((x.app_ids || []).length, "vulnerable version"))),
        [1, 2, 3].map((t) => el("td", { class: "num" }, x.tiers[t] ? el("span", { class: "tier p" + t }, fmt(x.tiers[t])) : el("span", { class: "muted" }, "—"))),
        el("td", { class: "num" }, x.kev ? fmt(x.kev) : "—", x.ransomware ? el("div", { class: "muted" }, fmt(x.ransomware) + " ransomware") : null),
        el("td", { class: "num" }, fmt(x.endpoints)),
        el("td", { class: "num" }, x.servers ? fmt(x.servers) : "—"),
        el("td", { class: "muted nowrap" }, x.oldest ? longDay(x.oldest) : "—"))))) :
      el("div", { class: "note" }, "No product carries a P1, P2 or P3 CVE.")));

  // Overdue KEV.
  sheet.append(el("section", { class: "rsec" }, el("h3", {}, "Past CISA's due date", el("small", {}, fmt(d.kev_overdue) + " known-exploited CVEs; the most urgent " + Math.min(10, r.overdue.length) + " shown")),
    r.overdue.length ? el("table", { class: "rtbl" },
      el("thead", {}, el("tr", {}, el("th", {}, "Priority"), el("th", {}, "CVE"), el("th", {}, "Installed in"), el("th", { class: "num" }, "Endpoints"), el("th", {}, "Due"))),
      el("tbody", {}, r.overdue.map((x) => el("tr", {},
        el("td", {}, tierPill(x.tier)),
        el("td", {}, el("span", { class: "mono" }, x.id), x.ransomware ? el("span", { class: "tag rw", style: { "margin-left": "6px" } }, "Ransomware") : null, el("div", { class: "muted rclip" }, x.title)),
        el("td", {}, (x.apps || [])[0] || "—", (x.apps || [])[1] ? el("div", { class: "muted" }, x.apps[1]) : null),
        el("td", { class: "num" }, fmt(x.endpoints), x.servers ? el("div", { class: "muted" }, plural(x.servers, "server")) : null),
        el("td", { class: "nowrap" }, longDay(x.due)))))) :
      el("div", { class: "note" }, "No known-exploited CVE is past CISA's due date.")));

  const multi = (d.sites || []).length > 1;
  sheet.append(el("section", { class: "rsec rcols rkeep" },
    el("div", {}, el("h3", {}, "Exposure age", el("small", {}, "P1–P3 CVEs by first detection")), ageChart(d.age || []), legend([1, 2, 3])),
    el("div", {}, el("h3", {}, multi ? "By site" : "By vendor", el("small", {}, "P1–P3 CVEs")),
      hbars((multi ? d.sites : d.vendors || []).map((s) => ({ label: s.name, tiers: s.tiers, href: "#/vulns?" + new URLSearchParams({ [multi ? "site" : "vendor"]: s.name }) })), [1, 2, 3]))));

  sheet.append(el("footer", { class: "rfoot" },
    el("p", {}, el("b", {}, "Priorities. "), [1, 2, 3, 4].map((t) => "P" + t + " " + tierName[t] + ": " + tierHelp[t].charAt(0).toLowerCase() + tierHelp[t].slice(1) + ". ")),
    el("p", {}, el("b", {}, "Sources. "), "SentinelOne Application Risk, " + (d.scan && d.scan.endpoints ? "most endpoints last scanned " + longDay(d.scan.main_day) + ", " : "") + "read " + when(d.s1_synced) + "; CISA KEV " + (d.kev_version || "—") +
      "; FIRST EPSS " + (d.epss_date || "—") + ". The health score loses points for KEV CVEs installed, past their due date, on servers, and for ransomware use.")));
}
// Paper keeps the theme, always in its day colours (print rules are in swiss.css). The report gets
// a file name of its own.
let titleBeforePrint = "";
window.addEventListener("beforeprint", () => {
  if (cur.page !== "report") return;
  titleBeforePrint = document.title;
  document.title = "Staff executive report " + new Date().toISOString().slice(0, 10);
});
window.addEventListener("afterprint", () => {
  if (titleBeforePrint) document.title = titleBeforePrint;
  titleBeforePrint = "";
});
const bandInfo = {
  healthy: ["Healthy", "✓"], fair: ["Fair", "!"], at_risk: ["At risk", "▲"], critical: ["Critical", "✕"],
};
function healthCard(h, hist) {
  const [bandLabel, bandIcon] = bandInfo[h.band] || ["—", ""];
  // gauge: 240° arc
  const R = 64, C = 80, a0 = 150, sweep = 240;
  const pt = (deg) => { const r = (deg * Math.PI) / 180; return [C + R * Math.cos(r), C + R * Math.sin(r)]; };
  const arc = (from, to) => { const [x1, y1] = pt(from), [x2, y2] = pt(to); return `M${x1} ${y1} A${R} ${R} 0 ${to - from > 180 ? 1 : 0} 1 ${x2} ${y2}`; };
  const g = svg("svg", { viewBox: "0 0 160 140", class: "gauge", role: "img", "aria-label": "Health score " + h.score + " of 100, " + bandLabel },
    svg("path", { class: "g-track", d: arc(a0, a0 + sweep) }),
    h.score > 0 ? svg("path", { class: "g-val band-" + h.band, d: arc(a0, a0 + (sweep * Math.max(1, h.score)) / 100) }) : null,
    svg("text", { class: "g-num", x: C, y: 86, "text-anchor": "middle" }, String(h.score)),
    svg("text", { class: "g-of", x: C, y: 106, "text-anchor": "middle" }, "of 100"));
  const scored = hist.filter((x) => x.health);
  let delta = null;
  if (scored.length >= 2) {
    const dv = scored[scored.length - 1].health - scored[scored.length - 2].health;
    delta = el("div", { class: "delta " + (dv > 0 ? "up" : dv < 0 ? "down" : "") }, (dv > 0 ? "▲ +" : dv < 0 ? "▼ " : "■ ") + dv + " since " + scored[scored.length - 2].date);
  }
  const left = el("div", { class: "hleft" }, g,
    el("div", { class: "band band-" + h.band }, el("i", {}, bandIcon), bandLabel),
    delta || el("div", { class: "note" }, scored.length ? "Daily history starts today." : "History starts after the first complete sync."));
  const rows = el("div", { class: "hparts" });
  for (const x of h.parts) {
    const bar = el("div", { class: "hbar" }, el("i", { style: { width: (x.lost / x.weight) * 100 + "%" } }));
    tipOn(bar, x.label, [[null, "Count", fmt(x.count)], [null, "Full penalty at", fmt(x.cap)], [null, "Points lost", x.lost.toFixed(1) + " of " + x.weight]]);
    rows.append(el("a", { class: "hpart", href: x.href },
      el("div", { class: "hl" }, el("span", {}, x.label), el("small", {}, fmt(x.count) + " · full penalty at " + fmt(x.cap))),
      bar, el("b", {}, "−" + x.lost.toFixed(1)), el("em", {}, "/ " + x.weight)));
  }
  return el("div", {}, [el("div", { class: "health" }, left, rows)]);
}

function stackRows(tiers, show) { return show.filter((t) => tiers[t]).map((t) => [tcol(t), "P" + t + " " + tierName[t], fmt(tiers[t])]); }

function hbars(items, show) {
  if (!items.length) return el("div", { class: "note" }, "No data yet.");
  const total = (t) => show.reduce((a, k) => a + (t[k] || 0), 0);
  const maxv = Math.max(1, ...items.map((x) => total(x.tiers)));
  const box = el("div", { class: "hbars" });
  for (const x of items) {
    const tot = total(x.tiers);
    const st = el("div", { class: "stack", style: { width: Math.max(1, (tot / maxv) * 100) + "%" }, on: { click: () => (location.hash = x.href) } },
      show.filter((t) => x.tiers[t]).map((t) => el("i", { style: { background: tcol(t), flex: String(x.tiers[t]) } })));
    tipOn(st, x.label + (x.small ? " · " + x.small : ""), () => stackRows(x.tiers, show));
    box.append(el("div", { class: "lab", title: x.label, on: { click: () => (location.hash = x.href) } }, x.label, x.small ? el("small", {}, x.small) : null),
      el("div", {}, st), el("div", { class: "tot" }, fmt(tot)));
  }
  return box;
}

function ageChart(groups) {
  const sum = (g) => g.tiers[1] + g.tiers[2] + g.tiers[3];
  const maxv = Math.max(1, ...groups.map(sum));
  const cols = el("div", { class: "cols" }), labs = el("div", { class: "colabs" });
  for (const g of groups) {
    const col = el("div", { class: "col" }, [3, 2, 1].filter((t) => g.tiers[t]).map((t) => el("i", { style: { background: tcol(t), height: (g.tiers[t] / maxv) * 100 + "%" } })));
    tipOn(col, "Installed " + g.name, () => [...stackRows(g.tiers, [1, 2, 3]), [null, "P4 Monitor", fmt(g.tiers[4])]]);
    cols.append(col);
    labs.append(el("span", {}, el("b", {}, fmt(g.tiers[1] + g.tiers[2])), g.name));
  }
  return el("div", {}, cols, labs, el("div", { class: "note", style: { "margin-top": "8px" } }, "Number: P1 + P2 CVEs open in each age band (oldest detection)."));
}

function trendChart(hist) {
  const wrap = el("div", { class: "trend" });
  if (hist.length < 2) {
    wrap.append(el("div", { class: "empty", style: { padding: "64px 20px" } },
      hist.length ? "The trend starts today (" + hist[0].date + "): P1 " + fmt(hist[0].tiers[1]) + " · P2 " + fmt(hist[0].tiers[2]) + " · P3 " + fmt(hist[0].tiers[3]) + ". A point is added after each sync, one per day." :
        "The trend starts after the first complete SentinelOne sync."));
    return wrap;
  }
  const W = 640, H = 200, L = 44, R = 30, T = 10, B = 24, series = [1, 2, 3];
  const maxv = Math.max(1, ...hist.flatMap((h) => series.map((t) => h.tiers[t])));
  const mag = Math.pow(10, Math.floor(Math.log10(maxv))), top = Math.ceil(maxv / mag) * mag;
  const x = (i) => L + (i / (hist.length - 1)) * (W - L - R), y = (v) => T + (1 - v / top) * (H - T - B);
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "CVEs per priority over time" });
  for (let k = 0; k <= 4; k++) {
    const v = (top / 4) * k;
    s.append(svg("line", { class: "grid-l", x1: L, x2: W - R, y1: y(v), y2: y(v) }), svg("text", { class: "ax", x: L - 8, y: y(v) + 4, "text-anchor": "end" }, fmt(Math.round(v))));
  }
  const step = Math.max(1, Math.ceil(hist.length / 6));
  hist.forEach((h, i) => { if (i % step === 0 || i === hist.length - 1) s.append(svg("text", { class: "ax", x: x(i), y: H - 6, "text-anchor": "middle" }, h.date.slice(5))); });
  for (const t of series) s.append(svg("path", { class: "ln", stroke: tcol(t), d: hist.map((h, i) => (i ? "L" : "M") + x(i) + " " + y(h.tiers[t])).join(" ") }));
  const last = hist[hist.length - 1];
  for (const t of series) s.append(svg("text", { class: "ax", x: W - R + 6, y: y(last.tiers[t]) + 4 }, "P" + t));
  const xh = svg("line", { class: "xh", y1: T, y2: H - B, x1: -10, x2: -10 });
  const dots = series.map((t) => svg("circle", { class: "pt", r: 4, fill: tcol(t), cx: -10, cy: -10 }));
  s.append(xh, ...dots);
  const hit = svg("rect", { x: L - 10, y: 0, width: W - L - R + 20, height: H, fill: "transparent", stroke: "none", class: "hit" });
  hit.addEventListener("mousemove", (e) => {
    const r = s.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * W;
    const i = Math.max(0, Math.min(hist.length - 1, Math.round(((px - L) / (W - L - R)) * (hist.length - 1))));
    const h = hist[i];
    xh.setAttribute("x1", x(i)); xh.setAttribute("x2", x(i));
    series.forEach((t, k) => { dots[k].setAttribute("cx", x(i)); dots[k].setAttribute("cy", y(h.tiers[t])); });
    showTip(e, h.date, [...series.map((t) => [tcol(t), "P" + t + " " + tierName[t], fmt(h.tiers[t])]), [null, "In CISA KEV", fmt(h.kev)], [null, "Endpoints at P1/P2", fmt(h.hosts)]]);
  });
  hit.addEventListener("mouseleave", () => { hideTip(); xh.setAttribute("x1", -10); xh.setAttribute("x2", -10); dots.forEach((d) => d.setAttribute("cx", -10)); });
  s.append(hit);
  wrap.append(s);
  return wrap;
}

function kevAgo(d) {
  const n = Math.floor((Date.now() - Date.parse(d + "T00:00:00Z")) / 864e5);
  return n <= 0 ? "today" : n === 1 ? "yesterday" : n < 60 ? n + " days ago" : d;
}
function kevTable(rows) {
  if (!rows.length) return el("div", { class: "note" }, "None of our CVEs is in CISA KEV.");
  return el("table", { class: "mini" }, el("tbody", {}, rows.map((r) => el("tr", { on: { click: () => (location.hash = "/cve/" + r.id) } },
    el("td", {}, tierPill(r.tier)),
    el("td", {}, el("div", {}, el("span", { class: "mono" }, r.id), el("span", { class: "muted" }, r.published ? " · published " + r.published.slice(0, 4) : "")),
      el("div", { class: "muted ell1", title: (r.apps || []).join("\n") }, (r.apps || []).slice(0, 2).join("; "))),
    el("td", { class: "num", style: { "text-align": "right", "white-space": "nowrap" } },
      el("div", { title: "Date CISA added it to KEV" }, "Added " + kevAgo(r.kev)),
      el("div", { class: "muted" }, plural(r.endpoints, "endpoint")))))));
}
const kindLabel = { kev_added: "Added to KEV", epss_crossed: "EPSS over threshold", exposed: "New exposure", resolved: "Resolved" };
function eventsMini(evs) {
  if (!evs.length) return el("div", { class: "emptybox" }, el("i", {}, icon(I.bell)), el("b", {}, "No alerts yet"),
    el("span", {}, "The first sync of each source is a baseline. Alerts appear when a CVE we have joins CISA KEV, crosses the EPSS threshold, shows up on a new application or is resolved."));
  return el("table", { class: "mini" }, el("tbody", {}, evs.map((e) => el("tr", { on: { click: () => { if (e.kind !== "resolved") location.hash = "/cve/" + e.id; } } },
    el("td", {}, el("span", { class: "kind " + e.kind }, kindLabel[e.kind] || e.kind)),
    el("td", {}, el("div", { class: "mono" }, e.id), el("div", { class: "muted" }, e.detail)),
    el("td", { class: "muted", style: { "text-align": "right", "white-space": "nowrap" } }, day(e.time))))));
}

// ---------- filter panel (shared) ----------
const facetDefs = {
  tier: { title: "Priority", label: (v) => "P" + v + " · " + tierName[v], swatch: (v) => tcol(v) },
  exploit: { title: "Exploitation", label: (v) => ({ kev: "In CISA KEV", ransomware: "Used by ransomware", none: "No known exploitation" })[v] || v },
  asset: { title: "Asset", label: (v) => ({ server: "On servers / critical", workstation: "Workstations only" })[v] || v },
  epss: { title: "EPSS (exploit probability)", label: (v) => ({ 50: "50% and above", 10: "10 – 50%", 1: "1 – 10%", 0: "Below 1%" })[v] || v },
  severity: { title: "CVSS severity", label: (v) => v.charAt(0) + v.slice(1).toLowerCase() },
  site: { title: "Site", label: (v) => v, find: true },
  vendor: { title: "Vendor", label: (v) => v, find: true },
  pub: { title: "Published", label: (v) => "Last " + v + " days", radio: true },
  eol: { title: "End of life", label: (v) => ({ os: "OS out of support", os_soon: "OS support ending", software: "Runs end-of-life software", none: "Nothing end-of-life" })[v] || v },
  os: { title: "Operating system", label: (v) => v, find: true },
  kind: { title: "Kind", label: (v) => ({ software: "Software", os: "Operating systems" })[v] || v },
  status: { title: "Support", label: (v) => ({ ended: "Out of support", soon: "Ending within 180 days" })[v] || v },
};

function filterPanel(facets, order, p, onChange) {
  const box = el("aside", { class: "filters", "aria-label": "Filters" });
  const any = order.some((k) => p.getAll(k).length) || p.has("asset");
  const close = el("button", { class: "fclose", type: "button", title: "Close filters", "aria-label": "Close filters", on: { click: () => closeFilters() } }, "×");
  box.append(el("div", { class: "fhead" }, el("span", {}, "Filters"), el("div", { class: "fhact" }, any ? el("button", { type: "button", on: { click: () => { order.forEach((k) => p.delete(k)); p.delete("asset"); onChange(); } } }, "Clear all") : null, close)));
  for (const k of order) {
    const def = facetDefs[k], vals = facets[k] || [];
    if (!vals.length || (k === "site" && vals.length < 2 && !p.getAll(k).length)) continue;
    const selected = p.getAll(k);
    const g = el("div", { class: "fgroup" }, el("h4", {}, def.title, selected.length ? el("span", {}, selected.length + " selected") : null));
    const list = el("div", {});
    let limit = def.find ? 8 : 99, q = "";
    const draw = () => {
      const shown = vals.filter((v) => !q || def.label(v.value).toLowerCase().includes(q));
      list.replaceChildren(...shown.slice(0, limit).map((v) => {
        const on = selected.includes(v.value);
        const input = el("input", { type: def.radio ? "radio" : "checkbox", name: "f-" + k, checked: on ? "" : null });
        input.addEventListener("click", () => {
          if (def.radio) { p.delete(k); if (!on) p.set(k, v.value); }
          else if (on) { const rest = p.getAll(k).filter((x) => x !== v.value); p.delete(k); rest.forEach((x) => p.append(k, x)); }
          else p.append(k, v.value);
          onChange();
        });
        return el("label", { class: "fopt" + (v.count || on ? "" : " zero") }, input,
          def.swatch ? el("i", { class: "sw", style: { background: def.swatch(v.value) } }) : null,
          el("span", { title: def.label(v.value) }, def.label(v.value)), el("em", {}, fmt(v.count)));
      }));
      if (shown.length > limit) list.append(el("button", { class: "fmore", type: "button", on: { click: () => { limit = 1e9; draw(); } } }, "Show all " + shown.length));
    };
    if (def.find && vals.length > 8) {
      const f = el("input", { class: "input ffind", placeholder: "Find " + def.title.toLowerCase() + "…" });
      f.addEventListener("input", () => { q = f.value.toLowerCase(); draw(); });
      g.append(f);
    }
    draw();
    g.append(list);
    box.append(g);
  }
  return box;
}

function activePills(p, order, onChange, extra) {
  const box = el("div", { class: "active" });
  for (const k of order) for (const v of p.getAll(k)) {
    box.append(el("span", { class: "pill" }, facetDefs[k].title + ": " + facetDefs[k].label(v),
      el("button", { type: "button", "aria-label": "Remove filter", on: { click: () => { const rest = p.getAll(k).filter((x) => x !== v); p.delete(k); rest.forEach((x) => p.append(k, x)); onChange(); } } }, "×")));
  }
  for (const k of ["asset"]) if (!order.includes(k)) for (const v of p.getAll(k)) {
    box.append(el("span", { class: "pill" }, facetDefs[k].label(v),
      el("button", { type: "button", "aria-label": "Remove filter", on: { click: () => { p.delete(k); onChange(); } } }, "×")));
  }
  for (const x of extra || []) box.append(el("span", { class: "pill" }, x.label, el("button", { type: "button", "aria-label": "Remove filter", on: { click: x.remove } }, "×")));
  return box;
}

function searchBox(p, placeholder, onChange) {
  const input = el("input", { value: p.get("q") || "", placeholder, "aria-label": "Search" });
  return el("form", { class: "search", on: { submit: (e) => { e.preventDefault(); const v = input.value.trim(); v ? p.set("q", v) : p.delete("q"); onChange(); } } }, icon(I.search), input);
}

// On narrower screens the filter panel folds away behind a button; the choice is remembered.
function filterToggle(work, order, p) {
  if (!work) return;
  const n = order.reduce((a, k) => a + p.getAll(k).length, 0);
  if (localStorage.getItem("staff-filters") === "open") work.classList.add("showf");
  const btn = el("button", { class: "btn ftoggle", type: "button", "aria-expanded": String(work.classList.contains("showf")), on: { click: () => {
    const open = work.classList.toggle("showf");
    btn.setAttribute("aria-expanded", String(open));
    localStorage.setItem("staff-filters", open ? "open" : "closed");
  } } }, icon(I.filter), "Filters", n ? el("b", { class: "fcount" }, String(n)) : null);
  work.querySelector(".toolbar").prepend(btn);
}
function closeFilters() {
  const w = document.querySelector(".work.showf");
  if (!w) return false;
  w.classList.remove("showf");
  localStorage.setItem("staff-filters", "closed");
  const b = w.querySelector(".ftoggle"); if (b) b.setAttribute("aria-expanded", "false");
  return true;
}
// installedSection lists the applications that carry a CVE, one compact row each; a row opens
// its hosts. Long lists show the first rows and a button for the rest.
function installedSection(list) {
  const servers = (a) => a.hosts_read ? new Set((a.hosts || []).filter((h) => h.type === "server").map((h) => (h.name || "").toLowerCase())).size : null;
  const apps = list.map((a) => ({ a, srv: servers(a) }))
    .sort((x, y) => (y.srv ?? -1) - (x.srv ?? -1) || y.a.endpoints - x.a.endpoints || x.a.name.localeCompare(y.a.name));
  const LIMIT = 12;
  const body = el("tbody", {});
  const row = ({ a, srv }) => {
    const hostsRow = el("tr", { class: "hrow", hidden: true }, el("td", { colspan: 4 }));
    const chev = el("span", { class: "chev" }, "›");
    const tr = el("tr", { class: "arow", tabindex: 0, title: "Show hosts" },
      el("td", { class: "aname" }, el("div", { class: "awrap" }, chev, el("div", {}, el("b", {}, a.name), el("small", {}, a.vendor + (a.site ? " · " + a.site : ""))))),
      el("td", { class: "num" }, fmt(a.endpoints)),
      el("td", { class: "num" }, srv == null ? el("span", { class: "muted" }, "—") : srv ? fmt(srv) : el("span", { class: "muted" }, "0")),
      el("td", { class: "muted nowrap" }, a.detected || ""));
    let loaded = false;
    const toggle = async () => {
      const open = hostsRow.hidden;
      hostsRow.hidden = !open; tr.classList.toggle("open", open);
      if (!open || loaded) return;
      const g = el("div", { class: "hosts" });
      hostsRow.firstChild.replaceChildren(g);
      if (a.hosts_read) { loaded = true; a.hosts && a.hosts.length ? hostCells(g, a.hosts) : g.append(el("span", { class: "muted" }, "No endpoints returned.")); return; }
      g.append(el("span", { class: "muted" }, "Reading hosts from SentinelOne…"));
      try {
        const r = await api("/api/v1/apps/" + encodeURIComponent(a.id) + "/hosts");
        g.replaceChildren(); loaded = true;
        (r.hosts || []).length ? hostCells(g, r.hosts) : g.append(el("span", { class: "muted" }, "No endpoints returned."));
      } catch (e) { g.replaceChildren(el("span", { class: "muted" }, e.message)); }
    };
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    body.append(tr, hostsRow);
  };
  apps.slice(0, LIMIT).forEach(row);
  const more = apps.length > LIMIT ? el("button", { class: "btn sm more", type: "button", on: { click: () => { apps.slice(LIMIT).forEach(row); more.remove(); } } }, "Show all " + fmt(apps.length) + " applications") : null;
  const table = el("table", { class: "itbl" },
    el("thead", {}, el("tr", {}, el("th", {}, "Application"), el("th", { class: "num" }, "Endpoints"), el("th", { class: "num" }, "Servers"), el("th", {}, "Since"))), body);
  return el("div", { class: "dsec" }, el("h3", {}, "Where it is installed · " + plural(apps.length, "application")), table, more);
}

// hostCells lists endpoints once per name: SentinelOne can keep an old agent record next to
// a reinstalled one, so the same host may come back twice. The newest scan wins.
function hostCells(box, hs) {
  const by = new Map();
  for (const h of hs) {
    const k = (h.name || "").toLowerCase();
    const cur = by.get(k);
    if (!cur) by.set(k, { ...h, agents: 1 });
    else by.set(k, { ...((h.last_scan || "") > (cur.last_scan || "") ? h : cur), agents: cur.agents + 1 });
  }
  for (const h of by.values()) {
    const name = el("span", { class: h.type === "server" ? "crit" : null }, h.name);
    if (h.agents > 1) {
      name.append(el("small", { class: "agents", title: "SentinelOne reports this host under " + h.agents + " agents (an old agent record is likely still listed). Showing the newest scan." }, " · " + h.agents + " agents"));
    }
    if (h.type === "server") name.title = "Server";
    box.append(name, el("span", { class: "muted", title: h.os || "" }, h.os || "—"));
  }
}
function plural(n, noun) { return fmt(n) + " " + noun + (n === 1 ? "" : "s"); }
// opt marks a column that hides on narrower screens: "md" below 1500px, "lg" below 1800px.
function opt(node, size) { node.classList.add("opt-" + size); return node; }

function sortHead(label, key, p, cls, def) {
  const sel = p.get("sort") || "priority", on = sel === key;
  const dir = p.get("dir") || (on && key !== "priority" ? def || "desc" : "desc");
  return el("th", { class: "sort " + (cls || ""), on: { click: () => {
    if (on) p.set("dir", dir === "desc" ? "asc" : "desc"); else { p.set("sort", key); p.set("dir", def || "desc"); }
    p.delete("page"); nav(p);
  } } }, label, " ", el("span", { class: "arr" }, on ? (dir === "asc" ? "↑" : "↓") : ""));
}

function pager(res, p) {
  const from = res.total ? (res.page - 1) * res.size + 1 : 0, to = Math.min(res.page * res.size, res.total);
  const sz = el("select", { "aria-label": "Rows per page" }, [25, 50, 100, 200].map((n) => el("option", { value: n, selected: n === res.size ? "" : null }, n + " per page")));
  sz.addEventListener("change", () => { p.set("size", sz.value); p.delete("page"); nav(p); });
  const to_ = (n) => () => { p.set("page", n); nav(p); };
  return el("div", { class: "pager" }, el("span", {}, fmt(from) + "–" + fmt(to) + " of " + fmt(res.total)),
    el("div", { class: "pg" }, sz,
      el("button", { class: "btn sm", type: "button", disabled: res.page <= 1 ? "" : null, on: { click: to_(res.page - 1) } }, "Previous"),
      el("span", {}, "Page " + res.page + " of " + res.pages),
      el("button", { class: "btn sm", type: "button", disabled: res.page >= res.pages ? "" : null, on: { click: to_(res.page + 1) } }, "Next")));
}

// apiParams turns the page's hash params into the API query (appid becomes part of q).
function apiParams(p) {
  const a = new URLSearchParams(p);
  a.delete("appname"); a.delete("appid");
  const q = [p.get("q") || "", ...p.getAll("appid").map((x) => "appid:" + x)].join(" ").trim();
  q ? a.set("q", q) : a.delete("q");
  return a;
}

// ---------- vulnerabilities ----------
const vulnFacets = ["tier", "exploit", "epss", "severity", "site", "vendor", "pub"];
async function pgVulns(p) {
  const change = () => { p.delete("page"); nav(p); };
  const exportBtn = el("button", { class: "btn", type: "button", on: { click: () => {
    const a = apiParams(p); a.delete("page"); a.delete("size"); if (token) a.set("token", token);
    window.open(scoped("/api/v1/vulns.csv?" + a), "_blank");
  } } }, icon(I.dl), "Export CSV");
  const { body, subEl } = frame("Exposure", "Vulnerabilities", [exportBtn]);
  body.append(skeleton(10));
  const a = apiParams(p);
  if (!a.has("size")) a.set("size", "50");
  let res;
  try { res = await api("/api/v1/vulns?" + a); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "vulns") return;
  subEl.textContent = "CVEs SentinelOne reports in our sites, ordered by priority";
  const extra = [];
  if (p.get("appid")) extra.push({ label: (p.getAll("appid").length > 1 ? "Product: " : "Application: ") + (p.get("appname") || p.get("appid")), remove: () => { p.delete("appid"); p.delete("appname"); change(); } });
  if (p.get("q")) extra.push({ label: "Search: " + p.get("q"), remove: () => { p.delete("q"); change(); } });

  const tb = el("tbody");
  for (const r of res.items) {
    const top = r.reasons.find((x) => x.code !== "installed");
    tb.append(el("tr", { "data-id": r.id, on: { click: () => (location.hash = "/cve/" + encodeURIComponent(r.id)) } },
      el("td", {}, tierPill(r.tier)),
      el("td", { class: "cvecell" }, el("div", { class: "id" }, r.id), el("div", { class: "ttl", title: r.title || "" }, r.title || ""), top ? el("div", { class: "why1", title: top.text }, top.text) : null),
      el("td", {}, el("div", { class: "app ell", title: (r.apps || []).join("\n") }, (r.apps || [])[0] || ""),
        el("div", { class: "sub app" }, (r.apps || []).length > 1 ? "+" + (r.apps.length - 1) + " more · " : "", (r.sites || []).join(", "))),
      el("td", { class: "num" }, fmt(r.endpoints), r.servers ? el("div", { class: "sub" }, plural(r.servers, "server")) : null),
      opt(el("td", { class: "num" }, r.cvss ? r.cvss.score.toFixed(1) : "—", r.cvss ? el("div", { class: "sub" }, r.cvss.severity.toLowerCase()) : null), "md"),
      el("td", { class: "num" }, r.epss ? el("span", { class: "epss" }, el("span", { class: "bar" }, el("i", { style: { width: Math.max(2, r.epss.s * 100) + "%" } })), el("span", { class: "pv" }, pct(r.epss.s))) : "—"),
      el("td", {}, r.kev ? el("span", { class: "tag kev", title: "Added " + r.kev }, "KEV") : null, r.ransomware ? el("span", { class: "tag rw" }, "Ransomware") : null,
        r.kev ? el("div", { class: "sub" }, r.kev) : null),
      opt(el("td", { class: "num muted" }, day(r.published)), "lg")));
  }
  const table = el("table", { class: "tbl" },
    el("thead", {}, el("tr", {}, sortHead("Priority", "priority", p), sortHead("CVE", "id", p, "", "asc"), sortHead("Application", "app", p, "", "asc"),
      sortHead("Endpoints", "endpoints", p, "num"), opt(sortHead("CVSS", "cvss", p, "num"), "md"), sortHead("EPSS", "epss", p, "num"), sortHead("Exploited", "kev", p), opt(sortHead("Published", "published", p, "num"), "lg"))), tb);
  body.replaceChildren(el("div", { class: "work" }, filterPanel(res.facets, vulnFacets, p, change),
    el("div", { class: "results" },
      el("div", { class: "toolbar" }, searchBox(p, "Search CVE, title, application, host…", change), el("div", { class: "grow" }),
        el("span", { class: "count" }, el("b", {}, fmt(res.total)), " CVEs")),
      activePills(p, vulnFacets, change, extra),
      el("div", { class: "tablebox" }, res.items.length ? table : el("div", { class: "empty" }, status && status.cves === 0 ? "No data yet. The first SentinelOne sync is still running." : "No CVEs match these filters."), res.total ? pager(res, p) : null))));
  filterToggle(body.querySelector(".work"), vulnFacets, p);
}

// ---------- remediation ----------
const fixFacets = ["tier", "exploit", "site", "vendor"];
const openRows = new Set();
async function pgFix(p) {
  const change = () => { p.delete("page"); nav(p); };
  const exportBtn = el("button", { class: "btn", type: "button", on: { click: () => {
    const a = new URLSearchParams(p); a.delete("page"); a.delete("size"); if (token) a.set("token", token);
    window.open(scoped("/api/v1/remediation.csv?" + a), "_blank");
  } } }, icon(I.dl), "Export plan");
  const { body, subEl } = frame("Exposure", "Remediation", [exportBtn]);
  body.append(skeleton(10));
  const a = new URLSearchParams(p);
  if (!a.has("size")) a.set("size", "50");
  let res;
  try { res = await api("/api/v1/remediation?" + a); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "fix") return;
  subEl.textContent = "Products ordered by the P1, P2 and P3 CVEs their update closes. Expand a product for its vulnerable versions and hosts.";
  const sm = res.summary;
  const stat = (lbl, val, c) => el("div", { class: "stat" }, el("div", { class: "sl" }, c ? el("i", { class: "sw", style: { background: c } }) : null, el("span", {}, lbl)), el("b", {}, val));
  const strip = el("div", { class: "statbar" },
    stat("Products to update", fmt(sm.products)), stat("Vulnerable versions", fmt(sm.versions)),
    stat("Products at P1", fmt(sm.top[1]), tcol(1)), stat("Products at P2", fmt(sm.top[2]), tcol(2)), stat("Products at P3", fmt(sm.top[3]), tcol(3)));

  const tb = el("tbody");
  for (const x of res.items) {
    const open = openRows.has(x.key);
    const parts = [1, 2, 3].filter((t) => x.tiers[t]);
    const st = el("div", { class: "stack", style: { width: "110px" } }, parts.map((t) => el("i", { style: { background: tcol(t), flex: String(x.tiers[t]) } })));
    tipOn(st, x.name, () => stackRows(x.tiers, [1, 2, 3]));
    const cvesHref = "#/vulns?" + new URLSearchParams([...x.app_ids.map((id) => ["appid", id]), ["appname", x.name]]);
    const row = el("tr", { class: "prow" + (open ? " open" : "") },
      el("td", { class: "chev" }, el("span", {}, "›")),
      el("td", {}, tierPill(x.top)),
      el("td", { class: "pname" }, el("div", {}, el("b", {}, x.name), x.eol ? el("span", { class: "tag warn", style: { "margin-left": "8px" }, title: plural(x.eol, "vulnerable version") + " out of vendor support" }, "EOL") : null),
        el("div", { class: "sub", title: "Detected since " + x.oldest }, [x.vendor || "—", !site && (x.sites || []).length ? x.sites.join(", ") : null].filter(Boolean).join(" · "))),
      el("td", {}, parts.length ? st : null, el("div", { class: "sub", style: { "white-space": "nowrap" } }, parts.length ? parts.map((t) => "P" + t + " " + fmt(x.tiers[t])).join(" · ") : "P4 only")),
      el("td", { class: "exp" }, x.kev ? el("span", { class: "tag kev", title: plural(x.kev, "CVE") + " this update closes " + (x.kev === 1 ? "is" : "are") + " in CISA KEV" }, "KEV") : el("span", { class: "muted" }, "—"),
        x.ransomware ? el("span", { class: "tag rw", title: plural(x.ransomware, "CVE") + " this update closes " + (x.ransomware === 1 ? "is" : "are") + " used by ransomware" }, "Ransomware") : null),
      el("td", { class: "num" }, x.max_epss >= 0.001 ? pct(x.max_epss) : "—"),
      el("td", { class: "num" }, fmt(x.endpoints), x.servers ? el("div", { class: "sub" }, plural(x.servers, "server")) : null),
      opt(el("td", { class: "num" }, fmt(x.versions.length)), "md"),
      el("td", { class: "num" }, el("a", { href: cvesHref, title: "Open these CVEs", on: { click: (e) => e.stopPropagation() } }, fmt(x.cves) + " →")));
    const detail = el("tr", { class: "pdetail", hidden: open ? null : "" }, el("td", { colspan: "9" }, versionsTable(x)));
    row.addEventListener("click", () => {
      const o = row.classList.toggle("open");
      detail.hidden = !o;
      o ? openRows.add(x.key) : openRows.delete(x.key);
    });
    tb.append(row, detail);
  }
  const table = el("table", { class: "tbl" }, el("thead", {}, el("tr", {},
    el("th", { style: { width: "28px" } }), sortHead("Priority", "priority", p), sortHead("Product", "name", p, "", "asc"), el("th", {}, "Update closes"),
    sortHead("Exploited", "kev", p), sortHead("EPSS", "epss", p, "num"), sortHead("Installs", "endpoints", p, "num"),
    opt(sortHead("Versions", "versions", p, "num"), "md"), sortHead("CVEs", "cves", p, "num"))), tb);
  const extra = p.get("q") ? [{ label: "Search: " + p.get("q"), remove: () => { p.delete("q"); change(); } }] : [];
  body.replaceChildren(strip, el("div", { class: "work" }, filterPanel(res.facets, fixFacets, p, change),
    el("div", { class: "results" },
      el("div", { class: "toolbar" }, searchBox(p, "Search product, version or vendor…", change), el("div", { class: "grow" }), el("span", { class: "count" }, el("b", {}, fmt(res.total)), " products")),
      activePills(p, fixFacets, change, extra),
      el("div", { class: "tablebox" }, res.items.length ? table : el("div", { class: "empty" }, "No products match."), res.total ? pager(res, p) : null))));
  filterToggle(body.querySelector(".work"), fixFacets, p);
}

function versionsTable(x) {
  const tb = el("tbody");
  for (const v of x.versions) {
    const hostsRow = el("tr", { class: "hrow", hidden: "" }, el("td", { colspan: "8" }));
    const btn = el("button", { class: "btn sm", type: "button", on: { click: async (e) => {
      e.stopPropagation();
      if (!hostsRow.hidden) { hostsRow.hidden = true; btn.textContent = "Endpoints"; return; }
      btn.disabled = true; btn.textContent = "Reading…";
      try {
        const r = await api("/api/v1/apps/" + encodeURIComponent(v.app_id) + "/hosts");
        const g = el("div", { class: "hosts" });
        const hs = r.hosts || [];
        if (!hs.length) g.append(el("span", { class: "muted" }, "No endpoints returned."));
        hostCells(g, hs);
        hostsRow.firstChild.replaceChildren(g);
        hostsRow.hidden = false; btn.textContent = "Hide hosts";
      } catch (err) { btn.textContent = err.message; }
      btn.disabled = false;
    } } }, "Show hosts");
    const parts = [1, 2, 3].filter((t) => v.tiers[t]);
    tb.append(el("tr", {},
      el("td", {}, tierPill(v.top)),
      el("td", {}, el("div", { class: "mono", title: v.name }, v.version || v.name), !site && v.site && (x.sites || []).length > 1 ? el("div", { class: "sub" }, v.site) : null, v.eol ? eolTag(v.eol) : null),
      el("td", { class: "muted" }, parts.length ? parts.map((t) => "P" + t + " " + fmt(v.tiers[t])).join(" · ") : "P4 only"),
      el("td", { class: "num" }, v.kev ? el("span", { class: "tag kev" }, fmt(v.kev)) : "—"),
      el("td", { class: "num" }, fmt(v.endpoints), v.servers ? el("div", { class: "sub" }, plural(v.servers, "server")) : null),
      el("td", { class: "num muted" }, v.detected),
      el("td", { class: "num" }, el("a", { href: "#/vulns?" + new URLSearchParams({ appid: v.app_id, appname: v.name }) }, fmt(v.cves) + " →")),
      el("td", { class: "num" }, btn)), hostsRow);
  }
  return el("div", { class: "vbox" },
    el("div", { class: "vhead" }, "Vulnerable versions of ", el("b", {}, x.name), " — update each to the vendor's current release. SentinelOne reports what is installed, not which release fixes it."),
    el("table", { class: "vtbl" }, el("thead", {}, el("tr", {}, el("th", {}, "Top"), el("th", {}, "Version"), el("th", {}, "P1–P3 CVEs"), el("th", { class: "num" }, "KEV"),
      el("th", { class: "num" }, "Endpoints"), el("th", { class: "num" }, "Since"), el("th", { class: "num" }, "CVEs"), el("th", {}))), tb));
}


// ---------- end-of-life helpers ----------
function eolText(e) {
  if (!e) return "";
  if (e.status === "soon") return "Support ends " + (e.approx ? "about " : "") + e.date + " (in " + e.days + " days)";
  if (!e.date) return "Out of vendor support";
  return "Out of support since " + (e.approx ? "about " : "") + e.date;
}
function eolTag(e) {
  return el("span", { class: e.status === "soon" ? "tag" : "tag warn", title: e.product + ": " + eolText(e) + (e.note ? ". " + e.note : "") },
    e.status === "soon" ? "EOL in " + e.days + " d" : "EOL");
}

// ---------- endpoints ----------
const hostFacets = ["tier", "exploit", "eol", "os", "site"];
const openHosts = new Set();
async function pgHosts(p) {
  const change = () => { p.delete("page"); nav(p); };
  const exportBtn = el("button", { class: "btn", type: "button", on: { click: () => {
    const a = new URLSearchParams(p); a.delete("page"); a.delete("size"); if (token) a.set("token", token);
    window.open(scoped("/api/v1/hosts.csv?" + a), "_blank");
  } } }, icon(I.dl), "Export CSV");
  const { body, subEl } = frame("Exposure", "Endpoints", [exportBtn]);
  body.append(skeleton(10));
  const a = new URLSearchParams(p);
  if (!a.has("size")) a.set("size", "50");
  let res;
  try { res = await api("/api/v1/hosts?" + a); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "hosts") return;
  const sm = res.summary;
  subEl.textContent = "Endpoints with vulnerable applications, riskiest first. Priority is for the endpoint itself: a CVE exploited in the wild is P1 on a server and P2 on a workstation. Expand an endpoint for what to fix on it." +
    (sm.apps_read < sm.apps_all ? " Endpoints are known for " + fmt(sm.apps_read) + " of " + fmt(sm.apps_all) + " applications; the next sync reads the rest." : "");
  const stat = (lbl, val, c) => el("div", { class: "stat" }, el("div", { class: "sl" }, c ? el("i", { class: "sw", style: { background: c } }) : null, el("span", {}, lbl)), el("b", {}, val));
  const strip = el("div", { class: "statbar" },
    stat("Endpoints", fmt(sm.hosts)), stat("Servers or critical", fmt(sm.servers)),
    stat("At P1", fmt(sm.top[1]), tcol(1)), stat("At P2", fmt(sm.top[2]), tcol(2)),
    stat("OS out of support", fmt(sm.os_eol)), stat("With end-of-life software", fmt(sm.eol_software)));

  const tb = el("tbody");
  for (const h of res.items) {
    const open = openHosts.has(h.key);
    const parts = [1, 2, 3].filter((t) => h.tiers[t]);
    const st = el("div", { class: "stack", style: { width: "110px" } }, parts.map((t) => el("i", { style: { background: tcol(t), flex: String(h.tiers[t]) } })));
    tipOn(st, h.name, () => stackRows(h.tiers, [1, 2, 3]));
    const row = el("tr", { class: "prow" + (open ? " open" : "") },
      el("td", { class: "chev" }, el("span", {}, "›")),
      el("td", {}, tierPill(h.top)),
      el("td", { class: "pname" }, el("div", {}, el("b", { class: h.critical ? "crit" : null }, h.name),
        h.agents > 1 ? el("small", { class: "muted", title: "SentinelOne lists this endpoint under " + h.agents + " agent records; the newest scan is shown." }, " · " + h.agents + " agents") : null),
        el("div", { class: "sub" }, [h.type, h.group, res.facets.site && res.facets.site.length > 1 ? h.site : null].filter(Boolean).join(" · "))),
      el("td", {}, el("div", { class: "ell oscell", title: h.os }, h.os || "—"), h.os_eol ? eolTag(h.os_eol) : null),
      el("td", {}, parts.length ? st : null, el("div", { class: "sub", style: { "white-space": "nowrap" } }, parts.length ? parts.map((t) => "P" + t + " " + fmt(h.tiers[t])).join(" · ") : "P4 only")),
      el("td", { class: "exp" }, h.kev ? el("span", { class: "tag kev", title: plural(h.kev, "CVE") + " in CISA KEV" }, "KEV " + fmt(h.kev)) : el("span", { class: "muted" }, "—"),
        h.ransomware ? el("span", { class: "tag rw" }, "Ransomware") : null),
      el("td", { class: "num" }, fmt(h.apps), h.eol_apps ? el("div", { class: "sub" }, fmt(h.eol_apps) + " end-of-life") : null),
      opt(el("td", { class: "num" }, fmt(h.cves)), "md"),
      opt(el("td", { class: "num muted" }, day(h.last_scan)), "lg"));
    const detail = el("tr", { class: "pdetail", hidden: open ? null : "" }, el("td", { colspan: "9" }));
    let loaded = false;
    const load = async () => {
      if (loaded) return;
      loaded = true;
      detail.firstChild.replaceChildren(el("span", { class: "muted" }, "Loading…"));
      try { detail.firstChild.replaceChildren(hostDetail(await api("/api/v1/host?" + new URLSearchParams({ key: h.key })))); }
      catch (e) { loaded = false; detail.firstChild.replaceChildren(el("span", { class: "muted" }, e.message)); }
    };
    if (open) load();
    row.addEventListener("click", () => {
      const o = row.classList.toggle("open");
      detail.hidden = !o;
      o ? (openHosts.add(h.key), load()) : openHosts.delete(h.key);
    });
    tb.append(row, detail);
  }
  const table = el("table", { class: "tbl" }, el("thead", {}, el("tr", {},
    el("th", { style: { width: "28px" } }), sortHead("Priority", "priority", p), sortHead("Endpoint", "name", p, "", "asc"), sortHead("Operating system", "os", p, "", "asc"),
    el("th", {}, "P1–P3 CVEs"), sortHead("Exploited", "kev", p), sortHead("Applications", "apps", p, "num"),
    opt(sortHead("CVEs", "cves", p, "num"), "md"), opt(sortHead("Last scan", "scan", p, "num"), "lg"))), tb);
  const extra = p.get("q") ? [{ label: "Search: " + p.get("q"), remove: () => { p.delete("q"); change(); } }] : [];
  body.replaceChildren(strip, el("div", { class: "work" }, filterPanel(res.facets, hostFacets, p, change),
    el("div", { class: "results" },
      el("div", { class: "toolbar" }, searchBox(p, "Search endpoint, OS or group…", change), el("div", { class: "grow" }), el("span", { class: "count" }, el("b", {}, fmt(res.total)), " endpoints")),
      activePills(p, hostFacets, change, extra),
      el("div", { class: "tablebox" }, res.items.length ? table : el("div", { class: "empty" }, sm.apps_read ? "No endpoints match." : "No endpoints read yet. The next SentinelOne sync reads them."), res.total ? pager(res, p) : null))));
  filterToggle(body.querySelector(".work"), hostFacets, p);
}

function hostDetail(d) {
  const h = d.host;
  const out = el("div", { class: "vbox" });
  const head = [el("b", {}, h.name), " · " + (h.os || "unknown OS")];
  if (h.os_eol) head.push(" · ", el("span", { class: "err" }, h.os_eol.product + ": " + eolText(h.os_eol).toLowerCase()), h.os_eol.note ? " — " + h.os_eol.note : "");
  out.append(el("div", { class: "vhead" }, head));
  const tb = el("tbody");
  for (const a of d.apps) {
    const parts = [1, 2, 3].filter((t) => a.tiers[t]);
    tb.append(el("tr", {},
      el("td", {}, tierPill(a.top)),
      el("td", {}, el("div", {}, a.name, a.eol ? " " : null, a.eol ? eolTag(a.eol) : null), el("div", { class: "muted", style: { "font-size": "11.5px" } }, a.vendor || "")),
      el("td", { class: "muted" }, parts.length ? parts.map((t) => "P" + t + " " + fmt(a.tiers[t])).join(" · ") : "P4 only"),
      el("td", { class: "num" }, a.kev ? el("span", { class: "tag kev" }, fmt(a.kev)) : "—"),
      el("td", { class: "num" }, a.max_epss >= 0.001 ? pct(a.max_epss) : "—"),
      el("td", { class: "num muted" }, a.detected),
      el("td", { class: "num" }, el("a", { href: "#/vulns?" + new URLSearchParams({ appid: a.id, appname: a.name }) }, fmt(a.cves) + " →"))));
  }
  out.append(el("table", { class: "vtbl" }, el("thead", {}, el("tr", {}, el("th", {}, "Top"), el("th", {}, "Vulnerable application"), el("th", {}, "P1–P3 CVEs"),
    el("th", { class: "num" }, "KEV"), el("th", { class: "num" }, "Max EPSS"), el("th", { class: "num" }, "Since"), el("th", { class: "num" }, "CVEs"))), tb));
  if (d.cves.length) {
    const list = el("div", { class: "chiprow", style: { padding: "10px 12px", "border-top": "1px solid var(--line)" } },
      el("span", { class: "muted", style: { "margin-right": "6px" } }, "P1–P3 CVEs on this endpoint:"),
      d.cves.slice(0, 24).map((c) => el("a", { class: "tag" + (c.kev ? " kev" : ""), href: "#/cve/" + encodeURIComponent(c.id), title: "P" + c.tier + " · " + c.app + (c.epss ? " · EPSS " + pct(c.epss) : "") }, c.id)),
      d.cves.length > 24 || d.more_cves ? el("a", { href: "#/vulns?" + new URLSearchParams({ q: "host:" + h.name }) }, "all " + fmt(d.cves.length + d.more_cves) + " on this endpoint →") : null);
    out.append(list);
  }
  return out;
}

// ---------- end of life ----------
const eolFacets = ["kind", "status", "site"];
const openEOL = new Set();
async function pgEOL(p) {
  const change = () => nav(p);
  const exportBtn = el("button", { class: "btn", type: "button", on: { click: () => {
    const a = new URLSearchParams(p); if (token) a.set("token", token);
    window.open(scoped("/api/v1/eol.csv?" + a), "_blank");
  } } }, icon(I.dl), "Export CSV");
  const { body, subEl } = frame("Exposure", "EOL", [exportBtn]);
  body.append(skeleton(10));
  let res;
  try { res = await api("/api/v1/eol?" + p); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "eol") return;
  subEl.textContent = "Software and operating systems whose vendor no longer ships security updates, or stops within " + res.soon_days + " days. Updating within the same release does not help; these need an upgrade or removal.";
  const sm = res.summary;
  const stat = (lbl, val) => el("div", { class: "stat" }, el("div", { class: "sl" }, el("span", {}, lbl)), el("b", {}, val));
  const strip = el("div", { class: "statbar" },
    stat("Software releases out of support", fmt(sm.software)), stat("Their installs", fmt(sm.soft_installs)),
    stat("Endpoints on an unsupported OS", fmt(sm.os_hosts)), stat("of which servers", fmt(sm.os_servers)), stat("Ending within " + res.soon_days + " days", fmt(sm.soon)));

  const tb = el("tbody");
  for (const x of res.items) {
    const open = openEOL.has(x.key);
    const parts = [1, 2, 3].filter((t) => x.tiers[t]);
    const row = el("tr", { class: "prow" + (open ? " open" : "") },
      el("td", { class: "chev" }, el("span", {}, "›")),
      el("td", { class: "pname" }, el("div", {}, el("b", {}, x.product)), el("div", { class: "sub" }, [x.kind === "os" ? "Operating system" : plural((x.versions || []).length, "version"), !site && (x.sites || []).length ? x.sites.join(", ") : null].filter(Boolean).join(" · "))),
      el("td", {}, eolTag(x), el("div", { class: "sub", style: { "white-space": "nowrap" } }, x.status === "soon" ? "ends " + x.date : x.date ? "since " + x.date : "date not listed")),
      el("td", { class: "num" }, fmt(x.kind === "os" ? x.hosts.length : x.installs), x.kind === "software" && !x.hosts_read ? el("div", { class: "sub" }, "endpoints partly read") : null),
      el("td", { class: "num" }, x.servers ? fmt(x.servers) : el("span", { class: "muted" }, "0")),
      el("td", {}, x.kind === "os" ? el("span", { class: "muted" }, "—") : el("div", {}, parts.length ? parts.map((t) => "P" + t + " " + fmt(x.tiers[t])).join(" · ") : el("span", { class: "muted" }, "P4 only")),
        x.kind === "software" && x.kev ? el("span", { class: "tag kev" }, "KEV " + fmt(x.kev)) : null),
      opt(el("td", { class: "muted" }, x.note || ""), "md"));
    const detail = el("tr", { class: "pdetail", hidden: open ? null : "" }, el("td", { colspan: "7" }, eolDetail(x)));
    row.addEventListener("click", () => {
      const o = row.classList.toggle("open");
      detail.hidden = !o;
      o ? openEOL.add(x.key) : openEOL.delete(x.key);
    });
    tb.append(row, detail);
  }
  const table = el("table", { class: "tbl" }, el("thead", {}, el("tr", {},
    el("th", { style: { width: "28px" } }), sortHead("Release", "name", p, "", "asc"), sortHead("Support", "date", p, "", "asc"),
    sortHead("Installs", "installs", p, "num"), sortHead("Servers", "servers", p, "num"), sortHead("CVEs it carries", "cves", p), opt(el("th", {}, "Action"), "md"))), tb);
  const extra = p.get("q") ? [{ label: "Search: " + p.get("q"), remove: () => { p.delete("q"); change(); } }] : [];
  body.replaceChildren(strip, el("div", { class: "work" }, filterPanel(res.facets, eolFacets, p, change),
    el("div", { class: "results" },
      el("div", { class: "toolbar" }, searchBox(p, "Search release, version or endpoint…", change), el("div", { class: "grow" }), el("span", { class: "count" }, el("b", {}, fmt(res.total)), " releases")),
      activePills(p, eolFacets, change, extra),
      el("div", { class: "tablebox" }, res.items.length ? table : el("div", { class: "empty" }, "Nothing out of support matches.")))));
  filterToggle(body.querySelector(".work"), eolFacets, p);
}

function eolDetail(x) {
  const box = el("div", { class: "vbox" }, el("div", { class: "vhead" }, el("b", {}, x.product), " — " + eolText(x) + (x.note ? ". " + x.note : "")));
  if (x.kind === "software" && (x.versions || []).length) {
    box.append(el("table", { class: "vtbl" }, el("thead", {}, el("tr", {}, el("th", {}, "Installed version"), el("th", { class: "num" }, "Endpoints"), el("th", { class: "num" }, "CVEs"))),
      el("tbody", {}, x.versions.map((v) => el("tr", {}, el("td", { class: "mono" }, v.name), el("td", { class: "num" }, fmt(v.endpoints)),
        el("td", { class: "num" }, v.cves ? el("a", { href: "#/vulns?" + new URLSearchParams({ appid: v.app_id, appname: v.name }) }, fmt(v.cves) + " →") : "0"))))));
  }
  const g = el("div", { class: "hosts" });
  if (x.hosts.length) for (const h of x.hosts) {
    g.append(el("a", { class: h.critical ? "crit" : null, href: "#/hosts?" + new URLSearchParams({ q: h.name }), title: h.critical ? "Server or critical" : h.type }, h.name),
      el("span", { class: "muted", title: h.os || "" }, h.os || "—"));
  } else g.append(el("span", { class: "muted" }, "Endpoints not read yet."));
  box.append(el("div", { class: "vhead", style: { "border-top": "1px solid var(--line)" } }, plural(x.hosts.length, "endpoint") + (x.servers ? " · " + plural(x.servers, "server") + " first" : "")), g);
  return box;
}

// ---------- alerts ----------
async function pgAlerts(p) {
  const kind = p.get("kind") || "";
  const seg = el("div", { class: "seg" }, [["", "All"], ["kev_added", "Added to KEV"], ["epss_crossed", "EPSS"], ["exposed", "New exposure"], ["resolved", "Resolved"]].map(([k, l]) =>
    el("button", { type: "button", class: k === kind ? "on" : null, on: { click: () => { k ? p.set("kind", k) : p.delete("kind"); nav(p); } } }, l)));
  const { body, subEl } = frame("Exposure", "Alerts", [el("a", { class: "btn", href: scoped("/feed.rss"), target: "_blank" }, "RSS"), el("a", { class: "btn", href: scoped("/feed.json"), target: "_blank" }, "JSON feed")]);
  body.append(skeleton(6));
  let r;
  try { r = await api("/api/v1/events" + (kind ? "?kind=" + kind : "")); } catch (e) { body.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "alerts") return;
  subEl.textContent = "Changes to CVEs in our sites";
  const tb = el("tbody", {}, r.items.map((e) => el("tr", { on: { click: () => { if (e.kind !== "resolved") location.hash = "/cve/" + e.id; } } },
    el("td", { class: "muted", style: { "white-space": "nowrap" } }, when(e.time)),
    el("td", {}, el("span", { class: "kind " + e.kind }, kindLabel[e.kind] || e.kind)),
    el("td", { class: "id" }, e.id), el("td", {}, e.detail))));
  body.replaceChildren(el("div", { class: "toolbar" }, seg),
    el("div", { class: "tablebox" }, r.items.length ? el("table", { class: "tbl" }, el("thead", {}, el("tr", {}, el("th", {}, "Time"), el("th", {}, "Type"), el("th", {}, "CVE"), el("th", {}, "Detail"))), tb) :
      eventsMini([])));
}

// ---------- sources ----------
const srcMeta = {
  s1: { badge: "S1", cls: "b-s1", name: "SentinelOne Application Risk", what: "Vulnerable applications, their CVEs and the endpoints they run on, for our sites." },
  kev: { badge: "KEV", cls: "b-kev", name: "CISA Known Exploited Vulnerabilities", what: "CVEs exploited in the wild, with CISA due dates and ransomware use." },
  epss: { badge: "EP", cls: "b-epss", name: "FIRST EPSS", what: "Daily probability that each CVE is exploited in the next 30 days." },
};
function until(s) {
  if (!s || s.startsWith("0001")) return "—";
  const m = Math.round((Date.parse(s) - Date.now()) / 60000);
  return m <= 0 ? "due now" : m < 60 ? "in " + m + " min" : m < 1440 ? "in " + Math.round(m / 60) + " h" : "in " + Math.round(m / 1440) + " d";
}
function everyText(m) { return m % 1440 === 0 ? "every " + m / 1440 + " d" : m % 60 === 0 ? "every " + m / 60 + " h" : "every " + m + " min"; }

async function pgSources() {
  let s;
  try { s = await api("/api/v1/status"); status = s; } catch (e) { pageEl.replaceChildren(el("div", { class: "empty" }, e.message)); return; }
  if (cur.page !== "sources") return;
  const syncAll = el("button", { class: "btn pri", type: "button", on: { click: async () => {
    syncAll.disabled = true;
    for (const j of s.jobs) { try { await api("/api/v1/sync/" + j.name, { method: "POST" }); } catch (e) { toast(e.message); } }
    toast("Sync started for all sources");
    setTimeout(() => cur.page === "sources" && pgSources(), 800);
  } } }, icon(I.sync), "Sync all");
  const { body, subEl } = frame("Administration", "Data sources", [syncAll]);
  subEl.textContent = "Where Staff's data comes from, how fresh it is, and where it may connect";

  // overall state
  const running = s.jobs.filter((j) => j.running), errs = s.jobs.filter((j) => j.error);
  const state = errs.length ? ["err", "✕", errs.length + (errs.length > 1 ? " sources need" : " source needs") + " attention", errs.map((j) => j.label).join(", ")]
    : running.length ? ["run", "↻", "Sync in progress", running.map((j) => srcMeta[j.name]?.name || j.label).join(", ")]
    : !s.sentinelone ? ["err", "!", "SentinelOne is not configured", "Add sentinelone.url and site_ids to config.json"]
    : s.demo ? ["ok", "✓", "Demo data", "Invented endpoints and applications; Staff makes no connections in this mode"]
    : ["ok", "✓", "All sources healthy", "SentinelOne read " + ago(s.s1_synced) + " · KEV " + (s.kev || "—") + " · EPSS " + (s.epss_date || "—")];
  body.append(el("section", { class: "overall " + state[0] }, el("i", {}, state[1]), el("div", {}, el("b", {}, state[2]), el("span", {}, state[3])),
    el("div", { class: "ostats" },
      el("div", {}, el("span", {}, "Applications"), el("b", {}, fmt(s.apps))),
      el("div", {}, el("span", {}, "CVEs in scope"), el("b", {}, fmt(s.cves))),
      el("div", {}, el("span", {}, "Alerts"), el("b", {}, fmt(s.events))))));

  // sources
  const list = el("div", { class: "srclist" });
  for (const j of s.jobs) {
    const m = srcMeta[j.name] || { badge: j.name.slice(0, 2).toUpperCase(), cls: "", name: j.label, what: "" };
    const host = j.name === "s1" ? s.s1_host : j.name === "kev" ? "www.cisa.gov" : j.name === "epss" ? "epss.empiricalsecurity.com" : "";
    const pill = j.running ? el("span", { class: "spill run" }, el("i"), "Syncing") : j.error ? el("span", { class: "spill err" }, el("i"), "Error") : day(j.last_ok) ? el("span", { class: "spill ok" }, el("i"), "Healthy") : el("span", { class: "spill" }, el("i"), "Waiting");
    const btn = el("button", { class: "btn sm", type: "button", disabled: j.running ? "" : null, on: { click: async () => {
      btn.disabled = true;
      try { await api("/api/v1/sync/" + j.name, { method: "POST" }); toast(m.name + ": sync started"); } catch (e) { toast(e.message); }
      setTimeout(() => cur.page === "sources" && pgSources(), 800);
    } } }, icon(I.sync), "Sync now");
    let prog = null;
    if (j.running) {
      const mm = /(\d[\d,]*)\s*\/\s*(\d[\d,]*)/.exec(j.progress || "");
      const pc = mm ? (100 * +mm[1].replace(/,/g, "")) / +mm[2].replace(/,/g, "") : null;
      prog = el("div", { class: "sprog" }, el("div", { class: "pbar" + (pc == null ? " indet" : "") }, el("i", { style: { width: (pc == null ? 30 : Math.max(2, pc)) + "%" } })), el("span", {}, j.progress || "starting"));
    }
    const rec = s.records ? s.records[j.name] : null;
    list.append(el("section", { class: "src" + (j.error ? " haserr" : "") },
      el("div", { class: "sbadge " + m.cls }, m.badge),
      el("div", { class: "smain" },
        el("div", { class: "stitle" }, el("b", {}, m.name), pill),
        el("div", { class: "swhat" }, m.what),
        el("div", { class: "shost" }, "Read-only HTTPS GET · ", el("span", { class: "mono" }, host || "—")),
        prog, j.error ? el("div", { class: "serr" }, j.error) : null,
        !j.running && j.result ? el("div", { class: "sres" }, "Last result: " + j.result) : null),
      el("dl", { class: "smeta" },
        el("dt", {}, "Records"), el("dd", {}, rec != null ? fmt(rec) : "—"),
        el("dt", {}, "Last success"), el("dd", { title: when(j.last_ok) }, ago(j.last_ok)),
        j.name === "s1" && s.scan && s.scan.endpoints ? [el("dt", {}, "Last scan"), el("dd", { title: "Newest endpoint scan: " + when(s.scan.newest) }, longDay(s.scan.main_day) + " · " + fmt(s.scan.main_count) + " of " + fmt(s.scan.endpoints) + " endpoints")] : null,
        el("dt", {}, "Next run"), el("dd", { title: when(j.next_run) }, j.running ? "after this run" : until(j.next_run)),
        el("dt", {}, "Schedule"), el("dd", {}, everyText(j.every_minutes))),
      el("div", { class: "sact" }, btn)));
  }
  list.append(el("section", { class: "src" },
    el("div", { class: "sbadge b-cve" }, "CVE"),
    el("div", { class: "smain" },
      el("div", { class: "stitle" }, el("b", {}, "CVE Program records (CISA SSVC)"), el("span", { class: "spill" }, el("i"), "On demand")),
      el("div", { class: "swhat" }, "CNA data and CISA SSVC decisions, read when a CVE is opened and cached for 12 hours."),
      el("div", { class: "shost" }, "Read-only HTTPS GET · ", el("span", { class: "mono" }, "cveawg.mitre.org"))),
    el("dl", { class: "smeta" }, el("dt", {}, "Records"), el("dd", {}, "per CVE"), el("dt", {}, "Schedule"), el("dd", {}, "when opened")),
    el("div", { class: "sact" })));
  body.append(el("h2", { class: "sech" }, "Sources"), list);

  // notifications
  const ch = s.channel_info || [];
  const st = Object.fromEntries((s.notify || []).map((x) => [x.name, x]));
  const notif = el("section", { class: "card", style: { "margin-top": "14px" } }, el("header", {}, el("h3", {}, "Notification channels"), el("span", { class: "muted" }, "P1/P2 alerts by default")),
    ch.length ? el("table", { class: "tbl" }, el("thead", {}, el("tr", {}, ["Channel", "Type", "Target", "Sends", "Delivered", "Last", "Status"].map((h) => el("th", {}, h)))),
      el("tbody", {}, ch.map((c) => { const x = st[c.name]; return el("tr", { style: { cursor: "default" } },
        el("td", {}, el("b", {}, c.name)), el("td", {}, c.type), el("td", { class: "mono" }, c.target || "—"), el("td", {}, "P1–P" + (c.max_tier || 2)),
        el("td", { class: "num" }, x ? fmt(x.sent) : "0"), el("td", {}, x ? ago(x.last_ok) : "—"),
        el("td", {}, x && x.last_error ? el("span", { class: "spill err", title: x.last_error }, el("i"), "Failing") : el("span", { class: "spill ok" }, el("i"), "Ready"))); })))
    : el("div", { class: "body" }, el("p", { class: "help", style: { margin: 0 } }, "No channels yet. Add Microsoft Teams, Slack or generic webhooks, or e-mail, under notify in config.json; the SMTP password goes in with ", el("code", {}, "staff -set-token smtp"), ".")));
  body.append(notif);
  if (running.length) setTimeout(() => { if (cur.page === "sources" && drawer.hidden) { cur.key = ""; pgSources(); } }, 3000);
}

// ---------- CVE drawer ----------
function closeDrawer(silent) {
  drawer.hidden = true; scrim.hidden = true; drawer.replaceChildren(); drawer.dataset.id = "";
  cveTitle = ""; setTitle();
  document.querySelectorAll("tr.on").forEach((x) => x.classList.remove("on"));
  if (!silent && location.hash.startsWith("#/cve/")) location.hash = lastList;
}
scrim.addEventListener("click", () => closeDrawer(false));
function closeBtn() { return el("button", { class: "btn sm", type: "button", on: { click: () => closeDrawer(false) } }, "Close"); }

async function openDrawer(id) {
  document.querySelectorAll("tr[data-id]").forEach((x) => x.classList.toggle("on", x.dataset.id === id));
  drawer.hidden = false; scrim.hidden = false; drawer.dataset.id = id;
  cveTitle = id; setTitle();
  drawer.replaceChildren(el("div", { class: "dhead" }, el("div", { class: "row1" }, el("h2", {}, id), closeBtn())), el("div", { class: "dsec" }, skeleton(5)));
  let d;
  try { d = await api("/api/v1/vulns/" + encodeURIComponent(id)); }
  catch (e) { drawer.replaceChildren(el("div", { class: "dhead" }, el("div", { class: "row1" }, el("h2", {}, id), closeBtn())), el("div", { class: "dsec" }, e.message)); return; }
  if (drawer.dataset.id !== id || drawer.hidden) return;
  cveTitle = d.id + (d.title && d.title !== d.id ? ": " + d.title : ""); setTitle();
  const o = d.org;
  const parts = [el("div", { class: "dhead" },
    el("div", { class: "row1" }, tierPill(o.tier), el("h2", {}, d.id), closeBtn()),
    el("div", { class: "ttl" }, d.title || ""),
    el("div", { class: "links" }, (d.links || []).map((l) => el("a", { href: l, target: "_blank", rel: "noopener noreferrer" }, new URL(l).hostname.replace("www.", ""), " ↗"))))];
  parts.push(el("div", { class: "dsec" }, el("h3", {}, "Why P" + o.tier + " · " + tierName[o.tier]),
    o.reasons.map((x) => el("div", { class: "reason" }, el("i", { class: x.level }), el("span", {}, x.text), el("small", {}, x.source)))));
  const ssvc = d.record && d.record.ssvc;
  const fact = (l, v, s) => el("div", { class: "fact" }, el("span", {}, l), el("b", {}, v), el("small", {}, s || ""));
  const cap = (x) => (x ? x.charAt(0).toUpperCase() + x.slice(1) : x);
  const ssvcWord = { none: "None", poc: "PoC", active: "Active", yes: "Yes", no: "No", partial: "Partial", total: "Total" };
  const sv = (x) => ssvcWord[(x || "").toLowerCase()] || cap(x);
  parts.push(el("div", { class: "dsec" }, el("div", { class: "facts" },
    fact("Endpoints", fmt(o.endpoints), o.servers ? plural(o.servers, "server") + " or critical" : "No server known"),
    fact("CISA KEV", d.kev ? "Yes" : "No", d.kev ? "Since " + d.kev.date_added + (d.kev.ransomware ? " · Ransomware" : "") : "Not known exploited"),
    fact("EPSS", d.epss ? pct(d.epss.s) : "—", d.epss ? "Percentile " + (d.epss.p * 100).toFixed(1) + (d.epss.pd ? " · Was " + pct(d.epss.ps) : "") : ""),
    fact("CISA SSVC", ssvc ? sv(ssvc.exploitation) : "—", ssvc ? "Automatable: " + sv(ssvc.automatable) + " · Impact: " + sv(ssvc.technical_impact) : d.record && d.record.error ? "CVE record unavailable" : "Not assessed"),
    fact("CVSS", d.cvss ? d.cvss.score.toFixed(1) : "—", d.cvss ? cap(d.cvss.severity.toLowerCase()) + " · v" + d.cvss.version : ""),
    fact("Published", day(d.published) || "—", d.record && d.record.assigner ? "CNA: " + cap(d.record.assigner) : ""))));
  if (d.kev && d.kev.required_action) parts.push(el("div", { class: "dsec" }, el("h3", {}, "Required action (CISA)"),
    el("p", {}, d.kev.required_action), d.kev.due_date ? el("p", { class: "muted due" }, "CISA due date " + d.kev.due_date) : null));
  const desc = ((d.record && d.record.description) || d.description || "").trim();
  if (desc) {
    const long = desc.length > 800;
    const p = el("p", { class: "desc" + (long ? " clamp" : "") }, desc);
    const more = long ? el("button", { class: "linkbtn", type: "button", on: { click: () => { p.classList.toggle("clamp"); more.textContent = p.classList.contains("clamp") ? "Show more" : "Show less"; } } }, "Show more") : null;
    parts.push(el("div", { class: "dsec" }, el("h3", {}, "Description"), p, more));
  }
  parts.push(installedSection(o.apps));
  drawer.replaceChildren(...parts);
  drawer.scrollTop = 0;
}

// ---------- chrome ----------
// Site picker. Sites come from SentinelOne: nothing is fixed here.
const siteColors = ["#0f766e", "#0369a1", "#b45309", "#9f1239", "#15803d", "#334155", "#c2410c", "#1d4ed8", "#4d7c0f", "#7e22ce"];
let siteStats = [];
function siteColor(name) {
  const i = siteStats.findIndex((x) => x.name === name);
  if (i >= 0) return siteColors[i % siteColors.length];
  let h = 0; for (const ch of name) h = (h * 31 + ch.codePointAt(0)) >>> 0;
  return siteColors[h % siteColors.length];
}
function siteInitials(name) {
  const n = name.trim();
  if (n.length <= 3) return n.toLocaleUpperCase(); // "EU" stays "EU"
  const w = n.split(/[\s._-]+/).filter(Boolean);
  return (w.length > 1 ? w[0][0] + w[1][0] : n[0]).toLocaleUpperCase();
}
function siteAvatar(name, cls) {
  if (!name) return el("span", { class: "savatar all " + (cls || "") }, icon("M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z"));
  return el("span", { class: "savatar " + (cls || ""), style: { "--sc": siteColor(name) } }, siteInitials(name));
}
function drawSiteButton() {
  const box = $("siteBox");
  box.classList.toggle("on", !!site);
  box.style.setProperty("--sc", site ? siteColor(site) : "transparent");
  $("siteAv").replaceWith(Object.assign(siteAvatar(site), { id: "siteAv" }));
  $("siteName").textContent = site || "All sites";
  $("siteBtn").title = site ? "Site: " + site : "All sites";
}
function siteChoices(stats) {
  siteStats = [...stats].sort((a, b) => a.name.localeCompare(b.name));
  if (site && !siteStats.some((x) => x.name === site)) siteStats.push({ name: site, cves: 0, p1: 0 });
  $("siteBox").hidden = siteStats.length < 2 && !site;
  drawSiteButton();
  if (!$("siteMenu").hidden) drawSiteMenu();
}
function drawSiteMenu() {
  const menu = $("siteMenu");
  const tick = () => svg("svg", { class: "ok", viewBox: "0 0 24 24" }, svg("path", { d: "M5 12l5 5 9-10" }));
  const total = siteStats.reduce((n, x) => n + x.cves, 0);
  const opt = (name, sub, p1) => el("button", { class: "sopt", type: "button", role: "option", "aria-selected": String(site === name), "data-site": name,
    on: { click: () => { closeSiteMenu(); setSite(name); } } },
    siteAvatar(name, "sm"), el("span", { class: "sn" }, el("b", {}, name || "All sites"), el("small", {}, sub)),
    p1 ? el("span", { class: "p1", title: fmt(p1) + " P1 CVEs" }, "P1 " + fmt(p1)) : null, tick());
  menu.replaceChildren(opt("", siteStats.length + " sites · " + fmt(total) + " CVEs"), el("hr"), el("div", { class: "sh" }, "Sites"),
    ...siteStats.map((x) => opt(x.name, fmt(x.cves) + " CVEs", x.p1)));
}
function openSiteMenu() {
  drawSiteMenu();
  $("siteMenu").hidden = false;
  $("siteBtn").setAttribute("aria-expanded", "true");
  ($("siteMenu").querySelector('[aria-selected="true"]') || $("siteMenu").querySelector(".sopt")).focus();
}
function closeSiteMenu(focus) {
  if ($("siteMenu").hidden) return;
  $("siteMenu").hidden = true;
  $("siteBtn").setAttribute("aria-expanded", "false");
  if (focus) $("siteBtn").focus();
}
function setSite(name) {
  if (name === site) return;
  site = name;
  site ? localStorage.setItem("staff-site", site) : localStorage.removeItem("staff-site");
  drawSiteButton();
  // A site facet chosen on the page would now contradict the scope: drop it.
  const { parts, p } = parseHash();
  if (p.has("site")) { p.delete("site"); location.hash = "#/" + parts.join("/") + (p.toString() ? "?" + p : ""); }
  else route();
  refresh();
}
$("siteBtn").addEventListener("click", () => ($("siteMenu").hidden ? openSiteMenu() : closeSiteMenu(true)));
$("siteMenu").addEventListener("keydown", (e) => {
  const opts = [...$("siteMenu").querySelectorAll(".sopt")], i = opts.indexOf(document.activeElement);
  if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); opts[(i + (e.key === "ArrowDown" ? 1 : -1) + opts.length) % opts.length].focus(); }
  else if (e.key === "Home" || e.key === "End") { e.preventDefault(); opts[e.key === "Home" ? 0 : opts.length - 1].focus(); }
  else if (e.key === "Escape" || e.key === "Tab") { e.stopPropagation(); closeSiteMenu(e.key === "Escape"); }
});
document.addEventListener("click", (e) => { if (!$("siteBox").contains(e.target)) closeSiteMenu(); });
async function refresh() {
  try {
    const s = await api("/api/v1/status");
    status = s;
    siteChoices(s.site_stats || []);
    $("nCves").textContent = s.cves ? fmt(s.cves) : "";
    $("nApps").textContent = "";
    $("nAlerts").textContent = s.events ? fmt(s.events) : "";
    const running = s.jobs.filter((j) => j.running), errs = s.jobs.filter((j) => j.error);
    const dot = "dot " + (errs.length ? "err" : running.length ? "run" : "ok");
    $("srcDot").className = dot;
    const v = s.views || {};
    $("vP1").textContent = s.tiers[1] ? fmt(s.tiers[1]) : "";
    $("vKevSrv").textContent = v.kev ? fmt(v.kev) : "";
    $("vRw").textContent = v.ransomware ? fmt(v.ransomware) : "";
    $("vNew").textContent = v.new30 ? fmt(v.new30) : "";
    $("vEol").textContent = v.eol ? fmt(v.eol) : "";
    $("syncState").textContent = running.length ? "Syncing " + running.map((j) => j.name).join(", ") + "…" : errs.length ? "Sync problem" : (s.demo ? "Demo data" : "All sources healthy") + " · v" + s.version;
  } catch (e) { /* the page shows errors */ }
}

$("btnMode").addEventListener("click", toggleMode);
applyMode(); // label the button
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !drawer.hidden) closeDrawer(false);
  else if (e.key === "Escape") closeFilters();
  if (e.key === "/" && !["INPUT", "SELECT"].includes(document.activeElement.tagName)) {
    e.preventDefault();
    const q = pageEl.querySelector("form.search input");
    if (q) q.focus();
  }
});
window.addEventListener("hashchange", route);
route();
refresh();
setInterval(refresh, 30000);
