/* Debunk dashboard — dependency-free, no build step.
   Everything is rendered with esc() so advisory text can never inject HTML. */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const view = $("#view");
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const SEV_COLOR = { CRITICAL: "var(--crit)", HIGH: "var(--high)", MEDIUM: "var(--med)", LOW: "var(--low)", UNKNOWN: "var(--muted)" };
const state = { project: null, tab: "findings", vulnQuery: { q: "", ecosystem: "", severity: "", kev: false, kind: "vuln", page: 1 } };
const actions = {};

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: { "X-Debunk": "1" } };
  if (opts.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
  const res = await fetch("/api" + path, init);
  const text = await res.text();
  let data; try { data = text ? JSON.parse(text) : {}; } catch { data = text; }
  if (!res.ok) throw new Error((data && data.detail) || res.statusText);
  return data;
}

function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.className = "toast hidden"), err ? 7000 : 3500);
}
const sev = (s) => `<span class="sev ${esc(s || "UNKNOWN")}">${esc(s || "UNKNOWN")}</span>`;
const kevPill = (k) => (k ? `<span class="pill kev" title="CISA Known Exploited Vulnerability">KEV</span>` : "");
const ago = (t) => {
  if (!t) return "never";
  const d = (Date.now() - new Date(t.replace(" ", "T") + (t.endsWith("Z") ? "" : "Z")).getTime()) / 1000;
  if (d < 90) return "just now"; if (d < 3600) return Math.round(d / 60) + " min ago";
  if (d < 86400) return Math.round(d / 3600) + " h ago"; return Math.round(d / 86400) + " d ago";
};
const num = (n) => (n ?? 0).toLocaleString();
function sevBar(by) {
  const total = SEVS.reduce((a, s) => a + (by[s] || 0), 0) || 1;
  return `<div class="bar">${SEVS.map((s) => by[s] ? `<span style="width:${(by[s] / total) * 100}%;background:${SEV_COLOR[s]}" title="${s}: ${by[s]}"></span>` : "").join("")}</div>`;
}
function modal(html) { $("#modal-body").innerHTML = html; $("#modal").classList.remove("hidden"); }
function closeModal() { $("#modal").classList.add("hidden"); }

// ─── Router ────────────────────────────────────────────────────────────────
const routes = [
  [/^#?\/?$/, overview, "overview"],
  [/^#\/projects$/, projects, "projects"],
  [/^#\/projects\/(\d+)$/, projectPage, "projects"],
  [/^#\/vulns$/, vulns, "vulns"],
  [/^#\/vulns\/(.+)$/, vulnPage, "vulns"],
  [/^#\/sync$/, syncPage, "sync"],
  [/^#\/settings$/, settingsPage, "settings"],
];
async function route() {
  const h = location.hash || "#/";
  for (const [re, fn, nav] of routes) {
    const m = h.match(re);
    if (!m) continue;
    document.querySelectorAll("[data-nav]").forEach((a) => a.classList.toggle("active", a.dataset.nav === nav));
    try { await fn(...m.slice(1).map(decodeURIComponent)); }
    catch (e) { view.innerHTML = `<div class="card empty">${esc(e.message)}</div>`; }
    return;
  }
  location.hash = "#/";
}
window.addEventListener("hashchange", route);

// ─── Overview ──────────────────────────────────────────────────────────────
async function overview() {
  const s = await api("/stats");
  refreshLLMPill(s.llm);
  const empty = s.advisories === 0;
  view.innerHTML = `
  <div class="head"><div><h1>Overview</h1><div class="sub">Your local vulnerability database, your projects, your fixes.</div></div>
    <div class="row"><a class="btn" href="#/projects">+ Add project</a><button class="btn primary" data-act="sync-now">Sync feeds</button></div></div>
  ${empty ? `<div class="callout section"><b>First run:</b> your vulnerability database is empty. Click <b>Sync feeds</b> to download OSV advisories, CISA KEV and EPSS (about a minute for the default ecosystems).</div>` : ""}
  <div class="grid g4 section">
    <div class="card stat"><div class="l">Advisories</div><div class="n">${num(s.advisories)}</div><div class="muted small">${num(s.cves)} CVEs tracked</div></div>
    <div class="card stat"><div class="l">Known exploited</div><div class="n" style="color:#fca5a5">${num(s.kev)}</div><div class="muted small">CISA KEV catalogue</div></div>
    <div class="card stat"><div class="l">Open findings</div><div class="n">${num(s.open_findings)}</div><div class="muted small">across ${num(s.projects)} project(s)</div></div>
    <div class="card stat"><div class="l">Fixes applied</div><div class="n" style="color:#86efac">${num(s.fixes_applied)}</div><div class="muted small">AI: ${esc(s.llm.provider)} · ${esc(s.llm.model)}</div></div>
  </div>
  <div class="grid g3 section">
    <div class="card"><h2>Fix these first</h2>
      ${s.top_findings.length ? `<table><tr><th>Priority</th><th>Package</th><th>Advisories</th><th>Project</th><th></th></tr>
      ${s.top_findings.map((f) => `<tr class="click" data-href="#/projects/${f.project_id}">
        <td><span class="prio">${f.priority}</span></td>
        <td><b>${esc(f.package)}</b> <span class="muted mono">${esc(f.version || "range")}</span>${f.fixed_version ? ` → <span class="mono" style="color:#86efac">${esc(f.fixed_version)}</span>` : ""}</td>
        <td>${sev(f.severity)} ${kevPill(f.kev)} <span class="muted small">${f.advisories} open</span></td>
        <td>${esc(f.project)}</td><td><button class="btn sm ai" data-act="open-fix" data-id="${f.id}">Fix</button></td></tr>`).join("")}</table>`
        : `<div class="empty">No open findings. Add a project to scan it.</div>`}
    </div>
    <div class="card"><h2>Open findings by severity</h2>${sevBar(s.by_severity)}
      <div class="section">${SEVS.map((x) => `<div class="row" style="justify-content:space-between;margin:6px 0">${sev(x)}<b>${num(s.by_severity[x] || 0)}</b></div>`).join("")}</div>
      <h2 class="section">Feeds</h2>
      ${s.sync.length ? s.sync.filter((x) => !x.source.startsWith("osv:") || true).slice(0, 10).map((x) => `<div class="row small" style="justify-content:space-between;margin:4px 0"><span class="mono">${esc(x.source)}</span><span class="${x.status === "ok" ? "" : "pill err"}">${x.status === "ok" ? ago(x.last_success) : esc(x.status)}</span></div>`).join("") : `<div class="muted">Never synced</div>`}
    </div>
  </div>
  <div class="card section"><h2>Latest advisories in your database</h2>
    <table><tr><th>ID</th><th>Severity</th><th>Summary</th><th>Modified</th></tr>
    ${s.recent.map((v) => `<tr class="click" data-href="#/vulns/${encodeURIComponent(v.id)}"><td class="mono">${esc(v.id)}</td><td>${sev(v.severity)}</td><td class="trunc">${esc(v.summary || "")}</td><td class="muted">${esc((v.modified || "").slice(0, 10))}</td></tr>`).join("")}</table>
  </div>`;
}

// ─── Projects ──────────────────────────────────────────────────────────────
async function projects() {
  const list = await api("/projects");
  view.innerHTML = `
  <div class="head"><div><h1>Projects</h1><div class="sub">Local folders scanned into an SBOM and matched against your database.</div></div></div>
  <div class="card"><h2>Add a project</h2>
    <form class="row" id="add-project">
      <input name="path" placeholder="/absolute/path/to/repo" style="flex:1;min-width:280px" required>
      <input name="name" placeholder="Name (optional)" style="width:200px">
      <button class="btn primary">Scan</button>
    </form>
    <div class="muted small" style="margin-top:8px">Reads manifests &amp; lockfiles for PyPI, npm, Go, Maven/Gradle, Cargo, RubyGems, Composer and NuGet. Nothing is uploaded.</div>
  </div>
  <div class="card section">${list.length ? `<table><tr><th>Project</th><th>Components</th><th>Open</th><th>Severity</th><th>KEV</th><th>Fixable</th><th>Last scan</th></tr>
    ${list.map((p) => `<tr class="click" data-href="#/projects/${p.id}"><td><b>${esc(p.name)}</b><div class="muted small mono">${esc(p.path)}</div></td>
      <td>${num(p.components)}</td><td><b>${num(p.open)}</b></td><td style="width:180px">${sevBar(p.by_severity)}</td>
      <td>${p.kev ? `<span class="pill kev">${p.kev}</span>` : "0"}</td><td>${num(p.fixable)}</td><td class="muted">${ago(p.last_scan)}</td></tr>`).join("")}</table>`
    : `<div class="empty">No projects yet.</div>`}</div>`;
  $("#add-project").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target), btn = e.target.querySelector("button");
    btn.disabled = true; btn.innerHTML = `<span class="spinner"></span> Scanning`;
    try { const p = await api("/projects", { method: "POST", body: { path: fd.get("path"), name: fd.get("name") || null } }); location.hash = `#/projects/${p.id}`; }
    catch (err) { toast(err.message, true); btn.disabled = false; btn.textContent = "Scan"; }
  });
}

function groupFindings(findings) {
  const groups = new Map();
  for (const f of findings) {
    const k = `${f.ecosystem}|${f.package}|${f.version}`;
    if (!groups.has(k)) groups.set(k, { ecosystem: f.ecosystem, package: f.package, version: f.version, manifest: f.manifest, items: [] });
    groups.get(k).items.push(f);
  }
  return [...groups.values()].map((g) => {
    g.open = g.items.filter((f) => f.status === "open");
    g.max = Math.max(0, ...g.open.map((f) => f.priority || 0));
    g.kev = g.open.some((f) => f.kev);
    g.top = SEVS.find((s) => g.open.some((f) => f.severity === s)) || "UNKNOWN";
    g.target = g.open.map((f) => f.fixed_version).filter(Boolean).sort(cmpVer).pop();
    return g;
  }).sort((a, b) => b.max - a.max);
}
function cmpVer(a, b) {
  const pa = String(a).split(/[.\-+]/), pb = String(b).split(/[.\-+]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "0", y = pb[i] ?? "0", nx = +x, ny = +y;
    if (!isNaN(nx) && !isNaN(ny)) { if (nx !== ny) return nx - ny; } else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

async function projectPage(id) {
  const p = await api(`/projects/${id}`);
  state.project = p;
  const groups = groupFindings(p.findings);
  const openGroups = groups.filter((g) => g.open.length);
  const closed = p.findings.filter((f) => f.status !== "open");
  view.innerHTML = `
  <div class="head"><div><div class="muted small"><a href="#/projects">Projects</a> /</div><h1>${esc(p.name)}</h1><div class="sub mono small">${esc(p.path)}</div></div>
    <div class="row">
      <button class="btn" data-act="rescan" data-id="${p.id}">Rescan</button>
      <a class="btn" href="/api/projects/${p.id}/sbom?download=true">Export CycloneDX SBOM</a>
      <label class="btn" style="flex-direction:row">Import SBOM<input type="file" accept=".json" id="sbom-file" hidden></label>
      <button class="btn danger" data-act="delete-project" data-id="${p.id}">Remove</button>
    </div></div>
  <div class="grid g4">
    <div class="card stat"><div class="l">Components</div><div class="n">${num(p.components.length)}</div><div class="muted small">${num(p.components.filter((c) => c.direct).length)} direct</div></div>
    <div class="card stat"><div class="l">Open findings</div><div class="n">${num(p.open)}</div><div style="margin-top:8px">${sevBar(p.by_severity)}</div></div>
    <div class="card stat"><div class="l">Known exploited</div><div class="n" style="color:#fca5a5">${num(p.kev)}</div></div>
    <div class="card stat"><div class="l">Packages to upgrade</div><div class="n">${num(openGroups.length)}</div><div class="muted small">${num(p.fixable)} findings have a fixed version</div></div>
  </div>
  <div class="tabs">
    <button data-tab="findings" class="${state.tab === "findings" ? "on" : ""}">Findings (${openGroups.length} packages)</button>
    <button data-tab="sbom" class="${state.tab === "sbom" ? "on" : ""}">SBOM (${p.components.length})</button>
    <button data-tab="closed" class="${state.tab === "closed" ? "on" : ""}">Fixed &amp; ignored (${closed.length})</button>
  </div>
  <div id="tab"></div>`;
  renderTab(openGroups, closed);
  view.querySelectorAll("[data-tab]").forEach((b) => b.addEventListener("click", () => { state.tab = b.dataset.tab; projectPage(id); }));
  $("#sbom-file").addEventListener("change", async (e) => {
    const file = e.target.files[0]; if (!file) return;
    try { await api(`/projects/${id}/sbom-import`, { method: "POST", body: JSON.parse(await file.text()) }); toast("SBOM imported and matched"); projectPage(id); }
    catch (err) { toast(err.message, true); }
  });
}

function renderTab(openGroups, closed) {
  const p = state.project, el = $("#tab");
  if (state.tab === "sbom") {
    el.innerHTML = `<div class="card"><table><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>Declared</th><th>Source</th><th>PURL</th></tr>
      ${p.components.map((c) => `<tr><td>${esc(c.ecosystem)}</td><td><b>${esc(c.name)}</b> ${c.direct ? "" : `<span class="muted small">transitive</span>`}</td>
      <td class="mono">${esc(c.version || "—")}</td><td class="mono muted">${esc(c.constraint_ || "")}</td><td class="mono small muted">${esc(c.manifest)}</td><td class="mono small muted trunc">${esc(c.purl)}</td></tr>`).join("")}</table></div>`;
    return;
  }
  if (state.tab === "closed") {
    el.innerHTML = closed.length ? `<div class="card"><table><tr><th>Status</th><th>Package</th><th>Advisory</th><th></th></tr>
      ${closed.map((f) => `<tr><td><span class="pill ${f.status === "fixed" ? "ok" : ""}">${esc(f.status)}</span></td><td>${esc(f.package)} <span class="mono muted">${esc(f.version)}</span></td>
      <td>${sev(f.severity)} <a href="#/vulns/${encodeURIComponent(f.vuln_id)}" class="mono">${esc(f.vuln_id)}</a></td>
      <td>${f.status === "ignored" ? `<button class="btn sm" data-act="reopen" data-id="${f.id}">Reopen</button>` : ""}</td></tr>`).join("")}</table></div>` : `<div class="card empty">Nothing here yet.</div>`;
    return;
  }
  if (!openGroups.length) { el.innerHTML = `<div class="card empty">No open findings 🎉 — rescan after you change dependencies.</div>`; return; }
  el.innerHTML = openGroups.map((g) => `
    <div class="pkg"><div class="pkg-head">
      ${sev(g.top)} ${g.kev ? kevPill(true) : ""}
      <span class="name">${esc(g.package)}</span><span class="mono muted">${esc(g.version || "range")}</span>
      ${g.target ? `<span>→ <span class="mono" style="color:#86efac">${esc(g.target)}</span></span>` : `<span class="pill">no fixed version</span>`}
      <span class="muted small">${esc(g.ecosystem)} · ${esc(g.manifest)}</span><span class="spacer"></span>
      <span class="muted small">${g.open.length} advisor${g.open.length > 1 ? "ies" : "y"}</span>
      <button class="btn sm ai" data-act="open-fix" data-id="${g.open[0].id}">${g.target ? "Fix with AI" : "Mitigate with AI"}</button>
    </div>
    <table><tr><th>Priority</th><th>Advisory</th><th>Summary</th><th>Fixed in</th><th>Confidence</th><th></th></tr>
    ${g.open.map((f) => `<tr><td class="prio">${f.priority}</td>
      <td>${sev(f.severity)} ${kevPill(f.kev)}<div><a class="mono small" href="#/vulns/${encodeURIComponent(f.vuln_id)}">${esc(f.vuln_id)}</a></div><div class="mono small muted">${esc(f.cve_ids.join(", "))}</div></td>
      <td class="trunc" title="${esc(f.summary)}">${esc(f.summary || "")}${f.epss ? `<div class="muted small">EPSS ${(f.epss * 100).toFixed(1)}%</div>` : ""}</td>
      <td class="mono">${esc(f.fixed_version || "—")}</td><td><span class="pill">${esc(f.confidence)}</span></td>
      <td><button class="btn sm" data-act="ignore" data-id="${f.id}">Ignore</button></td></tr>`).join("")}</table></div>`).join("");
}

// ─── Fix flow ──────────────────────────────────────────────────────────────
async function openFix(id) {
  modal(`<div class="loading"><span class="spinner"></span> Preparing…</div>`);
  const [payload, existing] = await Promise.all([api(`/findings/${id}/payload`), api(`/findings/${id}/fix`)]);
  const f = payload.finding;
  if (existing && existing.id && existing.status === "proposed") return showFix(existing, f);
  modal(`
    <h1 style="font-size:20px">Fix ${esc(f.package)} <span class="mono muted">${esc(f.version || "")}</span></h1>
    <div class="steps"><span class="on">1 · Review what is sent</span><span>2 · Review patch</span><span>3 · Apply</span></div>
    <div class="grid g2">
      <div class="card"><h2>Plan</h2>
        <ul class="tight">
          ${f.target_version ? `<li>Upgrade <b>${esc(f.package)}</b> to <b class="mono">${esc(f.target_version)}</b> in <span class="mono">${esc(f.manifest)}</span> — clears ${f.resolves.length} open advisor${f.resolves.length > 1 ? "ies" : "y"}. <span class="muted">(deterministic, no AI)</span></li>` : `<li>No fixed version is published — the AI will propose an in-code mitigation.</li>`}
          ${f.target_version && f.version && major(f.target_version) > major(f.version) ? `<li style="color:#fdba74">Major version jump (${esc(f.version)} → ${esc(f.target_version)}): expect breaking changes. Generating with AI lets it adapt your code to the new API.</li>` : ""}
          <li>${payload.snippets.length ? `AI reviews <b>${payload.snippets.length}</b> code snippet(s) from ${payload.files_with_imports.length} file(s) that use ${esc(f.package)}.` : `No source files import ${esc(f.package)} directly — no code changes needed.`}</li>
        </ul></div>
      <div class="card"><h2>Privacy</h2><div class="muted">Only the functions that use the package, plus their import lines, are sent — never whole files. Secrets matching common patterns are replaced with <code>[REDACTED]</code>. The request goes straight from this machine to your provider.</div></div>
    </div>
    <h2 class="section">Exact LLM payload</h2><pre class="payload">${esc(payload.user)}</pre>
    <div class="row section"><button class="btn ai" data-act="gen-fix" data-id="${id}" data-ai="1" ${payload.snippets.length ? "" : "disabled"}>Generate fix with AI</button>
      ${f.target_version ? `<button class="btn" data-act="gen-fix" data-id="${id}" data-ai="0">Version bump only (no AI)</button>` : ""}
      <span class="muted small">AI: ${esc($("#llm-pill").dataset.model || "not configured")}</span></div>`);
}

async function genFix(id, ai, btn) {
  btn.disabled = true; btn.innerHTML = `<span class="spinner"></span> ${ai ? "Asking your model…" : "Building patch…"}`;
  try { const fx = await api(`/findings/${id}/fix`, { method: "POST", body: { ai } }); const payload = await api(`/findings/${id}/payload`); showFix(fx, payload.finding); }
  catch (e) { toast(e.message, true); btn.disabled = false; btn.textContent = "Retry"; }
}

const major = (v) => parseInt(String(v).replace(/^v/, ""), 10) || 0;

function renderDiff(diff) {
  if (!diff) return `<div class="muted">No file changes.</div>`;
  return `<div class="diff">${diff.split("\n").map((l) => {
    const c = l.startsWith("+++") || l.startsWith("---") ? "file" : l.startsWith("@@") ? "hunk" : l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : "";
    return `<div class="${c}">${esc(l) || " "}</div>`;
  }).join("")}</div>`;
}

function showFix(fx, f) {
  const ex = fx.explanation || {};
  modal(`
    <h1 style="font-size:20px">Patch for ${esc(f.package)} <span class="pill ${fx.provider ? "ai" : ""}">${esc(fx.kind)}</span></h1>
    <div class="steps"><span>1 · Review what is sent</span><span class="on">2 · Review patch</span><span>3 · Apply</span></div>
    ${ex.assessment ? `<div class="callout"><b>Assessment${ex.exposed !== undefined ? ` — exposed: ${esc(ex.exposed)}` : ""}.</b> ${esc(ex.assessment)}</div>` : ""}
    <div class="section">${renderDiff(fx.diff)}</div>
    <div class="grid g2 section">
      ${(ex.edits || []).length ? `<div class="card"><h2>Why these code changes</h2><ul class="tight">${ex.edits.map((e) => `<li><b>${esc(e.snippet)}</b>: ${esc(e.reason || "")}</li>`).join("")}</ul></div>` : ""}
      ${(ex.breaking_changes || []).length ? `<div class="card"><h2>Upgrade notes</h2><ul class="tight">${ex.breaking_changes.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
      ${(ex.verify || []).length ? `<div class="card"><h2>How to verify</h2><ul class="tight">${ex.verify.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
      ${(ex.notes || []).length || fx.commands.length ? `<div class="card"><h2>Next steps</h2><ul class="tight">${(ex.notes || []).map((x) => `<li>${esc(x)}</li>`).join("")}${fx.commands.map((c) => `<li>Run <code>${esc(c)}</code></li>`).join("")}</ul></div>` : ""}
    </div>
    <div class="muted small section">${fx.provider ? `Generated by ${esc(fx.provider)} · ${esc(fx.model)} · ${num(fx.input_tokens)} in / ${num(fx.output_tokens)} out tokens.` : "Deterministic version bump."} A backup of every file is kept in ~/.debunk/backups.</div>
    <div class="row section">
      ${fx.status === "proposed" ? `<button class="btn primary" data-act="apply-fix" data-id="${fx.id}" ${fx.files.length ? "" : "disabled"}>Apply to ${fx.files.length} file(s)</button>
      <button class="btn" data-act="reject-fix" data-id="${fx.id}" data-finding="${f.id}">Discard &amp; regenerate</button>` : `<span class="pill ${fx.status === "applied" ? "ok" : ""}">${esc(fx.status)}</span>`}
    </div>`);
}

// ─── Vulnerability DB ──────────────────────────────────────────────────────
async function vulns() {
  const q = state.vulnQuery;
  const params = new URLSearchParams({ q: q.q, ecosystem: q.ecosystem, severity: q.severity, kev: q.kev, kind: q.kind, page: q.page, size: 50 });
  const r = await api(`/vulns?${params}`);
  const pages = Math.max(1, Math.ceil(r.total / r.size));
  view.innerHTML = `
  <div class="head"><div><h1>Vulnerability database</h1><div class="sub">${num(r.total)} advisories match · stored locally in SQLite</div></div></div>
  <form class="card row" id="vq">
    <input name="q" value="${esc(q.q)}" placeholder="CVE-2021-44228, GHSA-…, package name or keyword" style="flex:1;min-width:280px">
    <select name="ecosystem"><option value="">All ecosystems</option>${["PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet"].map((e) => `<option ${q.ecosystem === e ? "selected" : ""}>${e}</option>`).join("")}</select>
    <select name="kind">${[["vuln", "Vulnerabilities"], ["malware", "Malicious packages"], ["all", "All entries"]].map(([v, l]) => `<option value="${v}" ${q.kind === v ? "selected" : ""}>${l}</option>`).join("")}</select>
    <select name="severity"><option value="">Any severity</option>${SEVS.slice(0, 4).map((s) => `<option ${q.severity === s ? "selected" : ""}>${s}</option>`).join("")}</select>
    <label class="check"><input type="checkbox" name="kev" ${q.kev ? "checked" : ""}> Known exploited only</label>
    <button class="btn primary">Search</button>
  </form>
  <div class="card section"><table><tr><th>ID</th><th>Severity</th><th>Summary</th><th>Packages</th><th>Modified</th></tr>
    ${r.items.map((v) => `<tr class="click" data-href="#/vulns/${encodeURIComponent(v.id)}"><td class="mono">${esc(v.id)}<div class="muted small">${esc(v.aliases.filter((a) => a.startsWith("CVE-")).slice(0, 2).join(", "))}</div></td>
      <td>${sev(v.severity)}${v.cvss_score ? `<div class="muted small mono">${v.cvss_score}</div>` : ""}</td><td class="trunc">${esc(v.summary || "")}</td>
      <td class="small mono muted">${esc(v.packages.slice(0, 3).join("\n"))}</td><td class="muted">${esc((v.modified || "").slice(0, 10))}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No results</td></tr>`}</table>
    <div class="row section"><button class="btn sm" data-act="vpage" data-d="-1" ${q.page <= 1 ? "disabled" : ""}>← Prev</button><span class="muted">Page ${q.page} / ${num(pages)}</span><button class="btn sm" data-act="vpage" data-d="1" ${q.page >= pages ? "disabled" : ""}>Next →</button></div>
  </div>`;
  $("#vq").addEventListener("submit", (e) => {
    e.preventDefault(); const fd = new FormData(e.target);
    Object.assign(state.vulnQuery, { q: fd.get("q").trim(), ecosystem: fd.get("ecosystem"), severity: fd.get("severity"), kev: fd.get("kev") === "on", kind: fd.get("kind"), page: 1 });
    vulns();
  });
}

async function vulnPage(id) {
  const v = await api(`/vulns/${encodeURIComponent(id)}`);
  if (v.type === "cve") {
    view.innerHTML = `<div class="head"><div><div class="muted small"><a href="#/vulns">Vulnerability DB</a> /</div><h1 class="mono">${esc(v.id)}</h1></div></div>
      <div class="card">${sev(v.cvss_severity)} ${kevPill(v.kev)} ${v.epss != null ? `<span class="pill">EPSS ${(v.epss * 100).toFixed(2)}%</span>` : ""}
      <p>${esc(v.description || "No NVD description stored (enable the NVD feed).")}</p>
      ${v.advisories.length ? `<h2>Package advisories</h2>${v.advisories.map((a) => `<a class="mono" href="#/vulns/${encodeURIComponent(a)}">${esc(a)}</a>`).join(" · ")}` : ""}</div>`;
    return;
  }
  view.innerHTML = `
  <div class="head"><div><div class="muted small"><a href="#/vulns">Vulnerability DB</a> /</div><h1 class="mono">${esc(v.id)}</h1><div class="sub">${esc(v.summary || "")}</div></div>
    <a class="btn" href="https://osv.dev/vulnerability/${encodeURIComponent(v.id)}" target="_blank" rel="noopener">View on osv.dev ↗</a></div>
  <div class="grid g3">
    <div class="card"><div class="row">${sev(v.severity)} ${v.cvss_score ? `<span class="pill mono">CVSS ${v.cvss_score}</span>` : ""} ${v.cves.some((c) => c.kev) ? kevPill(true) : ""} ${v.cwes.map((c) => `<span class="pill">${esc(c)}</span>`).join(" ")}</div>
      <pre class="payload section" style="white-space:pre-wrap">${esc(v.details || "")}</pre>
      ${v.cvss_vector ? `<div class="mono small muted">${esc(v.cvss_vector)}</div>` : ""}</div>
    <div class="card"><h2>Affected packages</h2>
      ${v.affected.map((a) => `<div style="margin-bottom:10px"><b>${esc(a.ecosystem)}:${esc(a.name)}</b>${a.ranges.map((r) => `<div class="mono small muted">${esc(r.events.map((e) => Object.entries(e).map(([k, x]) => `${k} ${x}`).join("")).join(" · "))}</div>`).join("")}</div>`).join("")}
      ${v.cves.length ? `<h2 class="section">CVEs</h2>${v.cves.map((c) => `<div class="row small"><span class="mono">${esc(c.id)}</span>${kevPill(c.kev)}${c.epss != null ? `<span class="muted">EPSS ${(c.epss * 100).toFixed(2)}%</span>` : ""}</div>`).join("")}` : ""}
      ${v.projects.length ? `<h2 class="section">In your projects</h2>${v.projects.map((p) => `<div><a href="#/projects/${p.id}">${esc(p.name)}</a> <span class="mono small">${esc(p.package)}@${esc(p.version)}</span> <span class="pill">${esc(p.status)}</span></div>`).join("")}` : ""}
      <h2 class="section">References</h2>${v.refs.slice(0, 12).map((r) => `<div class="trunc small"><a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a></div>`).join("")}
    </div></div>`;
}

// ─── Sync ──────────────────────────────────────────────────────────────────
let syncTimer;
async function syncPage() {
  const s = await api("/sync");
  const all = ["PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet", "Pub", "Hex", "SwiftURL", "GitHub Actions"];
  view.innerHTML = `
  <div class="head"><div><h1>Feeds &amp; sync</h1><div class="sub">OSV.dev (GitHub Advisories, PyPA, Go, RustSec…), CISA KEV, FIRST EPSS and optionally NVD.</div></div>
    <div class="row"><button class="btn primary" data-act="sync-now" ${s.running ? "disabled" : ""}>${s.running ? `<span class="spinner"></span> Syncing` : "Sync now"}</button>
    <button class="btn" data-act="sync-full" ${s.running ? "disabled" : ""}>Full re-download</button></div></div>
  <div class="grid g2">
    <div class="card"><h2>Sources</h2><table><tr><th>Source</th><th>Status</th><th>Items</th><th>Last success</th></tr>
      ${s.sources.map((x) => `<tr><td class="mono">${esc(x.source)}</td><td><span class="pill ${x.status === "ok" ? "ok" : "err"}" title="${esc(x.error || "")}">${esc(x.status)}</span></td><td>${num(x.items)}</td><td class="muted">${ago(x.last_success)}</td></tr>`).join("") || `<tr><td colspan="4" class="empty">Never synced</td></tr>`}</table>
      <h2 class="section">Log</h2><div class="log" id="synclog">${esc(s.log.join("\n") || "idle")}</div></div>
    <div class="card"><h2>Settings</h2><form class="form" id="sync-settings">
      <div><div class="muted small" style="margin-bottom:6px">Ecosystems to mirror</div><div class="row">${all.map((e) => `<label class="check"><input type="checkbox" name="eco" value="${esc(e)}" ${s.settings.ecosystems.includes(e) ? "checked" : ""}> ${esc(e)}</label>`).join("")}</div></div>
      <label class="check"><input type="checkbox" name="auto_sync" ${s.settings.auto_sync ? "checked" : ""}> Auto-sync while the dashboard runs</label>
      <label>Interval (hours)<input type="number" min="1" step="1" name="interval_hours" value="${esc(s.settings.interval_hours)}"></label>
      <label class="check"><input type="checkbox" name="nvd_enabled" ${s.settings.nvd_enabled ? "checked" : ""}> Also mirror the NVD CVE catalogue (incremental; set NVD_API_KEY for speed)</label>
      <button class="btn">Save</button></form></div>
  </div>`;
  $("#sync-settings").addEventListener("submit", async (e) => {
    e.preventDefault(); const fd = new FormData(e.target);
    await api("/sync/settings", { method: "PUT", body: { ecosystems: fd.getAll("eco"), auto_sync: fd.get("auto_sync") === "on", nvd_enabled: fd.get("nvd_enabled") === "on", interval_hours: +fd.get("interval_hours") } });
    toast("Sync settings saved");
  });
  clearTimeout(syncTimer);
  if (s.running) syncTimer = setTimeout(() => { if (location.hash === "#/sync") syncPage(); }, 1500);
}

// ─── Settings ──────────────────────────────────────────────────────────────
function refreshLLMPill(l) {
  const pill = $("#llm-pill");
  const ok = l.has_key || l.provider === "ollama" || (l.provider === "openai-compatible" && l.base_url);
  pill.className = "pill " + (ok ? "ai" : "muted");
  pill.textContent = ok ? `AI: ${l.provider} · ${l.model}` : "AI: add your key";
  pill.dataset.model = `${l.provider} · ${l.model}`;
}

async function settingsPage() {
  const s = await api("/settings"), l = s.llm;
  refreshLLMPill(l);
  view.innerHTML = `
  <div class="head"><div><h1>AI provider — bring your own key</h1><div class="sub">Fixes are generated by your model, billed to your account. Keys never leave this machine except to the provider you pick.</div></div></div>
  <div class="grid g2">
    <div class="card"><form class="form" id="llm-form">
      <label>Provider<select name="provider">${s.providers.map((p) => `<option ${p === l.provider ? "selected" : ""}>${esc(p)}</option>`).join("")}</select></label>
      <label>Model<input name="model" value="${esc(l.model)}" placeholder="${esc(s.default_models[l.provider] || "")}"></label>
      <label>Base URL <span class="muted">(only for openai-compatible / proxies)</span><input name="base_url" value="${esc(l.base_url)}" placeholder="https://…/v1"></label>
      <label>Effort <span class="muted">(Anthropic only)</span><select name="effort">${["low", "medium", "high", "xhigh", "max"].map((x) => `<option ${x === l.effort ? "selected" : ""}>${x}</option>`).join("")}</select></label>
      <label>API key ${l.has_key ? `<span class="pill ok">set ${esc(l.key_hint)} · ${esc(l.key_source)}</span>` : ""}<input name="api_key" type="password" autocomplete="off" placeholder="${l.has_key ? "leave blank to keep the current key" : "paste your key"}"></label>
      <div class="row"><button class="btn primary">Save</button><button type="button" class="btn" data-act="test-llm">Test connection</button>${l.key_source === "saved" ? `<button type="button" class="btn danger" data-act="clear-key">Forget saved key</button>` : ""}</div>
    </form></div>
    <div class="card"><h2>How keys are handled</h2><ul class="tight muted">
      <li>Environment variables win: <code>ANTHROPIC_API_KEY</code>, <code>OPENAI_API_KEY</code>, <code>OPENROUTER_API_KEY</code>, <code>DEBUNK_LLM_API_KEY</code>.</li>
      <li>Keys saved here go to <code class="mono">${esc(s.home)}/credentials.json</code> with 0600 permissions and are never sent back to the browser.</li>
      <li>Use <b>ollama</b> (or any local openai-compatible server) to keep everything on your machine.</li>
      <li>Only code snippets that use the vulnerable package are sent, with common secret patterns redacted. You see the exact payload before each request.</li>
    </ul></div>
  </div>`;
  $("#llm-form").addEventListener("submit", async (e) => {
    e.preventDefault(); const fd = new FormData(e.target);
    try {
      const r = await api("/settings/llm", { method: "PUT", body: Object.fromEntries(fd.entries()) });
      refreshLLMPill(r); toast("Saved"); settingsPage();
    } catch (err) { toast(err.message, true); }
  });
}

// ─── Actions (event delegation; CSP forbids inline handlers) ───────────────
Object.assign(actions, {
  "sync-now": async (el) => { try { await api("/sync", { method: "POST", body: {} }); location.hash = "#/sync"; syncPage(); } catch (e) { toast(e.message, true); } },
  "sync-full": async () => { try { await api("/sync", { method: "POST", body: { full: true } }); syncPage(); } catch (e) { toast(e.message, true); } },
  rescan: async (el) => { el.disabled = true; el.innerHTML = `<span class="spinner"></span>`; try { const r = await api(`/projects/${el.dataset.id}/scan`, { method: "POST" }); toast(`${r.open} open findings · ${r.components} components`); } catch (e) { toast(e.message, true); } projectPage(el.dataset.id); },
  "delete-project": async (el) => { if (!confirm("Remove this project from the dashboard? Files on disk are not touched.")) return; await api(`/projects/${el.dataset.id}`, { method: "DELETE" }); location.hash = "#/projects"; },
  ignore: async (el) => { await api(`/findings/${el.dataset.id}`, { method: "PATCH", body: { status: "ignored" } }); projectPage(state.project.id); },
  reopen: async (el) => { await api(`/findings/${el.dataset.id}`, { method: "PATCH", body: { status: "open" } }); projectPage(state.project.id); },
  "open-fix": (el) => openFix(el.dataset.id).catch((e) => { closeModal(); toast(e.message, true); }),
  "gen-fix": (el) => genFix(el.dataset.id, el.dataset.ai === "1", el),
  "apply-fix": async (el) => {
    el.disabled = true;
    try {
      const r = await api(`/fixes/${el.dataset.id}/apply`, { method: "POST" });
      modal(`<h1 style="font-size:20px">Applied ✓</h1><p>Changed ${r.applied.map((x) => `<code>${esc(x)}</code>`).join(", ")}.</p>
        ${r.commands.length ? `<p>Now run:</p><pre class="payload">${esc(r.commands.join("\n"))}</pre>` : ""}
        <p class="muted small">Backup: <span class="mono">${esc(r.backup)}</span>. Rescan the project once your lockfile is updated to close the findings.</p>
        <div class="row"><button class="btn primary" data-act="rescan-close">Rescan now</button></div>`);
    } catch (e) { toast(e.message, true); el.disabled = false; }
  },
  "reject-fix": async (el) => { await api(`/fixes/${el.dataset.id}/reject`, { method: "POST" }); openFix(el.dataset.finding); },
  "rescan-close": async () => { closeModal(); if (state.project) { await api(`/projects/${state.project.id}/scan`, { method: "POST" }); projectPage(state.project.id); } },
  "test-llm": async (el) => { el.disabled = true; el.innerHTML = `<span class="spinner"></span> Testing`; const r = await api("/settings/llm/test", { method: "POST" }); toast(r.ok ? `Connected: ${r.model}` : r.error, !r.ok); el.disabled = false; el.textContent = "Test connection"; },
  "clear-key": async () => { const s = await api("/settings"); await api("/settings/llm", { method: "PUT", body: { ...s.llm, clear_key: true } }); settingsPage(); },
  vpage: (el) => { state.vulnQuery.page += +el.dataset.d; vulns(); },
});

document.addEventListener("click", (e) => {
  if (e.target.closest("[data-close]") || e.target === $("#modal")) return closeModal();
  const act = e.target.closest("[data-act]");
  if (act && actions[act.dataset.act]) { e.preventDefault(); e.stopPropagation(); return actions[act.dataset.act](act); }
  const row = e.target.closest("[data-href]");
  if (row && !e.target.closest("a,button")) location.hash = row.dataset.href;
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

api("/settings").then((s) => refreshLLMPill(s.llm)).catch(() => {});
route();
