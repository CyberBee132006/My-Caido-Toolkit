/* ============================================================================
 * My-Caido toolkit — static site logic.
 * Loads web/data/site-index.json, then fetches the raw .md / .txt files from the
 * repo and renders them IN-APP. No framework, no build step, no dependencies.
 *
 * Key design point: internal doc links (e.g. [SQLi](vulnerabilities/sqli.md))
 * are NOT normal <a href> that navigate away and dump raw markdown. They are
 * intercepted and opened inside the reader via openDoc(). That is what makes
 * cross-links between explainers / payloads actually work.
 * ========================================================================== */

const $  = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* Pretty labels for payload category folders (folder name -> display name). */
const CAT_LABELS = {
  "xss": "XSS", "sqli": "SQL Injection", "nosqli": "NoSQL Injection",
  "command-injection": "Command Injection", "lfi-traversal": "Path Traversal / LFI",
  "ssrf": "SSRF", "ssti": "Template Injection (SSTI)", "xxe": "XXE",
  "open-redirect": "Open Redirect", "crlf": "CRLF / Header Injection",
  "auth-bypass": "Auth Bypass", "jwt": "JWT Attacks", "idor": "IDOR / BOLA",
  "fuzz-wordlists": "Fuzzing Wordlists", "file-upload": "File Upload",
  "deserialization": "Insecure Deserialization", "prototype-pollution": "Prototype Pollution",
  "graphql": "GraphQL", "request-smuggling": "HTTP Request Smuggling",
  "race-condition": "Race Conditions", "ldap-xpath": "LDAP / XPath Injection",
  "cors": "CORS", "oauth": "OAuth / SSO", "cache-poisoning": "Web Cache Poisoning",
  "mass-assignment": "Mass Assignment", "api": "API Testing", "headers": "Header Attacks",
};
const catLabel = (c) => CAT_LABELS[c] || c.replace(/-/g, " ").replace(/\b\w/g, (m) => m.toUpperCase());

/* Resolve a relative markdown link against the directory of the doc it came
 * from, so sibling links ("broken-access-control.md") and parent links
 * ("../payloads/x.txt") both resolve to a correct repo-root path. */
const ROOT_DIRS = /^(vulnerabilities|payloads|caido|web|companion)\//;
function resolvePath(base, url) {
  url = url.replace(/^\.\//, "");
  if (ROOT_DIRS.test(url)) return url;            // already repo-root relative
  const parts = (base + url).split("/");
  const out = [];
  for (const p of parts) {
    if (p === "" || p === ".") continue;
    if (p === "..") out.pop();
    else out.push(p);
  }
  return out.join("/");
}

/* ---------- tiny, dependency-free Markdown renderer ----------
 * Supports fenced code, #/##/### headings, tables, blockquotes, lists, hr,
 * bold, inline code, and links. Everything is HTML-escaped first for safety.
 * baseDir = the folder the doc lives in (e.g. "vulnerabilities/"), used to
 * resolve relative internal links so they open the right file in-app. */
function renderMarkdown(md, baseDir = "") {
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  let html = "", i = 0;

  const inline = (t) => {
    t = escapeHtml(t);
    t = t.replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`);
    t = t.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    t = t.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, txt, url) => {
      // External links open in a new tab.
      if (/^https?:\/\//.test(url)) return `<a href="${url}" target="_blank" rel="noopener">${txt}</a>`;
      // Internal doc links (.md/.txt) open IN-APP, resolved against baseDir.
      if (/\.(md|txt)$/.test(url)) {
        const resolved = resolvePath(baseDir, url);
        return `<a href="#" class="doc-link" data-doc="${resolved}">${txt}</a>`;
      }
      if (url.startsWith("#")) return `<a href="${url}">${txt}</a>`;
      return txt; // drop anything unexpected
    });
    return t;
  };

  while (i < lines.length) {
    let line = lines[i];

    if (/^```/.test(line)) {
      const lang = line.slice(3).trim();
      let code = ""; i++;
      while (i < lines.length && !/^```/.test(lines[i])) { code += lines[i] + "\n"; i++; }
      i++;
      html += `<pre><code data-lang="${escapeHtml(lang)}">${escapeHtml(code.replace(/\n$/, ""))}</code></pre>`;
      continue;
    }
    if (line.includes("|") && i + 1 < lines.length && /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)+\|?\s*$/.test(lines[i + 1])) {
      const parseRow = (r) => r.replace(/^\s*\|/, "").replace(/\|\s*$/, "").split("|").map((c) => c.trim());
      const header = parseRow(line); i += 2;
      let rows = "";
      while (i < lines.length && lines[i].includes("|")) { rows += "<tr>" + parseRow(lines[i]).map((c) => `<td>${inline(c)}</td>`).join("") + "</tr>"; i++; }
      html += `<table><thead><tr>${header.map((h) => `<th>${inline(h)}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table>`;
      continue;
    }
    let m;
    if ((m = line.match(/^(#{1,4})\s+(.*)$/))) { const lvl = m[1].length; html += `<h${lvl}>${inline(m[2])}</h${lvl}>`; i++; continue; }
    if (/^---+$/.test(line.trim()) || /^\*\*\*+$/.test(line.trim())) { html += "<hr>"; i++; continue; }
    if (/^>\s?/.test(line)) {
      let q = "";
      while (i < lines.length && /^>\s?/.test(lines[i])) { q += inline(lines[i].replace(/^>\s?/, "")) + " "; i++; }
      html += `<blockquote>${q.trim()}</blockquote>`;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      let items = "";
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) { items += `<li>${inline(lines[i].replace(/^\s*[-*]\s+/, ""))}</li>`; i++; }
      html += `<ul>${items}</ul>`;
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      let items = "";
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) { items += `<li>${inline(lines[i].replace(/^\s*\d+\.\s+/, ""))}</li>`; i++; }
      html += `<ol>${items}</ol>`;
      continue;
    }
    if (line.trim() === "") { i++; continue; }
    let para = line; i++;
    while (i < lines.length && lines[i].trim() !== "" && !/^(#{1,4}\s|>|```|\s*[-*]\s|\s*\d+\.\s|---)/.test(lines[i]) && !lines[i].includes("|")) {
      para += " " + lines[i]; i++;
    }
    html += `<p>${inline(para)}</p>`;
  }
  return html;
}

/* Dim comment lines in payload text files. */
function renderPayload(text) {
  return text.split("\n").map((l) =>
    l.trimStart().startsWith("#") ? `<span class="cmt">${escapeHtml(l)}</span>` : escapeHtml(l)
  ).join("\n");
}

async function fetchText(path) {
  const res = await fetch(path, { cache: "no-cache" });
  if (!res.ok) throw new Error(`${res.status} ${path}`);
  return res.text();
}

/* "vulnerabilities/idor.md" -> "vulnerabilities/"  (the doc's folder) */
const dirOf = (path) => path.includes("/") ? path.replace(/[^/]*$/, "") : "";

/* ---------- state ---------- */
let INDEX = { vulnerabilities: [], payloads: [], workflows: [] };

/* ---------- tab switching ---------- */
function showTab(view) {
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  $$(".view").forEach((v) => v.classList.remove("active"));
  const el = $(`#view-${view}`);
  if (el) el.classList.add("active");
  window.scrollTo({ top: 0, behavior: "smooth" });
}
$$("#tabs button").forEach((btn) => btn.addEventListener("click", () => showTab(btn.dataset.view)));

/* ---------- in-app document router ----------
 * openDoc(path): load any repo doc into the right reader and switch tabs.
 * This is what makes internal cross-links work instead of navigating away. */
async function openDoc(path) {
  if (path.startsWith("vulnerabilities/")) {
    showTab("vulns");
    const li = $(`#vuln-list li[data-path="${path}"]`);
    if (li) { li.click(); return; }
    // not in the list (e.g. 00-overview) — just render it
    const reader = $("#vuln-reader");
    reader.innerHTML = '<p class="muted">Loading…</p>';
    try { reader.innerHTML = renderMarkdown(await fetchText(path), dirOf(path)); reader.scrollTop = 0; }
    catch (e) { reader.innerHTML = `<p class="muted">Could not load ${path}. ${e.message}</p>`; }
  } else if (path.startsWith("payloads/")) {
    showTab("payloads");
    const pf = $(`#payload-list .pf[data-path="${path}"]`);
    if (pf) pf.click();
  } else {
    // generic doc (README, INSTALL, RESOURCES, companion…) -> resources reader
    showTab("resources");
    const reader = $("#resources-reader");
    reader.innerHTML = '<p class="muted">Loading…</p>';
    try { reader.innerHTML = renderMarkdown(await fetchText(path), dirOf(path)); reader.scrollTop = 0; }
    catch (e) { reader.innerHTML = `<p class="muted">Could not load ${path}. ${e.message}</p>`; }
  }
}

/* Delegated handler: intercept every in-app doc link anywhere in the page. */
document.addEventListener("click", (e) => {
  const a = e.target.closest("a.doc-link");
  if (a) { e.preventDefault(); openDoc(a.dataset.doc); }
});

/* ---------- overview stats ---------- */
function renderStats() {
  const passive = INDEX.workflows.filter((w) => w.kind === "passive").length;
  const active = INDEX.workflows.filter((w) => w.kind === "active").length;
  const payloadCount = INDEX.payloads.reduce((n, p) => n + (p.count || 0), 0);
  const s = [
    [CHK.items.length || "—", "Checklist items"],
    [INDEX.vulnerabilities.length, "Vuln explainers"],
    [payloadCount || INDEX.payloads.length, "Payloads"],
    [passive + active + INDEX.workflows.filter((w) => w.kind === "convert").length, "Workflows"],
  ];
  $("#stats").innerHTML = s.map(([n, l]) => `<div class="stat"><b>${n}</b><span>${l}</span></div>`).join("");
}

/* ---------- vulnerabilities ---------- */
function renderVulnList(filter = "") {
  const f = filter.toLowerCase();
  const items = INDEX.vulnerabilities.filter((v) => (v.title + v.summary).toLowerCase().includes(f));
  $("#vuln-list").innerHTML = items.map((v) =>
    `<li data-path="${v.path}"><b>${escapeHtml(v.title)}</b><span>${escapeHtml((v.summary || "").slice(0, 90))}…</span></li>`
  ).join("") || '<li class="muted">No matches.</li>';
  $$("#vuln-list li[data-path]").forEach((li) => li.addEventListener("click", async () => {
    $$("#vuln-list li").forEach((x) => x.classList.remove("active"));
    li.classList.add("active");
    const reader = $("#vuln-reader");
    reader.innerHTML = '<p class="muted">Loading…</p>';
    try { reader.innerHTML = renderMarkdown(await fetchText(li.dataset.path), dirOf(li.dataset.path)); reader.scrollTop = 0; }
    catch (e) { reader.innerHTML = `<p class="muted">Could not load ${li.dataset.path}. ${e.message}</p>`; }
  }));
}

/* ---------- payloads ---------- */
function renderPayloadList(filter = "") {
  const f = filter.toLowerCase();
  const groups = {};
  INDEX.payloads.filter((p) => (p.category + p.name + (p.description || "")).toLowerCase().includes(f))
    .forEach((p) => { (groups[p.category] ||= []).push(p); });
  let html = "";
  Object.keys(groups).sort((a, b) => catLabel(a).localeCompare(catLabel(b))).forEach((cat) => {
    html += `<div class="pcat">${escapeHtml(catLabel(cat))}</div>`;
    groups[cat].forEach((p) => {
      html += `<div class="pf" data-path="${p.path}" data-type="${p.type}">` +
        `${p.count ? `<span class="cnt">${p.count}</span>` : ""}` +
        `<b>${escapeHtml(p.name)}</b><span class="meta">${escapeHtml((p.description || "").slice(0, 80))}</span></div>`;
    });
  });
  $("#payload-list").innerHTML = html || '<p class="muted">No matches.</p>';
  $$("#payload-list .pf").forEach((pf) => pf.addEventListener("click", async () => {
    $$("#payload-list .pf").forEach((x) => x.classList.remove("active"));
    pf.classList.add("active");
    const reader = $("#payload-reader");
    reader.innerHTML = '<p class="muted">Loading…</p>';
    try {
      const text = await fetchText(pf.dataset.path);
      if (pf.dataset.type === "md") { reader.innerHTML = renderMarkdown(text, dirOf(pf.dataset.path)); }
      else {
        reader.innerHTML =
          `<div class="pv-head"><h3>${escapeHtml(pf.dataset.path)}</h3>` +
          `<button class="copy-btn">Copy all</button></div>` +
          `<pre class="payload">${renderPayload(text)}</pre>`;
        $(".copy-btn", reader).addEventListener("click", (e) => {
          navigator.clipboard.writeText(text).then(() => { e.target.textContent = "Copied ✓"; setTimeout(() => e.target.textContent = "Copy all", 1500); });
        });
      }
      reader.scrollTop = 0;
    } catch (e) { reader.innerHTML = `<p class="muted">Could not load ${pf.dataset.path}. ${e.message}</p>`; }
  }));
}

/* ---------- workflows ---------- */
const WF_KINDS = {
  passive: {
    label: "Passive scans",
    dot: "🟢",
    tag: "AUTO",
    how: "You do nothing — these run on every in-scope response as you browse and raise a Finding when they spot something. Build once: <code>On Intercept Response → In Scope → Javascript(this) → Passive End</code>.",
  },
  active: {
    label: "Active scans",
    dot: "🔴",
    tag: "RIGHT-CLICK",
    how: "You trigger these: right-click a request in History/Replay → <b>Run workflow</b> → pick one. They send extra probe requests to PROVE a bug. Build: <code>Active Start → Javascript(this) → Active End</code>. ⚠ Authorised targets only.",
  },
  convert: {
    label: "Convert helpers",
    dot: "🔵",
    tag: "TRANSFORM",
    how: "Use these inside Match &amp; Replace or a Convert node to transform a value (encode, decode, obfuscate) on the fly.",
  },
};

function renderWorkflows() {
  const q = ($("#wf-search") && $("#wf-search").value || "").trim().toLowerCase();
  let html = "";
  for (const kind of ["passive", "active", "convert"]) {
    let wf = INDEX.workflows.filter((w) => w.kind === kind);
    if (q) wf = wf.filter((w) => (w.title + " " + (w.summary || "")).toLowerCase().includes(q));
    if (!wf.length) continue;
    const k = WF_KINDS[kind];
    html +=
      `<div class="wf-group ${kind}">` +
        `<div class="wf-head"><span class="wf-dot">${k.dot}</span>` +
          `<h3>${k.label} <span class="wf-count">${wf.length}</span></h3>` +
          `<span class="wf-run ${kind}">${k.tag}</span></div>` +
        `<p class="wf-how">${k.how}</p>` +
        `<div class="wf-grid">` +
          wf.map((w) =>
            `<div class="wf ${kind}" data-wf="${escapeHtml(w.path)}" data-title="${escapeHtml(w.title)}">` +
              `<div class="wf-main">` +
                `<div class="wf-title"><span class="badge ${kind}">${kind}</span> <b>${escapeHtml(w.title)}</b></div>` +
                (w.summary ? `<div class="wf-sum">${escapeHtml(w.summary)}</div>` : "") +
                `<div class="path" title="Click to view code">${escapeHtml(w.path)}</div>` +
              `</div>` +
              `<div class="wf-actions">` +
                `<button class="wf-view" type="button">&lt;/&gt; View code</button>` +
                `<a class="wf-raw" href="${escapeHtml(w.path)}" target="_blank" rel="noopener">Open raw &#8599;</a>` +
              `</div>` +
            `</div>`).join("") +
        `</div>` +
      `</div>`;
  }
  if (!html) html = `<p class="muted">No workflow matches “${escapeHtml(q)}”.</p>`;
  html += `<p class="muted" style="margin-top:10px">Install: open each file and paste its <code>run()</code> into a Caido ` +
    `workflow Javascript node. Full steps in the <a href="#" class="doc-link" data-doc="GUIDE.md">step-by-step guide</a> ` +
    `and <a href="#" class="doc-link" data-doc="INSTALL.md">INSTALL.md</a>.</p>`;
  $("#workflow-list").innerHTML = html;
}

/* ---------- workflow source-code viewer ----------
 * The Workflows tab lists each scan, but the whole point is to READ and copy the
 * .js. openWorkflowCode() fetches the exact file the site serves and shows it
 * line-numbered in a modal, with Copy + a Raw link. Comment lines are dimmed for
 * readability. Everything is HTML-escaped — the code is DISPLAYED, never run. */
function renderCodeLines(text) {
  return text.replace(/\r\n/g, "\n").split("\n").map((line) => {
    const trimmed = line.trimStart();
    const isCmt = trimmed.startsWith("//") || trimmed.startsWith("*") ||
                  trimmed.startsWith("/*") || trimmed.startsWith("*/");
    return `<span class="row${isCmt ? " cmt" : ""}"><span class="n"></span>` +
           `<span class="t">${escapeHtml(line) || " "}</span></span>`;
  }).join("\n");
}

let CODE_LAST_FOCUS = null;
async function openWorkflowCode(path, title) {
  const modal = $("#code-modal");
  if (!modal) return;
  CODE_LAST_FOCUS = document.activeElement;
  $("#code-modal-title").textContent = title || path.split("/").pop();
  $("#code-modal-path").textContent = path;
  $("#code-raw").setAttribute("href", path);
  const body = $("#code-modal-body");
  body.innerHTML = '<p class="muted" style="padding:20px">Loading\u2026</p>';
  modal.classList.add("open");
  modal.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
  $("#code-close").focus();

  let text = "";
  try { text = await fetchText(path); }
  catch (e) {
    body.innerHTML = `<p class="muted" style="padding:20px">Could not load <code>${escapeHtml(path)}</code>. ${escapeHtml(e.message)}<br>Serve the site over http:// (not file://).</p>`;
    return;
  }
  body.innerHTML = `<pre class="codeview"><code>${renderCodeLines(text)}</code></pre>`;
  body.scrollTop = 0;

  const copyBtn = $("#code-copy");
  copyBtn.textContent = "Copy";
  copyBtn.onclick = () => navigator.clipboard.writeText(text)
    .then(() => { copyBtn.textContent = "Copied \u2713"; setTimeout(() => (copyBtn.textContent = "Copy"), 1500); })
    .catch(() => { copyBtn.textContent = "Copy failed"; });
}
function closeWorkflowCode() {
  const modal = $("#code-modal");
  if (!modal || !modal.classList.contains("open")) return;
  modal.classList.remove("open");
  modal.setAttribute("aria-hidden", "true");
  document.body.style.overflow = "";
  if (CODE_LAST_FOCUS && CODE_LAST_FOCUS.focus) CODE_LAST_FOCUS.focus();
}
/* Wire the modal's close affordances once (modal markup is in index.html). */
(function wireCodeModal() {
  const modal = $("#code-modal");
  if (!modal) return;
  $("#code-close").addEventListener("click", closeWorkflowCode);
  modal.querySelector(".code-modal-backdrop").addEventListener("click", closeWorkflowCode);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeWorkflowCode(); });
})();
/* Delegated: the "View code" button, the card, or the path opens the viewer.
 * (Added once at document level, so it survives every renderWorkflows() redraw.) */
document.addEventListener("click", (e) => {
  const card = e.target.closest(".wf[data-wf]");
  if (!card) return;
  if (e.target.closest("a")) return;           // let "Open raw" link work normally
  e.preventDefault();
  openWorkflowCode(card.dataset.wf, card.dataset.title);
});

/* ---------- checklist ----------
 * Loads web/data/checklist.json (282 checks harvested from "My Cyber Checklist")
 * plus web/data/checklist-extra.json (extra brainstormed checks). Renders by
 * area → phase, with severity + standard tags, filters, and tick-progress that
 * persists in localStorage. */
let CHK = { domains: [], items: [] };
const CHK_KEY = "mycaido-checklist-done";

const loadDone = () => { try { return new Set(JSON.parse(localStorage.getItem(CHK_KEY) || "[]")); } catch { return new Set(); } };
const saveDone = (set) => { try { localStorage.setItem(CHK_KEY, JSON.stringify([...set])); } catch {} };
let CHK_DONE = loadDone();

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
function refTags(refs) {
  if (!refs) return [];
  const t = [];
  for (const k of ["owasp", "wstg", "cwe", "attack", "vrt"]) if (refs[k]) t.push(refs[k]);
  return t;
}

function renderChecklist() {
  const q = ($("#chk-search").value || "").toLowerCase();
  const dom = $("#chk-domain").value;
  const sev = $("#chk-sev").value;
  const st = $("#chk-status").value;
  const domMeta = Object.fromEntries(CHK.domains.map((d) => [d.id, d]));

  // filter
  let items = CHK.items.filter((it) => {
    if (dom && it.domain !== dom) return false;
    if (sev && it.sev !== sev) return false;
    const done = CHK_DONE.has(it.id);
    if (st === "open" && done) return false;
    if (st === "done" && !done) return false;
    if (q) {
      const hay = (it.title + " " + refTags(it.refs).join(" ")).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  // progress (over the current filter)
  const done = items.filter((it) => CHK_DONE.has(it.id)).length;
  $("#chk-progress").innerHTML = `<b>${done}</b> / ${items.length} done · ${CHK_DONE.size} total ticked`;

  // group by domain (in domain order), then by phase (in each domain's phase order)
  const domOrder = CHK.domains.map((d) => d.id);
  const byDom = {};
  items.forEach((it) => { (byDom[it.domain] ||= []).push(it); });

  let html = "";
  for (const dId of domOrder) {
    const list = byDom[dId];
    if (!list || !list.length) continue;
    const d = domMeta[dId] || { title: dId, icon: "•", phases: [], standards: [] };
    const phaseOrder = (d.phases || []).map((p) => p.id);
    const phaseTitle = Object.fromEntries((d.phases || []).map((p) => [p.id, p.title]));

    html += `<div class="chk-domain"><div class="chk-dhead" data-dom="${dId}">` +
      `<span class="ic">${d.icon || "•"}</span><h3>${escapeHtml(d.title)}</h3>` +
      `<span class="dcount">${list.length}</span></div>`;
    if (d.standards && d.standards.length) html += `<div class="chk-std"><b>Standards:</b> ${escapeHtml(d.standards.join(" · "))}</div>`;

    // order phases
    const byPhase = {};
    list.forEach((it) => { (byPhase[it.phase] ||= []).push(it); });
    const seen = new Set();
    const phases = [...phaseOrder.filter((p) => byPhase[p]), ...Object.keys(byPhase).filter((p) => !phaseOrder.includes(p))];
    for (const ph of phases) {
      if (seen.has(ph)) continue; seen.add(ph);
      const rows = byPhase[ph].sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev]);
      html += `<div class="chk-phase">${escapeHtml(phaseTitle[ph] || ph)}</div>`;
      for (const it of rows) {
        const isDone = CHK_DONE.has(it.id);
        const tags = refTags(it.refs).map((t) => `<span class="tag ref">${escapeHtml(t)}</span>`).join("");
        html += `<label class="chk-item${isDone ? " done" : ""}" data-id="${it.id}">` +
          `<input type="checkbox" ${isDone ? "checked" : ""}/>` +
          `<span class="sev ${it.sev}">${it.sev}</span>` +
          `<span class="body"><span class="ttl">${escapeHtml(it.title)}</span>` +
          `${tags ? `<span class="chk-tags">${tags}</span>` : ""}</span></label>`;
      }
    }
    html += `</div>`;
  }
  $("#chk-list").innerHTML = html || '<p class="muted">No checks match your filters.</p>';

  // wire checkboxes
  $$("#chk-list .chk-item").forEach((row) => {
    const cb = $("input", row);
    cb.addEventListener("change", () => {
      const id = row.dataset.id;
      if (cb.checked) CHK_DONE.add(id); else CHK_DONE.delete(id);
      saveDone(CHK_DONE);
      row.classList.toggle("done", cb.checked);
      // update progress counter without a full re-render
      renderChecklistProgressOnly();
    });
  });
  // collapse/expand a domain by clicking its header
  $$("#chk-list .chk-dhead").forEach((h) => h.addEventListener("click", () => {
    const dom = h.parentElement;
    [...dom.children].forEach((c) => { if (!c.classList.contains("chk-dhead")) c.style.display = c.style.display === "none" ? "" : "none"; });
  }));
}
function renderChecklistProgressOnly() {
  const visible = $$("#chk-list .chk-item");
  const done = visible.filter((r) => CHK_DONE.has(r.dataset.id)).length;
  $("#chk-progress").innerHTML = `<b>${done}</b> / ${visible.length} done · ${CHK_DONE.size} total ticked`;
}

/* ================= Labs ================= */
let LABS = [];
function renderLabs(filter = "") {
  const host = $("#labs-list");
  if (!host) return;
  const f = filter.trim().toLowerCase();
  const rows = LABS.filter((l) => !f || l.class.toLowerCase().includes(f) || (l.tool || "").toLowerCase().includes(f));
  host.innerHTML = rows.map((l) => `
    <div class="lab-card">
      <div class="lab-head"><h3>${escapeHtml(l.class)}</h3>
        <span class="lab-tool">🧰 ${escapeHtml(l.tool || "")}</span></div>
      <div class="lab-links">
        ${(l.links || []).map((k) => `<a href="${escapeHtml(k.url)}" target="_blank" rel="noopener">${escapeHtml(k.name)} ↗</a>`).join("")}
      </div>
    </div>`).join("") || '<p class="muted">No labs match.</p>';
}

/* ================= Dashboard + findings log ================= */
const FKEY = "mycaido.findings";
const loadFindings = () => { try { return JSON.parse(localStorage.getItem(FKEY) || "[]"); } catch (e) { return []; } };
const saveFindings = (a) => localStorage.setItem(FKEY, JSON.stringify(a));
const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];
const SEV_COLOR = { Critical: "#b00020", High: "#d9480f", Medium: "#b08900", Low: "#2b8a3e", Info: "#5f6b7a" };

function renderDashboard() {
  // top stat tiles (toolkit size + your progress)
  const ds = $("#dash-stats");
  if (ds && INDEX) {
    const checks = (CHK.items || []).length;
    const done = CHK_DONE ? CHK_DONE.size : 0;
    const finds = loadFindings();
    ds.innerHTML = [
      ["Workflows", (INDEX.workflows || []).length],
      ["Explainers", (INDEX.vulnerabilities || []).length],
      ["Payload sets", (INDEX.payloads || []).length],
      ["Checklist ticked", `${done} / ${checks}`],
      ["Your findings", finds.length],
    ].map(([k, v]) => `<div class="dash-tile"><div class="dash-num">${escapeHtml(String(v))}</div><div class="dash-lab">${escapeHtml(k)}</div></div>`).join("");
  }
  // checklist progress by area (from ticked set)
  const dp = $("#dash-progress");
  if (dp && CHK.domains) {
    dp.innerHTML = CHK.domains.map((d) => {
      const items = (CHK.items || []).filter((i) => i.domain === d.id);
      const done = items.filter((i) => CHK_DONE && CHK_DONE.has(i.id)).length;
      const pct = items.length ? Math.round((done / items.length) * 100) : 0;
      return `<div class="bar-row"><span class="bar-lab">${escapeHtml((d.icon || "") + " " + d.title)}</span>
        <span class="bar-track"><span class="bar-fill" style="width:${pct}%"></span></span>
        <span class="bar-val">${done}/${items.length}</span></div>`;
    }).join("");
  }
  renderFindings();
}
function renderFindings() {
  const finds = loadFindings();
  const sum = $("#find-summary");
  if (sum) {
    const bySev = SEV_ORDER.map((s) => [s, finds.filter((f) => f.sev === s).length]);
    const max = Math.max(1, ...bySev.map((x) => x[1]));
    sum.innerHTML = `<div class="sev-bars">` + bySev.map(([s, n]) =>
      `<div class="sev-bar"><span class="sev-cnt">${n}</span>
        <span class="sev-col" style="height:${Math.round((n / max) * 70) + 4}px;background:${SEV_COLOR[s]}"></span>
        <span class="sev-lab">${s}</span></div>`).join("") + `</div>`;
  }
  const tbl = $("#find-table");
  if (tbl) {
    if (!finds.length) { tbl.innerHTML = '<p class="muted">No findings logged yet. Add one above as you confirm bugs.</p>'; return; }
    tbl.innerHTML = `<table class="find-tbl"><thead><tr><th>Severity</th><th>Class</th><th>Title</th><th>Target</th><th></th></tr></thead><tbody>` +
      finds.map((f, i) => `<tr>
        <td><span class="sev-pill" style="background:${SEV_COLOR[f.sev] || "#555"}">${escapeHtml(f.sev)}</span></td>
        <td>${escapeHtml(f.cls)}</td><td>${escapeHtml(f.title)}</td>
        <td class="muted">${escapeHtml(f.target || "")}</td>
        <td><button class="find-del" data-i="${i}" title="delete">✕</button></td></tr>`).join("") +
      `</tbody></table>`;
    tbl.querySelectorAll(".find-del").forEach((b) => b.addEventListener("click", () => {
      const a = loadFindings(); a.splice(+b.dataset.i, 1); saveFindings(a); renderDashboard();
    }));
  }
}

/* ---------- boot ---------- */
(async function init() {
  try {
    INDEX = JSON.parse(await fetchText("web/data/site-index.json"));
  } catch (e) {
    $("#stats").innerHTML = `<p class="muted">Run <code>python3 web/build_index.py</code> and serve from the repo root (not file://). (${e.message})</p>`;
    return;
  }
  // --- checklist: base set + extra brainstormed set (merged) ---
  try {
    const base = JSON.parse(await fetchText("web/data/checklist.json"));
    CHK.domains = base.domains || [];
    CHK.items = base.items || [];
    try {
      const extra = JSON.parse(await fetchText("web/data/checklist-extra.json"));
      // merge extra domains not already present, then extra items
      const have = new Set(CHK.domains.map((d) => d.id));
      (extra.domains || []).forEach((d) => { if (!have.has(d.id)) CHK.domains.push(d); });
      CHK.items = CHK.items.concat(extra.items || []);
    } catch (e) { /* extra file optional */ }
    // populate domain filter
    $("#chk-domain").innerHTML = '<option value="">All areas</option>' +
      CHK.domains.map((d) => `<option value="${d.id}">${escapeHtml((d.icon || "") + " " + d.title)} (${CHK.items.filter((i) => i.domain === d.id).length})</option>`).join("");
    renderChecklist();
    ["chk-search", "chk-domain", "chk-sev", "chk-status"].forEach((id) =>
      $("#" + id).addEventListener("input", renderChecklist));
  } catch (e) {
    $("#chk-list").innerHTML = `<p class="muted">Could not load the checklist. ${e.message}</p>`;
  }

  renderStats();
  renderVulnList();
  renderPayloadList();
  renderWorkflows();
  if ($("#wf-search")) $("#wf-search").addEventListener("input", renderWorkflows);

  try { $("#overview-reader").innerHTML = renderMarkdown(await fetchText("vulnerabilities/00-overview.md"), "vulnerabilities/"); } catch (e) {}
  try { $("#resources-reader").innerHTML = renderMarkdown(await fetchText("RESOURCES.md"), ""); } catch (e) { $("#resources-reader").innerHTML = '<p class="muted">See RESOURCES.md in the repo.</p>'; }
  try { $("#guide-reader").innerHTML = renderMarkdown(await fetchText("GUIDE.md"), ""); } catch (e) { $("#guide-reader").innerHTML = '<p class="muted">See GUIDE.md in the repo.</p>'; }
  try { $("#tools-reader").innerHTML = renderMarkdown(await fetchText("TOOLS.md"), ""); } catch (e) { $("#tools-reader").innerHTML = '<p class="muted">See TOOLS.md and the tools/ directory in the repo.</p>'; }

  // Labs
  try {
    LABS = (JSON.parse(await fetchText("web/data/labs.json")).labs) || [];
    renderLabs();
    if ($("#labs-search")) $("#labs-search").addEventListener("input", (e) => renderLabs(e.target.value));
  } catch (e) { if ($("#labs-list")) $("#labs-list").innerHTML = '<p class="muted">Could not load labs.json.</p>'; }

  // Dashboard + findings log
  renderDashboard();
  const ff = $("#find-form");
  if (ff) ff.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData(ff);
    const a = loadFindings();
    a.unshift({ title: (fd.get("title") || "").toString().slice(0, 200),
                target: (fd.get("target") || "").toString().slice(0, 300),
                cls: fd.get("cls"), sev: fd.get("sev"), ts: Date.now() });
    saveFindings(a); ff.reset(); renderDashboard();
  });
  try { $("#coverage-reader").innerHTML = renderMarkdown(await fetchText("COVERAGE.md"), ""); } catch (e) { $("#coverage-reader").innerHTML = '<p class="muted">See COVERAGE.md in the repo.</p>'; }

  $("#vuln-search").addEventListener("input", (e) => renderVulnList(e.target.value));
  $("#payload-search").addEventListener("input", (e) => renderPayloadList(e.target.value));

  // Overview cards jump to their tab.
  $$(".card.clickable").forEach((c) => c.addEventListener("click", () => showTab(c.dataset.go)));
})();
