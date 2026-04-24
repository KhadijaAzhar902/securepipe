// SecurePipe console. The DOM is built with h() only (no HTML strings, no inline styles), so
// repository content echoed by findings can only ever be rendered as text under the strict CSP.
const SVG_NS = "http://www.w3.org/2000/svg";
const SVG_TAGS = ["svg", "rect", "path", "text", "g", "title", "line", "circle"];
const SEV = ["critical", "high", "medium", "low", "info"];
const COLORS = { critical: "#ff5d73", high: "#ff9f43", medium: "#f6c945", low: "#5eb6ff", info: "#8a99ad", good: "#3ddc97", accent: "#2dd4bf" };
const $ = (s) => document.querySelector(s);
const state = { view: "scan", scan: null, scanId: sessionStorage.getItem("sp_scan") || "", key: sessionStorage.getItem("sp_key") || "", seq: 0, filters: { severity: "", scanner: "", q: "", waived: false }, open: new Set() };

function h(tag, props = {}, ...kids) {
  const el = SVG_TAGS.includes(tag) ? document.createElementNS(SVG_NS, tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.setAttribute("class", v);
    else if (k === "text") el.textContent = v;
    else if (k === "style") Object.assign(el.style, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : String(kid));
  return el;
}
const pill = (text, cls) => h("span", { class: `pill ${cls}`, text });
const card = (title, ...kids) => h("div", { class: "card" }, title && h("h3", { text: title }), ...kids);
const empty = (t, b) => h("div", { class: "empty" }, h("h2", { text: t }), h("p", { text: b }));
const stamp = (iso) => (iso ? new Date(iso).toLocaleString() : "—");

async function api(path, opts = {}, raw = false) {
  const headers = { ...(state.key ? { "X-API-Key": state.key } : {}), ...(opts.headers || {}) };
  const res = await fetch(path, { ...opts, headers });
  if (!res.ok) {
    let msg = res.statusText;
    try { const b = await res.json(); msg = typeof b.detail === "string" ? b.detail : msg; } catch { /* keep status text */ }
    const err = new Error(res.status === 401 ? "API key required or invalid — enter it in the sidebar" : msg);
    err.status = res.status; throw err;
  }
  if (raw) return res;
  return res.status === 204 ? null : res.json();
}

let toastTimer;
function toast(msg, err = false) {
  const t = $("#toast"); t.textContent = msg; t.className = err ? "toast err" : "toast"; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.hidden = true), 5000);
}

/* ---------- charts ---------- */
function gauge(score, grade) {
  const cx = 110, cy = 105, r = 84, a = (v) => Math.PI * (1 - v / 100);
  const pt = (v) => [cx + r * Math.cos(a(v)), cy - r * Math.sin(a(v))];
  const arc = (from, to) => { const [x1, y1] = pt(from), [x2, y2] = pt(to); return `M${x1.toFixed(1)} ${y1.toFixed(1)} A${r} ${r} 0 0 1 ${x2.toFixed(1)} ${y2.toFixed(1)}`; };
  const colour = score >= 90 ? COLORS.good : score >= 65 ? COLORS.medium : score >= 50 ? COLORS.high : COLORS.critical;
  return h("svg", { class: "chart", viewBox: "0 0 220 130", role: "img", "aria-label": `Risk score ${score} of 100, grade ${grade}`, "data-testid": "gauge" },
    h("path", { d: arc(0, 100), fill: "none", stroke: "#223041", "stroke-width": 14, "stroke-linecap": "round" }),
    score > 0 && h("path", { d: arc(0, Math.max(score, 1)), fill: "none", stroke: colour, "stroke-width": 14, "stroke-linecap": "round" }),
    h("text", { x: cx, y: cy - 8, "text-anchor": "middle", style: { fontSize: "40px", fontWeight: "800", fill: "#e6edf5" }, text: String(score), "data-testid": "risk-score" }),
    h("text", { x: cx, y: cy + 14, "text-anchor": "middle", style: { fontSize: "13px" }, text: `grade ${grade}`, "data-testid": "risk-grade" }));
}
function sevBars(counts) {
  const top = Math.max(...SEV.map((s) => counts[s] || 0), 1), W = 420, rowH = 30;
  const g = h("g");
  SEV.forEach((s, i) => {
    const n = counts[s] || 0, w = Math.max((n / top) * (W - 120), n ? 3 : 0), y = i * rowH + 4;
    g.append(h("text", { x: 0, y: y + 14, text: s }), h("rect", { x: 70, y, width: W - 120, height: 18, rx: 4, fill: "#18212d" }),
      h("rect", { x: 70, y, width: w, height: 18, rx: 4, fill: COLORS[s] }, h("title", { text: `${n} ${s}` })),
      h("text", { x: W - 40, y: y + 14, text: String(n) }));
  });
  return h("svg", { class: "chart", viewBox: `0 0 ${W} ${SEV.length * rowH + 4}`, role: "img", "aria-label": "Findings by severity", "data-testid": "sev-chart" }, g);
}
function trend(rows) {
  const pts = [...rows].reverse(), W = 1000, H = 130, pad = 30;
  if (pts.length < 2) return h("div", { class: "muted small", text: "Run at least two scans to see the score trend." });
  const x = (i) => pad + (i * (W - pad - 8)) / (pts.length - 1), y = (s) => 8 + (1 - s / 100) * (H - 16);
  const d = pts.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.score).toFixed(1)}`).join(" ");
  return h("svg", { class: "chart", viewBox: `0 0 ${W} ${H + 6}`, role: "img", "aria-label": "Risk score over time", "data-testid": "trend-chart" },
    [0, 50, 100].map((v) => h("text", { x: 0, y: y(v) + 4, text: String(v) })),
    h("path", { d, fill: "none", stroke: COLORS.accent, "stroke-width": 2 }),
    pts.map((p, i) => h("circle", { cx: x(i), cy: y(p.score), r: 3.5, fill: p.passed ? COLORS.good : COLORS.critical }, h("title", { text: `${p.target}: ${p.score} (${stamp(p.created_at)})` }))));
}

/* ---------- navigation ---------- */
const VIEWS = [["scan", "New scan"], ["overview", "Overview"], ["findings", "Findings"], ["sbom", "SBOM"], ["compare", "Compare"], ["policy", "Policy"], ["history", "History"]];
function buildNav() {
  const nav = $("#nav"); nav.replaceChildren();
  for (const [id, label] of VIEWS) nav.append(h("button", { class: id === state.view ? "active" : "", "data-testid": `nav-${id}`, text: label, onclick: () => go(id) }));
}
async function go(view) {
  state.view = view; buildNav();
  $("#title").textContent = VIEWS.find((v) => v[0] === view)[1];
  $("#top-actions").replaceChildren();
  const seq = ++state.seq;
  $("#view").replaceChildren(h("div", { class: "empty muted", text: "Loading…" }));
  try {
    const node = await RENDER[view](seq);
    if (seq === state.seq && node) $("#view").replaceChildren(node);
  } catch (e) {
    if (seq === state.seq) $("#view").replaceChildren(empty("Something went wrong", e.message));
  }
}
function setScanState() { $("#scan-state").textContent = state.scan ? `${state.scan.target} · score ${state.scan.score} (${state.scan.grade})` : "No scan selected"; }
async function ensureScan() {
  if (state.scan || !state.scanId) return state.scan;
  try { state.scan = await api(`/api/scans/${encodeURIComponent(state.scanId)}`); } catch { state.scanId = ""; sessionStorage.removeItem("sp_scan"); }
  setScanState(); return state.scan;
}
function selectScan(rep) { state.scan = rep; state.scanId = rep.id; sessionStorage.setItem("sp_scan", rep.id); state.open.clear(); setScanState(); }

async function download(path, filename) {
  try {
    const res = await api(path, {}, true), blob = await res.blob(), url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: filename }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000); toast(`Downloaded ${filename}`);
  } catch (e) { toast(e.message, true); }
}
function exportButtons() {
  const id = state.scan.id, box = $("#top-actions"); box.replaceChildren();
  for (const [fmt, path, label] of [["json", `report.json`, "JSON"], ["html", `report.html`, "HTML"], ["sarif", `report.sarif`, "SARIF"], ["sbom", `sbom`, "SBOM"]])
    box.append(h("button", { class: "btn sm", "data-testid": `download-${fmt}`, text: label, onclick: () => download(`/api/scans/${id}/${path}`, fmt === "sbom" ? `sbom-${id}.cdx.json` : `securepipe-${id}.${fmt}`) }));
}

/* ---------- views ---------- */
let policyDraft = null;
async function defaultPolicy() {
  if (policyDraft === null) policyDraft = (await api("/api/policy/default")).policy;
  return policyDraft;
}
const RENDER = {
  async scan() {
    const file = h("input", { type: "file", accept: ".zip", "data-testid": "upload-file" });
    const base = h("select", { "data-testid": "baseline-select" }, h("option", { value: "", text: "No baseline" }));
    try { for (const s of await api("/api/scans?limit=30")) base.append(h("option", { value: s.id, text: `${s.target} · ${s.score} · ${stamp(s.created_at)}` })); } catch { /* history optional */ }
    const policy = h("textarea", { "data-testid": "upload-policy", spellcheck: "false", placeholder: "Optional policy YAML (leave empty for defaults)", value: await defaultPolicy() });
    const btn = h("button", { class: "btn primary", "data-testid": "run-scan", text: "Run audit" });
    btn.addEventListener("click", async () => {
      if (!file.files[0]) return toast("Choose a .zip of your repository first", true);
      const fd = new FormData(); fd.append("file", file.files[0]); fd.append("policy", policy.value); if (base.value) fd.append("baseline_id", base.value);
      btn.disabled = true; btn.textContent = "Scanning…";
      try { const rep = await api("/api/scans", { method: "POST", body: fd }); selectScan(rep); toast(`Scan complete: score ${rep.score} (${rep.grade}) — gate ${rep.gate.passed ? "passed" : "failed"}`); await go("overview"); }
      catch (e) { toast(e.message, true); btn.disabled = false; btn.textContent = "Run audit"; }
    });
    return h("div", { class: "grid g2" },
      card("Repository archive", h("div", { class: "drop" }, h("p", { text: "Zip your repository (include .git to scan history for secrets)." }), file), h("p", { class: "muted small", text: "Archives are extracted into a throw-away directory with zip-slip, symlink and size protections, then deleted." }), h("label", { class: "small muted", text: "Compare against baseline" }), base, h("div", { class: "row" }, btn)),
      card("Policy (YAML)", policy));
  },
  async overview() {
    const rep = await ensureScan();
    if (!rep) return empty("No scan selected", "Run a new scan or open one from History.");
    exportButtons();
    const c = rep.counts, g = rep.gate;
    const stats = h("div", { class: "grid g4" }, ...SEV.map((s) => h("div", { class: `card stat ${s}` }, h("b", { text: String(c[s] || 0), "data-testid": `sev-count-${s}` }), h("span", { text: s }))));
    const gate = card("Quality gate", h("div", { class: "row" }, h("span", { class: `pill ${g.passed ? "pass" : "fail"}`, text: g.passed ? "PASSED" : "FAILED", "data-testid": "gate-status" }), h("span", { class: "muted small", text: `fail on ${g.threshold} or above` })),
      g.reasons.length ? h("ul", { "data-testid": "gate-reasons" }, g.reasons.map((r) => h("li", { text: r }))) : h("p", { class: "muted small", text: "No gate violations." }));
    const scanners = card("Scanners", h("table", { "data-testid": "scanner-table" }, h("tr", {}, ["Scanner", "Files", "Findings", "Time", "Status"].map((t) => h("th", { text: t }))),
      rep.scanners.map((s) => h("tr", {}, h("td", { text: s.name }), h("td", { text: String(s.files_examined) }), h("td", { text: String(s.findings) }), h("td", { text: `${s.duration_s}s` }), h("td", { class: s.error ? "bad" : "ok", text: s.error || "ok" })))));
    const recs = card("Top remediation priorities", rep.recommendations.length ? h("table", { "data-testid": "recs-table" }, h("tr", {}, ["#", "Action", "Detail", "Score gain"].map((t) => h("th", { text: t }))),
      rep.recommendations.slice(0, 6).map((r) => h("tr", {}, h("td", { text: String(r.priority) }), h("td", { text: r.title }), h("td", { class: "muted", text: r.detail }), h("td", { text: `+${r.impact}` })))) : h("p", { class: "muted", text: "Nothing to fix. 🎉" }));
    const reg = rep.regression && card("Regression vs baseline", h("p", { "data-testid": "regression-summary", text: `${rep.regression.new.length} new · ${rep.regression.fixed.length} fixed · ${rep.regression.worsened.length} worsened · ${rep.regression.unchanged} unchanged · score ${rep.regression.score_delta >= 0 ? "+" : ""}${rep.regression.score_delta}` }));
    const notes = rep.notes.length > 0 && card("Notes", h("ul", {}, rep.notes.map((n) => h("li", { class: "muted", text: n }))));
    return h("div", { class: "grid" }, h("div", { class: "grid g2" }, card("Risk score", gauge(rep.score, rep.grade), h("div", { class: "muted small", text: `${rep.target} · ${stamp(rep.created_at)} · ${rep.duration_s}s` })), card("Findings by severity", sevBars(c), h("div", { class: "muted small", text: `${c.waived || 0} waived` }))), stats, h("div", { class: "grid g2" }, gate, reg || scanners), reg && scanners, recs, notes);
  },
  async findings() {
    const rep = await ensureScan();
    if (!rep) return empty("No scan selected", "Run a new scan or open one from History.");
    exportButtons();
    const f = state.filters, wrap = h("div"), body = h("div");
    const sev = h("select", { "data-testid": "filter-severity" }, h("option", { value: "", text: "All severities" }), SEV.map((s) => h("option", { value: s, text: s })));
    const scn = h("select", { "data-testid": "filter-scanner" }, h("option", { value: "", text: "All scanners" }), rep.scanners.map((s) => h("option", { value: s.name, text: s.name })));
    const q = h("input", { type: "search", placeholder: "Search rule, title, file…", "data-testid": "filter-search" });
    const wv = h("label", { class: "row small" }, h("input", { type: "checkbox", "data-testid": "filter-waived", style: { width: "auto" } }), "show waived");
    sev.value = f.severity; scn.value = f.scanner; q.value = f.q; wv.querySelector("input").checked = f.waived;
    const draw = () => {
      const needle = f.q.toLowerCase();
      const rows = rep.findings.filter((x) => (f.waived || !x.waived) && (!f.severity || x.severity === f.severity) && (!f.scanner || x.scanner === f.scanner) && (!needle || `${x.rule_id} ${x.title} ${x.file}`.toLowerCase().includes(needle)));
      body.replaceChildren(rows.length ? h("table", { "data-testid": "findings-table" }, h("tr", {}, ["Severity", "Rule", "Finding", "Location"].map((t) => h("th", { text: t }))), rows.map(row))
        : empty("No findings match", "Adjust the filters, or this scan is clean."), h("div", { class: "muted small", "data-testid": "findings-count", text: `${rows.length} of ${rep.findings.length} findings` }));
    };
    const row = (x) => {
      const frag = [h("tr", { class: "clickable", "data-testid": "finding-row", tabindex: 0, onclick: () => { state.open.has(x.fingerprint) ? state.open.delete(x.fingerprint) : state.open.add(x.fingerprint); draw(); } },
        h("td", {}, pill(x.severity, x.severity), x.waived && pill("waived", "waived")), h("td", { class: "mono", text: x.rule_id }), h("td", { text: x.title }), h("td", { class: "mono", text: x.line ? `${x.file}:${x.line}` : x.file }))];
      if (state.open.has(x.fingerprint)) {
        const dl = h("dl", { "data-testid": "finding-detail" });
        for (const [k, v] of [["Scanner", x.scanner], ["Description", x.description], ["Remediation", x.remediation], ["CWE", x.cwe], ["CVSS", x.cvss], ["Waiver", x.waiver_reason], ["Fingerprint", x.fingerprint], ["References", (x.references || []).join(", ")]]) if (v) dl.append(h("dt", { text: k }), h("dd", { text: String(v) }));
        frag.push(h("tr", { class: "detail" }, h("td", { colspan: 4 }, dl)));
      }
      return frag;
    };
    sev.addEventListener("change", () => { f.severity = sev.value; draw(); }); scn.addEventListener("change", () => { f.scanner = scn.value; draw(); });
    q.addEventListener("input", () => { f.q = q.value; draw(); }); wv.querySelector("input").addEventListener("change", (e) => { f.waived = e.target.checked; draw(); });
    draw(); wrap.append(h("div", { class: "filters" }, sev, scn, q, wv), card(null, body)); return wrap;
  },
  async sbom() {
    const rep = await ensureScan();
    if (!rep) return empty("No scan selected", "Run a new scan or open one from History.");
    exportButtons();
    if (!rep.components.length) return empty("No dependencies found", "No requirements.txt, pyproject.toml, package.json or package-lock.json was detected.");
    return card(`Software bill of materials — ${rep.components.length} components (CycloneDX 1.5)`, h("table", { "data-testid": "sbom-table" }, h("tr", {}, ["Package", "Version", "Ecosystem", "Scope", "Source"].map((t) => h("th", { text: t }))),
      rep.components.map((c) => h("tr", { "data-testid": "sbom-row" }, h("td", { class: "mono", text: c.name }), h("td", { class: "mono", text: c.version || `range ${c.spec || "*"}` }), h("td", { text: c.ecosystem }), h("td", { text: c.dev ? "dev" : "runtime" }), h("td", { class: "muted", text: c.source })))));
  },
  async compare() {
    const rows = await api("/api/scans?limit=100");
    if (rows.length < 2) return empty("Need two scans", "Run at least two scans to detect security regressions.");
    const opt = (r) => h("option", { value: r.id, text: `${r.target} · ${r.score} · ${stamp(r.created_at)}` });
    const a = h("select", { "data-testid": "compare-base" }, rows.map(opt)), b = h("select", { "data-testid": "compare-head" }, rows.map(opt));
    a.value = rows[1].id; b.value = rows[0].id;
    const out = h("div", { "data-testid": "compare-result" });
    const go2 = h("button", { class: "btn primary", "data-testid": "compare-run", text: "Compare", onclick: async () => {
      try {
        const r = await api(`/api/compare?base=${encodeURIComponent(a.value)}&head=${encodeURIComponent(b.value)}`), s = r.summary;
        const list = (title, items, cls) => card(`${title} (${items.length})`, items.length ? h("table", {}, items.map((i) => h("tr", {}, h("td", {}, pill(i.severity, i.severity)), h("td", { class: "mono", text: i.rule_id }), h("td", { text: i.title }), h("td", { class: "mono muted", text: i.file })))) : h("p", { class: `muted small ${cls}`, text: "None" }));
        out.replaceChildren(h("div", { class: "grid" }, h("p", { "data-testid": "compare-summary", text: `${s.new.length} new, ${s.fixed.length} fixed, ${s.worsened.length} worsened, ${s.unchanged} unchanged · score change ${s.score_delta >= 0 ? "+" : ""}${s.score_delta}` }), list("New findings", r.new), list("Worsened", r.worsened), list("Fixed", r.fixed)));
      } catch (e) { toast(e.message, true); }
    } });
    return h("div", { class: "grid" }, card("Select scans", h("div", { class: "row" }, h("label", { class: "small muted", text: "Baseline" }), a, h("label", { class: "small muted", text: "Current" }), b, go2)), out);
  },
  async policy() {
    const ta = h("textarea", { "data-testid": "policy-editor", spellcheck: "false", value: await defaultPolicy() });
    ta.addEventListener("input", () => { policyDraft = ta.value; });
    const res = h("div", { "data-testid": "policy-result", class: "muted small", text: "Edit the policy, then validate it. Use it by pasting into New scan." });
    const v = h("button", { class: "btn primary", "data-testid": "policy-validate", text: "Validate", onclick: async () => {
      try {
        const r = await api("/api/policy/validate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ policy: ta.value }) });
        res.className = r.valid ? "ok" : "bad"; res.textContent = r.valid ? `Valid policy — gate fails on ${r.fail_on} or above.` : r.error;
      } catch (e) { toast(e.message, true); }
    } });
    const reset = h("button", { class: "btn", text: "Reset to default", onclick: async () => { policyDraft = null; ta.value = await defaultPolicy(); res.textContent = ""; } });
    return card("Security policy", h("p", { class: "muted small", text: "Thresholds, per-scanner toggles, rule tuning and expiring waivers. Unknown keys are rejected." }), ta, h("div", { class: "row" }, v, reset), res);
  },
  async history() {
    const rows = await api("/api/scans?limit=100");
    if (!rows.length) return empty("No scans yet", "Run your first audit from New scan.");
    return h("div", { class: "grid" }, card("Risk score trend", trend(rows)), card("Scan history", h("table", { "data-testid": "history-table" }, h("tr", {}, ["Target", "When", "Score", "Findings", "Gate", ""].map((t) => h("th", { text: t }))),
      rows.map((r) => h("tr", { "data-testid": "history-row" }, h("td", { text: r.target }), h("td", { class: "muted", text: stamp(r.created_at) }), h("td", { text: `${r.score} (${r.grade})` }), h("td", { text: String(r.total) }), h("td", {}, pill(r.passed ? "pass" : "fail", r.passed ? "pass" : "fail")),
        h("td", {}, h("div", { class: "row" },
          h("button", { class: "btn sm", "data-testid": "history-open", text: "Open", onclick: async () => { try { selectScan(await api(`/api/scans/${r.id}`)); await go("overview"); } catch (e) { toast(e.message, true); } } }),
          h("button", { class: "btn sm danger", "data-testid": "history-delete", text: "Delete", onclick: async () => { try { await api(`/api/scans/${r.id}`, { method: "DELETE" }); if (state.scanId === r.id) { state.scan = null; state.scanId = ""; sessionStorage.removeItem("sp_scan"); setScanState(); } toast("Scan deleted"); await go("history"); } catch (e) { toast(e.message, true); } } }))))))));
  },
};

$("#api-key").value = state.key;
$("#api-key").addEventListener("change", (e) => { state.key = e.target.value.trim(); sessionStorage.setItem("sp_key", state.key); toast(state.key ? "API key set" : "API key cleared"); });
(async () => { await ensureScan(); await go(state.scan ? "overview" : "scan"); })();
