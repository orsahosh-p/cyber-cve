"use strict";

const STORE_KEY = "cve-tester.runs.v1";
const SELECT_KEY = "cve-tester.selected.v2";
const NAMES_KEY = "cve-tester.names.v1";

const FIELDS = [
  ["cwe", "CWE", "CWE"],
  ["products", "Products", "Products"],
  ["attack_vector", "AV", "Attack vector"],
  ["attack_complexity", "AC", "Attack complexity"],
  ["privileges_required", "PR", "Privileges required"],
  ["user_interaction", "UI", "User interaction"],
  ["scope", "S", "Scope"],
  ["confidentiality_impact", "C", "Confidentiality impact"],
  ["integrity_impact", "I", "Integrity impact"],
  ["availability_impact", "A", "Availability impact"],
];

const PALETTES = {
  dark: ["#ffffff", "#a3a3a3", "#6b6b6b", "#d4d4d4", "#8a8a8a", "#525252", "#bdbdbd", "#7a7a7a"],
  light: ["#000000", "#5c5c5c", "#9a9a9a", "#2e2e2e", "#7a7a7a", "#b8b8b8", "#454545", "#888888"],
};
const palette = () => PALETTES[document.documentElement.dataset.theme === "light" ? "light" : "dark"];

const state = {
  config: {models: [], prompt: "", cve_ids: []},
  runs: [],
  names: {},
  selected: new Set(),
  tab: "overview",
  detailRunId: null,
  detailCve: null,
  cveSort: "hardest",
  fieldFilter: null,
  loadedHash: null,
  diffA: null,
  diffB: null,
  running: false,
  stopRequested: false,
  controller: null,
};

const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  applyAttrs(node, attrs);
  appendChildren(node, children);
  return node;
}

function svg(tag, attrs, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  applyAttrs(node, attrs);
  appendChildren(node, children);
  return node;
}

function applyAttrs(node, attrs) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;

    if (key === "class") node.setAttribute("class", value);
    else if (key === "style") {
      for (const [prop, val] of Object.entries(value)) node.style.setProperty(prop, val);
    } else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "selected") node.defaultSelected = true;
    else if (key in node && !(node instanceof SVGElement)) node[key] = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
}

function appendChildren(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : String(child));
  }
}

const PERFECT = 80;
const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;

function fmtPct(value) {
  return value === null || value === undefined || Number.isNaN(value) ? "—" : `${Math.round(value)}%`;
}

function fmtDelta(value) {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  const rounded = Math.round(value);
  return rounded > 0 ? `+${rounded}` : `${rounded}`;
}

function deltaClass(value) {
  if (value === null || value === undefined || Math.round(value) === 0) return "delta";
  return value > 0 ? "delta up" : "delta down";
}

function fmtSec(value) {
  if (value === null || value === undefined) return "—";
  return value < 10 ? `${value.toFixed(1)} s` : `${Math.round(value)} s`;
}

function fmtDuration(ms) {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${s % 60} s`;
}

function fmtDate(iso) {
  return new Date(iso).toLocaleString(undefined, {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"});
}

function formatValue(value) {
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) return value.length ? value.map(formatValue).join(", ") : "—";
  if (typeof value === "object") {
    const version = value.version_end ? ` (≤ ${value.version_end})` : "";
    return `${value.vendor}/${value.product}${version}`;
  }
  return String(value);
}

function hashText(text) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0").slice(0, 5);
}

const defaultHash = () => hashText(state.config.prompt);

function loadState() {
  try {
    state.runs = JSON.parse(localStorage.getItem(STORE_KEY)) || [];
    state.names = JSON.parse(localStorage.getItem(NAMES_KEY)) || {};
    state.selected = new Set(JSON.parse(localStorage.getItem(SELECT_KEY)) || []);
  } catch {
    state.runs = [];
    state.names = {};
    state.selected = new Set();
  }

  for (const run of state.runs) {
    if (run.status === "running") run.status = "stopped";
    if (run.label && !state.names[run.promptHash]) state.names[run.promptHash] = run.label;
  }
}

function saveState() {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(state.runs));
    localStorage.setItem(NAMES_KEY, JSON.stringify(state.names));
    localStorage.setItem(SELECT_KEY, JSON.stringify([...state.selected]));
  } catch (error) {
    setStatus(`Could not save to browser storage: ${error.message}`, true);
  }
}

function versions() {
  const map = new Map();

  for (const run of state.runs) {
    if (!map.has(run.promptHash)) {
      map.set(run.promptHash, {hash: run.promptHash, prompt: run.prompt, runs: [], index: map.size});
    }
    map.get(run.promptHash).runs.push(run);
  }

  let number = 0;
  for (const v of map.values()) {
    v.isDefault = v.hash === defaultHash();
    if (!v.isDefault) number++;
    v.number = number;
    v.name = state.names[v.hash] || (v.isDefault ? "default" : `v${v.number}`);
    v.color = palette()[v.index % palette().length];
    v.run = [...v.runs].reverse().find((r) => r.results.length > 0) || null;
    v.s = v.run ? stats(v.run) : null;
    v.last = v.runs.at(-1);
  }

  return [...map.values()];
}

function versionOf(hash, list = versions()) {
  return list.find((v) => v.hash === hash) || null;
}

function stats(run) {
  const results = run.results;
  const n = results.length;
  const scores = results.map((r) => r.score);
  const avg = n ? mean(scores) : null;

  const fieldAcc = {};
  for (const [field] of FIELDS) {
    const wrong = results.filter((r) => r.mismatches.some((m) => m.field === field)).length;
    fieldAcc[field] = n ? ((n - wrong) / n) * 100 : null;
  }

  const times = results.map((r) => r.seconds).filter(Number.isFinite);
  const walls = results.map((r) => r.wall_ms).filter(Number.isFinite);

  return {
    n,
    avg,
    sd: n ? Math.sqrt(mean(scores.map((s) => (s - avg) ** 2))) : null,
    perfect: scores.filter((s) => s > PERFECT).length,
    fieldAcc,
    avgLlm: times.length ? mean(times) : null,
    avgWall: walls.length ? mean(walls) / 1000 : null,
    perMin: n && run.durationMs ? n / (run.durationMs / 60000) : null,
    failed: run.errors.length,
    total: run.cveIds.length,
  };
}

function compared() {
  const list = versions();
  return list
    .filter((v) => state.selected.has(v.hash) && v.run)
    .sort((a, b) => b.s.avg - a.s.avg);
}

function baseline(list = versions()) {
  return list.find((v) => v.isDefault && v.run) || null;
}

function bestBy(items, key, direction) {
  const values = items.map((i) => i.s[key]).filter((v) => v !== null && v !== undefined);
  if (values.length < 2) return null;
  return direction === "max" ? Math.max(...values) : Math.min(...values);
}

function versionName(v) {
  return h("div", {class: "run-name"},
    h("span", {class: "dot", style: {"--c": v.color}}),
    v.name,
  );
}

function setStatus(text, isError = false) {
  $("status").textContent = text;
  $("status").className = isError ? "status error" : "status";
}

function updateLimitLabel() {
  const limit = $("limit");
  limit.style.setProperty("--p", `${((limit.value - limit.min) / Math.max(1, limit.max - limit.min)) * 100}%`);
  $("limit-value").textContent = `${limit.value} of ${state.config.cve_ids.length}`;
}

function updateEditorBadge() {
  const hash = hashText($("prompt").value);
  const v = versionOf(hash);
  const badge = $("version-badge");

  if (v) {
    badge.textContent = v.s ? `${v.name} · ${fmtPct(v.s.avg)}` : v.name;
    badge.className = "tag default";
  } else {
    badge.textContent = "new";
    badge.className = "tag";
  }
}

function loadIntoEditor(v) {
  if (state.running) return;
  $("prompt").value = v.prompt;
  $("name").value = state.names[v.hash] || "";
  state.loadedHash = v.hash;
  updateEditorBadge();
}

function renderVersions() {
  const box = $("versions");
  box.replaceChildren();

  const list = versions();
  const base = baseline(list);
  const editing = hashText($("prompt").value);

  if (list.length === 0) {
    box.append(h("p", {class: "hint"}, "—"));
    return;
  }

  for (const v of [...list].reverse()) {
    const running = v.runs.some((r) => r.status === "running");
    const live = v.runs.find((r) => r.status === "running");
    const delta = base && v.s && !v.isDefault ? v.s.avg - base.s.avg : null;

    const score = running
      ? h("span", {class: "running-pill"}, `${live.results.length + live.errors.length}/${live.cveIds.length}`)
      : v.s
        ? h("span", {class: "score-pill", style: {"--v": v.s.avg}}, fmtPct(v.s.avg))
        : h("span", {class: "muted"}, "—");

    box.append(h("div", {class: `history-item${v.hash === editing ? " focused" : ""}`},
      h("input", {
        type: "checkbox",
        title: "Compare",
        checked: state.selected.has(v.hash),
        onchange: (e) => {
          if (e.target.checked) state.selected.add(v.hash);
          else state.selected.delete(v.hash);
          saveState();
          renderView();
        },
      }),
      h("div", {class: "history-main", onclick: () => loadIntoEditor(v) || renderVersions()},
        h("div", {class: "history-title"},
          h("span", {class: "dot", style: {"--c": v.color}}),
          v.name,
          delta !== null ? h("span", {class: deltaClass(delta)}, fmtDelta(delta)) : null,
        ),
        h("div", {class: "history-meta"}, `${v.runs.length} run${v.runs.length === 1 ? "" : "s"} · ${fmtDate(v.last.createdAt)}`),
      ),
      score,
      h("button", {
        class: "icon-btn",
        title: "Delete version",
        disabled: running,
        onclick: () => deleteVersion(v),
      }, "×"),
    ));
  }
}

async function deleteVersion(v) {
  if (!(await UI.confirm(`Delete ${v.name} and its ${v.runs.length} run(s)?`, {danger: true, confirm: "Delete"}))) return;
  state.runs = state.runs.filter((r) => r.promptHash !== v.hash);
  state.selected.delete(v.hash);
  delete state.names[v.hash];
  saveState();
  renderAll();
}

async function runTest() {
  const model = state.config.models[0];
  if (!model) {
    setStatus("No model configured", true);
    return;
  }

  const prompt = $("prompt").value;
  const promptHash = hashText(prompt);
  const name = $("name").value.trim();
  const cveIds = state.config.cve_ids.slice(0, Number($("limit").value));

  if (name) state.names[promptHash] = name;

  const run = {
    id: crypto.randomUUID(),
    model,
    prompt,
    promptHash,
    createdAt: new Date().toISOString(),
    durationMs: 0,
    status: "running",
    cveIds,
    results: [],
    errors: [],
  };

  state.runs.push(run);
  state.selected.add(promptHash);
  state.running = true;
  state.stopRequested = false;
  setStatus("");
  setRunning(true);
  saveState();
  renderAll();

  const started = Date.now();

  for (const [i, cveId] of cveIds.entries()) {
    if (state.stopRequested) break;

    setProgress(i / cveIds.length, `${cveId} · ${i}/${cveIds.length} · ${fmtDuration(Date.now() - started)}`);
    const t0 = performance.now();

    try {
      state.controller = new AbortController();

      const response = await Auth.fetch("/test/run", {
        method: "POST",
        body: JSON.stringify({model, prompt, cve_ids: [cveId]}),
        signal: state.controller.signal,
      });
      const data = await response.json().catch(() => ({}));

      if (!response.ok) {
        const detail = typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`;
        run.errors.push({cve_id: cveId, message: detail});

        if (response.status === 503) {
          setStatus(`Model unavailable: ${detail}`, true);
          state.stopRequested = true;
        }
      } else {
        run.results.push({...data[0], wall_ms: Math.round(performance.now() - t0)});
      }
    } catch (error) {
      if (error.name === "AbortError") break;
      run.errors.push({cve_id: cveId, message: `Cannot reach the server: ${error.message}`});
    }

    run.durationMs += Math.round(performance.now() - t0);
    saveState();
    renderAll();
  }

  run.status = state.stopRequested ? "stopped" : "done";

  if (run.results.length === 0 && run.errors.length === 0) {
    state.runs = state.runs.filter((r) => r.id !== run.id);
  }

  state.running = false;
  state.controller = null;
  setRunning(false);
  saveState();
  renderAll();

  if (!$("status").textContent) {
    setStatus(run.status === "stopped" ? "Stopped. Partial results are saved." : `Finished in ${fmtDuration(Date.now() - started)}`);
  }
}

function setRunning(running) {
  $("run").disabled = running;
  $("stop").hidden = !running;
  $("progress").hidden = !running;
  $("clear").disabled = running;
  $("import").disabled = running;
  for (const input of document.querySelectorAll("#limit, #prompt, #name, #reset-prompt")) input.disabled = running;
  if (!running) setProgress(0, "");
}

function setProgress(fraction, text) {
  $("progress-fill").style.width = `${Math.round(fraction * 100)}%`;
  $("progress-text").textContent = text;
}

function stopTest() {
  state.stopRequested = true;
  state.controller?.abort();
}

function renderView() {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.classList.toggle("active", tab.dataset.tab === state.tab);
  }

  const views = {overview: viewOverview, diff: viewDiff, fields: viewFields, cves: viewCves, details: viewDetails, service: viewService, review: viewReview, analytics: viewAnalytics};
  $("view").replaceChildren(...[views[state.tab]()].flat());
}

function renderAll() {
  renderVersions();
  updateEditorBadge();
  renderView();
}

function emptyState(title) {
  return h("div", {class: "card empty"}, h("strong", {}, title));
}

function needsRuns() {
  return emptyState(state.runs.length === 0 ? "No runs yet" : "Nothing selected");
}

function viewOverview() {
  const items = compared();
  if (items.length === 0) return needsRuns();

  return items.length > 1 ? [kpiStrip(items), leaderboard(items), scatterCard(items)] : [kpiStrip(items)];
}

function kpiStrip(items) {
  const best = items[0];
  const base = baseline();
  const gain = base && best.hash !== base.hash ? best.s.avg - base.s.avg : null;
  const weakest = FIELDS.map(([f, , title]) => ({f, title, v: best.s.fieldAcc[f]})).sort((a, b) => a.v - b.v)[0];

  const kpi = (label, value, sub, cls = "", onclick = null) => h("div", {class: `kpi ${cls}${onclick ? " clickable" : ""}`, onclick},
    h("div", {class: "kpi-label"}, label),
    h("div", {class: "kpi-value"}, value),
    h("div", {class: "kpi-sub"}, sub),
  );

  return h("div", {class: "kpis kpis-6"},
    kpi("Accuracy", fmtPct(best.s.avg), [h("span", {class: "dot", style: {"--c": best.color}}), h("span", {}, best.name),
      gain === null ? null : h("span", {class: deltaClass(gain)}, fmtDelta(gain))], "winner", () => openDetails(best.run.id)),
    kpi("Perfect", `${best.s.perfect}/${best.s.n}`, [h("span", {}, `score > ${PERFECT}%`)]),
    kpi("Weakest", fmtPct(weakest.v), [h("span", {}, weakest.title)], "", () => showField(weakest.f)),
    kpi("Model / CVE", fmtSec(best.s.avgLlm), []),
    kpi("Response", fmtSec(best.s.avgWall), []),
    kpi("CVE / min", best.s.perMin === null ? "—" : best.s.perMin.toFixed(1), []),
  );
}

function leaderboard(items) {
  const base = baseline();
  const best = {
    avg: bestBy(items, "avg", "max"),
    avgLlm: bestBy(items, "avgLlm", "min"),
  };

  const cell = (key, value, text) => h("td", {class: `num${best[key] !== null && value === best[key] ? " best" : ""}`}, text);

  const rows = items.map((v, i) => {
    const delta = base && !v.isDefault ? v.s.avg - base.s.avg : null;
    return h("tr", {class: "clickable", onclick: () => openDetails(v.run.id)},
      h("td", {}, h("span", {class: `rank${i === 0 && items.length > 1 ? " first" : ""}`}, i + 1)),
      h("td", {}, versionName(v)),
      h("td", {}, h("div", {class: "score-bar"},
        h("div", {class: "track"}, h("div", {class: "fill", style: {width: `${v.s.avg}%`, "--c": v.color}})),
        h("strong", {class: v.s.avg === best.avg ? "best" : ""}, fmtPct(v.s.avg)),
      )),
      h("td", {class: `num ${deltaClass(delta)}`}, delta === null ? "" : fmtDelta(delta)),
      cell("avgLlm", v.s.avgLlm, fmtSec(v.s.avgLlm)),
      h("td", {class: "num", style: v.s.failed ? {color: "var(--bad)"} : {}}, `${v.s.n}/${v.s.total}`),
    );
  });

  return h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Leaderboard")),
    h("div", {class: "table-wrap"}, h("table", {},
      h("thead", {}, h("tr", {},
        h("th", {}, "#"), h("th", {}, "Prompt"), h("th", {}, "Score"),
        h("th", {class: "num", title: "Change against the default prompt"}, "Δ default"),
        h("th", {class: "num"}, "Time / CVE"),
        h("th", {class: "num"}, "Tested"),
      )),
      h("tbody", {}, rows),
    )),
  );
}

function scatterCard(items) {
  const points = items.filter((v) => v.s.avgLlm !== null);
  const card = h("div", {class: "card"}, h("div", {class: "card-head"}, h("h2", {}, "Accuracy vs speed")));

  if (points.length === 0) {
    card.append(h("p", {class: "muted"}, "—"));
    return card;
  }

  const W = 960, H = 300, L = 48, R = 20, T = 16, B = 40;
  const maxX = Math.max(...points.map((p) => p.s.avgLlm)) * 1.15 || 1;
  const minY = Math.max(0, Math.floor((Math.min(...points.map((p) => p.s.avg)) - 10) / 10) * 10);
  const x = (v) => L + (v / maxX) * (W - L - R);
  const y = (v) => T + (1 - (v - minY) / (100 - minY)) * (H - T - B);

  const chart = svg("svg", {class: "scatter", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Accuracy vs speed"});

  for (let v = minY; v <= 100; v += 10) {
    chart.append(
      svg("line", {class: "gridline", x1: L, x2: W - R, y1: y(v), y2: y(v)}),
      svg("text", {x: L - 8, y: y(v) + 4, "text-anchor": "end"}, `${v}%`),
    );
  }

  const step = niceStep(maxX);
  for (let v = 0; v <= maxX; v += step) {
    chart.append(svg("text", {x: x(v), y: H - B + 18, "text-anchor": "middle"}, `${+v.toFixed(1)}s`));
  }

  chart.append(
    svg("line", {class: "axis", x1: L, x2: W - R, y1: H - B, y2: H - B}),
    svg("line", {class: "axis", x1: L, x2: L, y1: T, y2: H - B}),
  );

  const placed = points.map((p) => ({y: y(p.s.avg) + 4, left: x(p.s.avgLlm) - 9, right: x(p.s.avgLlm) + 9}));

  for (const v of [...points].sort((a, b) => b.s.avg - a.s.avg || a.s.avgLlm - b.s.avgLlm)) {
    const cx = x(v.s.avgLlm), cy = y(v.s.avg);
    const anchor = cx > W - 170 ? "end" : "start";
    const lx = cx + (anchor === "end" ? -12 : 12);
    const width = v.name.length * 6.5;
    const left = anchor === "end" ? lx - width : lx;

    let ly = cy + 4;
    while (placed.some((p) => Math.abs(p.y - ly) < 14 && left < p.right && left + width > p.left)) ly += 14;
    placed.push({y: ly, left, right: left + width});

    chart.append(svg("g", {},
      svg("circle", {cx, cy, r: 7, fill: v.color}, svg("title", {}, `${v.name}\n${fmtPct(v.s.avg)} · ${fmtSec(v.s.avgLlm)} per CVE`)),
      ly !== cy + 4 ? svg("line", {class: "gridline", x1: cx, y1: cy, x2: lx, y2: ly - 4}) : null,
      svg("text", {class: "point-label", x: lx, y: ly, "text-anchor": anchor}, v.name),
    ));
  }

  card.append(chart);
  return card;
}

function niceStep(max) {
  const raw = max / 5;
  const pow = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw);
}

function diffLines(a, b) {
  const A = a.split("\n"), B = b.split("\n");
  const dp = Array.from({length: A.length + 1}, () => new Array(B.length + 1).fill(0));

  for (let i = A.length - 1; i >= 0; i--) {
    for (let j = B.length - 1; j >= 0; j--) {
      dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const out = [];
  let i = 0, j = 0;
  while (i < A.length && j < B.length) {
    if (A[i] === B[j]) { out.push({type: "same", text: A[i]}); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) out.push({type: "del", text: A[i++]});
    else out.push({type: "add", text: B[j++]});
  }
  while (i < A.length) out.push({type: "del", text: A[i++]});
  while (j < B.length) out.push({type: "add", text: B[j++]});
  return out;
}

function collapseSame(lines, context = 2) {
  const keep = lines.map((line, i) => line.type !== "same"
    || lines.slice(Math.max(0, i - context), i + context + 1).some((l) => l.type !== "same"));

  const out = [];
  for (let i = 0; i < lines.length; i++) {
    if (keep[i]) {
      out.push(lines[i]);
      continue;
    }
    let j = i;
    while (j < lines.length && !keep[j]) j++;
    out.push({type: "skip", count: j - i});
    i = j - 1;
  }
  return out;
}

function viewDiff() {
  const list = versions().filter((v) => v.run);
  if (list.length < 2) return emptyState(list.length ? "Test a second prompt to compare" : "No runs yet");

  const ranked = [...list].sort((a, b) => b.s.avg - a.s.avg);
  let A = versionOf(state.diffA, list) || baseline(list) || ranked.at(-1);
  let B = versionOf(state.diffB, list) || ranked.find((v) => v.hash !== A.hash);
  if (B.hash === A.hash) B = ranked.find((v) => v.hash !== A.hash);
  state.diffA = A.hash;
  state.diffB = B.hash;

  const picker = (current, key) => h("select", {
    onchange: (e) => {
      state[key] = e.target.value;
      renderView();
    },
  }, list.map((v) => h("option", {value: v.hash, selected: v.hash === current.hash}, `${v.name} · ${fmtPct(v.s.avg)}`)));

  const gain = B.s.avg - A.s.avg;

  const head = h("div", {class: "card"},
    h("div", {class: "diff-head"},
      h("div", {class: "diff-side"}, h("span", {class: "dot", style: {"--c": A.color}}), picker(A, "diffA"), h("strong", {}, fmtPct(A.s.avg))),
      h("div", {class: `diff-gain ${deltaClass(gain)}`}, fmtDelta(gain)),
      h("div", {class: "diff-side"}, h("span", {class: "dot", style: {"--c": B.color}}), picker(B, "diffB"), h("strong", {}, fmtPct(B.s.avg))),
    ),
  );

  const fieldRows = FIELDS.map(([f, , title]) => {
    const a = A.s.fieldAcc[f], b = B.s.fieldAcc[f];
    return h("tr", {},
      h("td", {}, title),
      h("td", {class: "num"}, fmtPct(a)),
      h("td", {class: "num"}, fmtPct(b)),
      h("td", {class: `num ${deltaClass(b - a)}`}, fmtDelta(b - a)),
    );
  });

  const fields = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Fields")),
    h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Field"), h("th", {class: "num"}, A.name), h("th", {class: "num"}, B.name), h("th", {class: "num"}, "Δ"))),
      h("tbody", {}, fieldRows),
    ),
  );

  const changes = [];
  for (const rb of B.run.results) {
    const ra = A.run.results.find((r) => r.cve_id === rb.cve_id);
    if (ra && ra.score !== rb.score) changes.push({cve: rb.cve_id, a: ra.score, b: rb.score});
  }
  changes.sort((x, y) => (y.b - y.a) - (x.b - x.a));

  const cves = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "CVEs that changed")),
    changes.length
      ? h("div", {class: "change-list"}, changes.map((c) => h("button", {class: "change", onclick: () => openDetails(B.run.id, c.cve)},
        h("span", {class: "cve-id"}, c.cve),
        h("span", {class: "muted"}, `${c.a} → ${c.b}`),
        h("span", {class: deltaClass(c.b - c.a)}, fmtDelta(c.b - c.a)),
      )))
      : h("p", {class: "muted"}, "—"),
  );

  const text = h("div", {class: "card"},
    h("div", {class: "card-head"},
      h("h2", {}, "Prompt changes"),
      h("button", {class: "ghost small", disabled: state.running, onclick: () => { loadIntoEditor(B); renderVersions(); }}, `Edit ${B.name}`),
    ),
    h("div", {class: "diff-view"}, collapseSame(diffLines(A.prompt, B.prompt)).map((line) => line.type === "skip"
      ? h("div", {class: "diff-line skip"}, h("span", {class: "diff-mark"}, "⋯"), `${line.count} unchanged`)
      : h("div", {class: `diff-line ${line.type}`},
        h("span", {class: "diff-mark"}, {same: " ", add: "+", del: "−"}[line.type]),
        line.text || " ",
      ))),
  );

  return [head, h("div", {class: "grid-2"}, fields, cves), text];
}

function radarCard(items) {
  const W = 360, H = 320, cx = W / 2, cy = H / 2 + 4, R = 112;
  const n = FIELDS.length;

  const point = (i, v) => {
    const angle = -Math.PI / 2 + (i / n) * Math.PI * 2;
    return [cx + Math.cos(angle) * R * (v / 100), cy + Math.sin(angle) * R * (v / 100)];
  };

  const chart = svg("svg", {class: "radar", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Field profile"});

  for (const ring of [25, 50, 75, 100]) {
    chart.append(svg("polygon", {class: "ring", points: FIELDS.map((_, i) => point(i, ring).join(",")).join(" ")}));
  }

  FIELDS.forEach(([, short, title], i) => {
    const [x2, y2] = point(i, 100);
    const [lx, ly] = point(i, 118);
    chart.append(
      svg("line", {class: "axis", x1: cx, y1: cy, x2, y2}),
      svg("text", {class: "clickable", x: lx, y: ly + 3, "text-anchor": Math.abs(lx - cx) < 4 ? "middle" : lx > cx ? "start" : "end", onclick: () => showField(FIELDS[i][0])}, svg("title", {}, title), short),
    );
  });

  for (const v of [...items].reverse()) {
    const pts = FIELDS.map(([f], i) => point(i, v.s.fieldAcc[f] ?? 0));
    chart.append(svg("g", {},
      svg("polygon", {class: "shape", points: pts.map((p) => p.join(",")).join(" "), fill: v.color, stroke: v.color},
        svg("title", {}, `${v.name}\n` + FIELDS.map(([f, , t]) => `${t}: ${fmtPct(v.s.fieldAcc[f])}`).join("\n"))),
      pts.map(([x, y]) => svg("circle", {class: "vertex", cx: x, cy: y, r: 3, fill: v.color})),
    ));
  }

  return h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Field profile")),
    chart,
    h("div", {class: "legend-row"}, items.map((v) => h("span", {}, h("span", {class: "dot", style: {"--c": v.color}}), v.name))),
  );
}

function viewFields() {
  const items = compared();
  if (items.length === 0) return needsRuns();

  const heatCell = (v, f) => h("td", {class: "cell"}, h("button", {style: {"--v": v}, onclick: () => showField(f)}, fmtPct(v)));

  const rows = items.map((v) => h("tr", {},
    h("td", {}, versionName(v)),
    FIELDS.map(([f]) => heatCell(v.s.fieldAcc[f], f)),
    h("td", {class: "num"}, h("strong", {}, fmtPct(v.s.avg))),
  ));

  return [radarCard(items), h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Accuracy per field")),
    h("div", {class: "table-wrap"}, h("table", {class: "heat"},
      h("thead", {}, h("tr", {},
        h("th", {}, "Prompt"),
        FIELDS.map(([f, short, title]) => h("th", {title, class: "clickable", onclick: () => showField(f)}, short)),
        h("th", {class: "num"}, "Total"),
      )),
      h("tbody", {}, rows),
    )),
  )];
}

function viewCves() {
  const items = compared();
  if (items.length === 0) return needsRuns();

  const cveIds = [...new Set(items.flatMap((v) => v.run.cveIds))];

  const lookup = (run, cveId) => {
    const result = run.results.find((r) => r.cve_id === cveId);
    if (result) return {score: result.score, missed: (result.mismatches || []).map((m) => m.field)};
    const error = run.errors.find((e) => e.cve_id === cveId);
    return error ? {error: error.message} : null;
  };

  let rows = cveIds.map((cveId) => {
    const cells = items.map((v) => lookup(v.run, cveId));
    const scores = cells.filter((c) => c && c.score !== undefined).map((c) => c.score);
    return {
      cveId,
      cells,
      best: scores.length ? Math.max(...scores) : null,
      spread: scores.length > 1 ? Math.max(...scores) - Math.min(...scores) : null,
    };
  });

  const filter = FIELDS.find(([f]) => f === state.fieldFilter);
  if (filter) rows = rows.filter((row) => row.cells.some((c) => c?.missed?.includes(filter[0])));

  if (state.cveSort === "hardest") rows.sort((a, b) => (a.best ?? 101) - (b.best ?? 101));
  if (state.cveSort === "disagree") rows.sort((a, b) => (b.spread ?? -1) - (a.spread ?? -1));

  const body = rows.map((row) => h("tr", {},
    h("td", {class: "cve-id"}, row.cveId),
    row.cells.map((c, idx) => {
      const v = items[idx];
      if (!c) return h("td", {class: "cell"}, h("span", {class: "none"}, "—"));
      if (c.error) return h("td", {class: "cell"}, h("button", {class: "err", title: c.error, onclick: () => openDetails(v.run.id, row.cveId)}, "error"));
      return h("td", {class: "cell"}, h("button", {
        style: {"--v": c.score},
        title: `${v.name}: ${c.score}%`,
        onclick: () => openDetails(v.run.id, row.cveId),
      }, `${c.score}`));
    }),
    items.length > 1 ? h("td", {class: `num spread${row.spread >= 40 ? " hot" : ""}`}, row.spread === null ? "—" : `${row.spread}`) : null,
  ));

  const sorter = h("select", {
    onchange: (e) => {
      state.cveSort = e.target.value;
      renderView();
    },
  },
  h("option", {value: "hardest", selected: state.cveSort === "hardest"}, "Hardest first"),
  items.length > 1 ? h("option", {value: "disagree", selected: state.cveSort === "disagree"}, "Biggest difference") : null,
  h("option", {value: "config", selected: state.cveSort === "config"}, "Test order"),
  );

  return h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Score per CVE"), h("div", {class: "toolbar"},
      h("div", {class: "chips"}, FIELDS.map(([f, short, title]) => h("button", {
        class: `chip${state.fieldFilter === f ? " on" : ""}`,
        title: `Only CVEs with a wrong ${title}`,
        onclick: () => showField(state.fieldFilter === f ? null : f),
      }, short))),
      sorter,
    )),
    h("div", {class: "table-wrap"}, h("table", {class: "heat"},
      h("thead", {}, h("tr", {},
        h("th", {}, "CVE"),
        items.map((v) => h("th", {}, h("span", {class: "dot", style: {"--c": v.color, display: "inline-block", "margin-right": "4px"}}), v.name)),
        items.length > 1 ? h("th", {class: "num", title: "Best minus worst score"}, "Spread") : null,
      )),
      h("tbody", {}, body),
    )),
  );
}

const FIELD_TITLES = {
  cwe: "CWE", products: "Products", attack_vector: "AV", attack_complexity: "AC", privileges_required: "PR",
  user_interaction: "UI", scope: "S", confidentiality_impact: "C", integrity_impact: "I", availability_impact: "A",
};

function viewReview() {
  const box = h("div", {class: "service"}, emptyState("Loading…"));
  loadReview(box);
  return box;
}

async function loadReview(box) {
  const response = await Auth.fetch("/admin/feedback?status=pending").catch(() => null);
  if (!response || !response.ok) return box.replaceChildren(emptyState("Cannot load feedback"));
  const items = await response.json();
  if (state.tab !== "review") return;
  if (!items.length) return box.replaceChildren(emptyState("No corrections to review"));

  const show = (value) => Array.isArray(value)
    ? value.map((v) => (typeof v === "string" ? v : `${v.vendor}/${v.product}${v.version_end ? ` ≤ ${v.version_end}` : ""}`)).join(", ") || "—"
    : value ?? "—";

  const decide = async (item, verdict) => {
    const r = await Auth.fetch(`/admin/feedback/${item.id}/${verdict}`, {method: "POST"});
    if (!r.ok) UI.toast((await r.json().catch(() => ({}))).detail || `Error ${r.status}`, "error");
    else UI.toast(verdict === "approve" ? "Added to the examples" : "Rejected");
    loadReview(box);
  };

  box.replaceChildren(...items.map((item) => h("div", {class: "card review-card"},
    h("div", {class: "card-head"},
      h("div", {}, h("span", {class: "mono"}, item.username), h("span", {class: "muted"}, ` · ${fmtDate(item.created_at)}`)),
      h("div", {class: "toolbar"},
        h("button", {class: "primary small", onclick: () => decide(item, "approve")}, "Approve"),
        h("button", {class: "ghost small danger", onclick: () => decide(item, "reject")}, "Reject"),
      ),
    ),
    h("p", {class: "review-text"}, item.description),
    h("table", {class: "review-diff"}, h("tbody", {}, item.changed.map((field) => h("tr", {},
      h("td", {class: "mono muted"}, FIELD_TITLES[field] || field),
      h("td", {class: "old"}, show(item.original?.[field])),
      h("td", {}, "→"),
      h("td", {class: "new"}, show(item.answer[field])),
    )))),
  )));
}

function viewService() {
  const box = h("div", {class: "service"}, emptyState("Loading…"));
  loadService(box);
  return box;
}

async function loadService(box) {
  try {
    const [ready, metrics, users, audit] = await Promise.all([
      Auth.fetch("/ready").then((r) => r.json()),
      Auth.fetch("/admin/metrics").then((r) => r.json()),
      Auth.fetch("/admin/users").then((r) => r.json()),
      Auth.fetch("/admin/audit?limit=60").then((r) => r.json()),
    ]);
    if (state.tab === "service") box.replaceChildren(readyCard(ready), ...serviceCards(metrics, users, audit, box));
  } catch (error) {
    box.replaceChildren(emptyState(`Cannot load metrics: ${error.message}`));
  }
}

function readyCard(ready) {
  return h("div", {class: "card ready-card"},
    h("span", {class: `ready-status ${ready.status === "ready" ? "ok" : "bad"}`}, ready.status),
    Object.entries(ready.checks).map(([name, ok]) => h("span", {class: `check${ok ? "" : " bad"}`}, ok ? "✓ " : "✕ ", name)),
    h("span", {class: "muted mono"}, `${ready.examples.toLocaleString()} examples · v${ready.version}`),
  );
}

function serviceCards(m, users, audit, box) {
  const kpi = (label, value) => h("div", {class: "kpi"}, h("div", {class: "kpi-label"}, label), h("div", {class: "kpi-value"}, value));
  const errorRate = m.requests ? (m.errors / m.requests) * 100 : null;

  const kpis = h("div", {class: "kpis kpis-6"},
    kpi("Uptime", fmtDuration(m.uptime_seconds * 1000)),
    kpi("Requests", m.requests),
    kpi("Errors", errorRate === null ? "—" : fmtPct(errorRate)),
    kpi("Extractions", m.extractions),
    kpi("Model / CVE", fmtSec(m.avg_model_seconds)),
    kpi("Capacity / min", m.capacity_per_minute ?? "—"),
  );

  const endpoints = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Endpoints"),
      h("button", {class: "ghost small", onclick: () => loadService(box)}, "Refresh")),
    m.endpoints.length ? h("div", {class: "table-wrap"}, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Endpoint"), h("th", {class: "num"}, "Calls"), h("th", {class: "num"}, "Errors"),
        h("th", {class: "num"}, "Avg"), h("th", {class: "num"}, "p95"))),
      h("tbody", {}, m.endpoints.map((e) => h("tr", {},
        h("td", {class: "mono"}, e.path),
        h("td", {class: "num"}, e.count),
        h("td", {class: "num"}, e.errors),
        h("td", {class: "num"}, fmtMs(e.avg_ms)),
        h("td", {class: "num"}, fmtMs(e.p95_ms)),
      ))),
    )) : h("p", {class: "muted"}, "—"),
  );

  const act = async (path, options, confirmText) => {
    if (confirmText && !(await UI.confirm(confirmText, {danger: true}))) return null;
    const response = await Auth.fetch(path, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      UI.toast(typeof data.detail === "string" ? data.detail : `Error ${response.status}`, "error");
      return null;
    }
    loadService(box);
    return data;
  };

  const people = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Users"), h("span", {class: "muted"}, users.length)),
    h("div", {class: "table-wrap"}, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "User"), h("th", {}, "E-mail"), h("th", {}, "Role"),
        h("th", {class: "num"}, "Requests"), h("th", {class: "num"}, "Today"), h("th", {class: "num"}, "2FA"), h("th", {}, ""))),
      h("tbody", {}, users.map((u) => {
        const self = u.username === Auth.user.username;
        return h("tr", {class: u.disabled ? "disabled-row" : ""},
          h("td", {class: "mono"}, u.username),
          h("td", {class: "muted", title: u.email ? (u.email_verified ? "confirmed" : "not confirmed") : ""},
            u.email ? `${u.email}${u.email_verified ? "" : " ?"}` : "—"),
          h("td", {}, self ? u.role : h("select", {
            class: "inline-select",
            onchange: (e) => act(`/admin/users/${u.username}`, {method: "PATCH", body: JSON.stringify({role: e.target.value})}),
          }, ["user", "admin"].map((role) => h("option", {value: role, selected: u.role === role}, role)))),
          h("td", {class: "num"}, u.usage.requests),
          h("td", {class: "num"}, u.quota.used),
          h("td", {class: "num"}, u.two_factor ? "on" : "—"),
          h("td", {class: "row-actions"}, self ? null : [
            h("button", {class: "ghost small", onclick: () => act(`/admin/users/${u.username}`, {method: "PATCH", body: JSON.stringify({disabled: !u.disabled})})}, u.disabled ? "Enable" : "Disable"),
            h("button", {class: "ghost small", onclick: async () => {
              const data = await act(`/admin/users/${u.username}/reset-password`, {method: "POST"}, `Reset the password of ${u.username}?`);
              if (data) UI.dialog({title: `Temporary password for ${u.username}`, text: "Shown once. The user should change it after signing in.", value: data.password, cancel: null});
            }}, "Reset"),
            h("button", {class: "ghost small danger", onclick: () => act(`/admin/users/${u.username}`, {method: "DELETE"}, `Delete ${u.username}?`)}, "Delete"),
          ]),
        );
      })),
    )),
  );

  const log = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Audit")),
    audit.length ? h("div", {class: "table-wrap"}, h("table", {},
      h("tbody", {}, audit.map((e) => h("tr", {},
        h("td", {class: "mono muted"}, fmtDate(e.at)),
        h("td", {class: "mono"}, e.user || "—"),
        h("td", {}, e.action),
        h("td", {class: "muted mono"}, e.ip || ""),
        h("td", {class: "muted"}, e.details ? Object.entries(e.details).map(([k, v]) => `${k}: ${v}`).join(", ") : ""),
      ))),
    )) : h("p", {class: "muted"}, "—"),
  );

  return [kpis, endpoints, people, log];
}

function fmtMs(value) {
  if (value === null || value === undefined) return "—";
  return value < 1000 ? `${Math.round(value)} ms` : `${(value / 1000).toFixed(1)} s`;
}

function showField(field) {
  state.fieldFilter = field;
  state.tab = "cves";
  renderView();
}

function openDetails(runId, cveId = null) {
  state.detailRunId = runId;
  state.detailCve = cveId;
  state.tab = "details";
  renderView();

  if (cveId) {
    const node = document.querySelector(`.cve-detail[data-cve="${cveId}"]`);
    if (node) {
      node.open = true;
      node.classList.add("flash");
      node.scrollIntoView({behavior: "smooth", block: "center"});
    }
  }
}

function viewDetails() {
  if (state.runs.length === 0) return needsRuns();

  const list = versions();
  let run = state.runs.find((r) => r.id === state.detailRunId);
  if (!run) {
    run = state.runs.at(-1);
    state.detailRunId = run.id;
  }

  const v = versionOf(run.promptHash, list);
  const s = stats(run);

  const picker = h("select", {
    onchange: (e) => {
      state.detailRunId = e.target.value;
      state.detailCve = null;
      renderView();
    },
  }, [...state.runs].reverse().map((r) => h("option", {value: r.id, selected: r.id === run.id},
    `${versionOf(r.promptHash, list).name} · ${fmtDate(r.createdAt)}`)));

  const meta = h("div", {class: "card"},
    h("div", {class: "card-head"},
      versionName(v),
      h("div", {class: "toolbar"},
        picker,
        h("button", {class: "ghost small", disabled: state.running, onclick: () => { loadIntoEditor(v); renderVersions(); }}, "Edit prompt"),
        h("button", {
          class: "ghost small danger",
          disabled: run.status === "running",
          onclick: async () => {
            if (!(await UI.confirm("Delete this run?", {danger: true, confirm: "Delete"}))) return;
            state.runs = state.runs.filter((r) => r.id !== run.id);
            state.detailRunId = null;
            saveState();
            renderAll();
          },
        }, "Delete run"),
      ),
    ),
    h("div", {class: "meta-grid"},
      metaItem("Accuracy", fmtPct(s.avg)),
      metaItem("Perfect", `${s.perfect} / ${s.n}`),
      metaItem("Model / CVE", fmtSec(s.avgLlm)),
      metaItem("Response", fmtSec(s.avgWall)),
      metaItem("Total", fmtDuration(run.durationMs)),
      metaItem("Date", fmtDate(run.createdAt)),
    ),
  );

  const order = [...run.results].sort((a, b) => a.score - b.score);

  const list2 = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Mismatches")),
    run.errors.map((e) => h("details", {class: "cve-detail", "data-cve": e.cve_id, open: e.cve_id === state.detailCve},
      h("summary", {}, h("span", {class: "score-pill bad"}, "error"), h("span", {class: "cve-id"}, e.cve_id)),
      h("p", {class: "ok", style: {color: "var(--bad)"}}, e.message),
    )),
    order.map((r) => h("details", {class: "cve-detail", "data-cve": r.cve_id, open: r.cve_id === state.detailCve},
      h("summary", {},
        h("span", {class: "score-pill", style: {"--v": r.score}}, `${r.score}%`),
        h("span", {class: "cve-id"}, r.cve_id),
        h("span", {class: "mini-track"}, h("span", {style: {width: `${r.score}%`, "--v": r.score}})),
        h("span", {class: "count"}, r.mismatches.map((m) => m.field).join(", ") || "all match"),
        h("span", {class: "time"}, fmtSec(r.seconds)),
      ),
      renderMismatches(r.mismatches),
    )),
  );

  return [meta, list2];
}

function metaItem(label, value) {
  return h("div", {}, h("span", {}, label), h("strong", {}, value));
}

function renderMismatches(mismatches) {
  if (mismatches.length === 0) return h("p", {class: "ok"}, "Everything matches NVD");

  return h("div", {class: "mismatches"},
    h("div", {class: "head"}, "Field"),
    h("div", {class: "head"}, "Expected (NVD)"),
    h("div", {class: "head"}, "Model output"),
    mismatches.map((m) => [
      h("div", {class: "field"}, m.field),
      h("div", {class: "expected"}, formatValue(m.expected)),
      h("div", {class: "got"}, formatValue(m.got)),
    ]),
  );
}

function exportRuns() {
  const blob = new Blob([JSON.stringify({runs: state.runs, names: state.names}, null, 2)], {type: "application/json"});
  const link = h("a", {href: URL.createObjectURL(blob), download: `prompt-tests-${new Date().toISOString().slice(0, 10)}.json`});
  link.click();
  URL.revokeObjectURL(link.href);
}

async function importRuns(file) {
  try {
    const data = JSON.parse(await file.text());
    const runs = Array.isArray(data) ? data : data.runs;
    if (!Array.isArray(runs)) throw new Error("expected a list of runs");

    const known = new Set(state.runs.map((r) => r.id));
    let added = 0;

    for (const run of runs) {
      if (!run.id || !run.model || !Array.isArray(run.results) || known.has(run.id)) continue;
      run.errors ||= [];
      run.cveIds ||= run.results.map((r) => r.cve_id);
      run.promptHash ||= hashText(run.prompt || "");
      run.status = run.status === "running" ? "stopped" : run.status || "done";
      if (run.label && !state.names[run.promptHash]) state.names[run.promptHash] = run.label;
      state.runs.push(run);
      state.selected.add(run.promptHash);
      added++;
    }

    Object.assign(state.names, data.names || {});
    state.runs.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    saveState();
    renderAll();
    setStatus(`Imported ${added} run(s).`);
  } catch (error) {
    setStatus(`Import failed: ${error.message}`, true);
  }
}

async function clearRuns() {
  if (!state.runs.length || !(await UI.confirm(`Delete all ${state.runs.length} saved runs?`, {danger: true, confirm: "Delete"}))) return;
  state.runs = [];
  state.names = {};
  state.selected.clear();
  state.detailRunId = null;
  saveState();
  renderAll();
}

async function loadConfig() {
  try {
    const response = await Auth.fetch("/test/config");
    state.config = await response.json();
  } catch (error) {
    setStatus(`Cannot load config: ${error.message}`, true);
  }

  $("model-name").textContent = state.config.models.join(", ");
  $("prompt").value = state.config.prompt;
  $("limit").max = state.config.cve_ids.length;
  $("limit").value = state.config.cve_ids.length;
  updateLimitLabel();
}

function bindEvents() {
  $("run").addEventListener("click", runTest);
  $("stop").addEventListener("click", stopTest);
  $("limit").addEventListener("input", updateLimitLabel);
  $("prompt").addEventListener("input", () => {
    if (state.loadedHash && hashText($("prompt").value) !== state.loadedHash && $("name").value === (state.names[state.loadedHash] || "")) {
      $("name").value = "";
      state.loadedHash = null;
    }
    updateEditorBadge();
    renderVersions();
  });
  $("prompt").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && !state.running) runTest();
  });
  $("reset-prompt").addEventListener("click", () => {
    $("prompt").value = state.config.prompt;
    $("name").value = "";
    updateEditorBadge();
    renderVersions();
  });
  $("export").addEventListener("click", exportRuns);
  $("import").addEventListener("change", (e) => {
    if (e.target.files[0]) importRuns(e.target.files[0]);
    e.target.value = "";
  });
  $("clear").addEventListener("click", clearRuns);

  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => {
      state.tab = tab.dataset.tab;
      renderView();
    });
  }

  const tabs = ["overview", "diff", "fields", "cves", "details", "service", "review", "analytics"];
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.running) return stopTest();
    if (e.metaKey || e.ctrlKey || e.altKey || e.target.closest("input, textarea, select")) return;
    const index = Number(e.key) - 1;
    if (tabs[index]) {
      state.tab = tabs[index];
      renderView();
    }
  });

  window.addEventListener("beforeunload", (e) => {
    if (state.running) e.preventDefault();
  });
}

document.addEventListener("themechange", () => {
  if (state.config.models.length) renderAll();
});

UI.shortcuts = [["1 – 7", "Switch tabs"], ["⌘ Enter", "Run the test"], ["Esc", "Stop the test"]];

async function init() {
  await Auth.require("admin");
  Resizer.attach({
    container: document.querySelector(".layout"),
    target: document.querySelector(".sidebar"),
    variable: "--side-width",
    key: "cve-lab.side-width",
    min: 300,
    max: () => document.querySelector(".layout").clientWidth - 420,
  });
  loadState();
  bindEvents();
  await loadConfig();

  const list = versions();
  state.selected = new Set([...state.selected].filter((hash) => list.some((v) => v.hash === hash)));
  if (state.selected.size === 0) for (const v of list) state.selected.add(v.hash);

  renderAll();
}

init();
