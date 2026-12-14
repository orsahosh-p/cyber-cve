"use strict";

const MAX_ITEMS = 1000;
const state = {descriptions: [], jobs: [], openId: null, timer: null};
const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "style") node.setAttribute("style", value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child !== null && child !== undefined && child !== false) node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

function setStatus(text, isError = false) {
  $("status").textContent = text;
  $("status").className = isError ? "status error" : "status";
}

async function errorText(response) {
  const data = await response.json().catch(() => ({}));
  return typeof data.detail === "string" ? data.detail : data.detail?.[0]?.msg || `Error ${response.status}`;
}

function splitText(text) {
  const blocks = text.split(/\n\s*\n/).map((b) => b.replace(/\s+/g, " ").trim()).filter(Boolean);
  if (blocks.length > 1) return blocks;
  return text.split("\n").map((line) => line.trim()).filter(Boolean);
}

function parseCsv(text) {
  const rows = [];
  let row = [], cell = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') quoted = false;
      else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") { row.push(cell); cell = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const header = rows[0]?.map((c) => c.trim().toLowerCase()) || [];
  const column = Math.max(0, header.indexOf("description"));
  return rows.slice(header.includes("description") ? 1 : 0).map((r) => (r[column] || "").trim()).filter(Boolean);
}

function parseFile(name, text) {
  const lower = name.toLowerCase();
  const pick = (item) => (typeof item === "string" ? item : item?.description || "").trim();
  if (lower.endsWith(".jsonl")) return text.split("\n").filter((l) => l.trim()).map((l) => pick(JSON.parse(l))).filter(Boolean);
  if (lower.endsWith(".json")) return [].concat(JSON.parse(text)).map(pick).filter(Boolean);
  if (lower.endsWith(".csv")) return parseCsv(text);
  return splitText(text);
}

function updateCount() {
  state.descriptions = splitText($("input").value);
  const n = state.descriptions.length;
  $("count").textContent = n ? `${n} description${n === 1 ? "" : "s"}${n > MAX_ITEMS ? ` · max ${MAX_ITEMS}` : ""}` : "";
  $("start").disabled = n === 0 || n > MAX_ITEMS;
}

async function loadFile(file) {
  try {
    const items = parseFile(file.name, await file.text());
    $("input").value = items.join("\n\n");
    updateCount();
    setStatus("");
  } catch (error) {
    setStatus(`Cannot read ${file.name}: ${error.message}`, true);
  }
}

async function start() {
  $("start").disabled = true;
  const response = await Auth.fetch("/jobs", {method: "POST", body: JSON.stringify({descriptions: state.descriptions})}).catch(() => null);
  if (!response) return;
  if (!response.ok) {
    setStatus(await errorText(response), true);
    updateCount();
    return;
  }
  const job = await response.json();
  $("input").value = "";
  updateCount();
  setStatus("");
  state.openId = job.id;
  await refresh();
}

function fmtDate(iso) {
  return iso ? new Date(iso).toLocaleString(undefined, {dateStyle: "short", timeStyle: "short"}) : "";
}

function renderJobs() {
  if (!state.jobs.length) {
    $("jobs").replaceChildren(h("p", {class: "muted"}, "—"));
    return;
  }
  $("jobs").replaceChildren(...state.jobs.map((job) => h("div", {
    class: `job${job.id === state.openId ? " active" : ""}`,
    onclick: () => openJob(job.id),
  },
  h("span", {class: `job-status ${job.status}`}, job.status),
  h("span", {class: "job-progress"}, h("i", {style: `width: ${job.progress * 100}%`})),
  h("span", {class: "mono"}, `${job.done + job.errors}/${job.total}`),
  job.errors ? h("span", {class: "muted mono"}, `${job.errors} err`) : h("span"),
  h("span", {class: "muted"}, fmtDate(job.created_at)),
  )));
}

async function openJob(id) {
  state.openId = id;
  renderJobs();
  const response = await Auth.fetch(`/jobs/${id}`);
  if (!response.ok) return;
  renderDetail(await response.json());
}

function vector(r) {
  const short = {NETWORK: "N", ADJACENT_NETWORK: "A", LOCAL: "L", PHYSICAL: "P", NONE: "N", LOW: "L", HIGH: "H", REQUIRED: "R", UNCHANGED: "U", CHANGED: "C"};
  const parts = [["AV", "attack_vector"], ["AC", "attack_complexity"], ["PR", "privileges_required"], ["UI", "user_interaction"],
    ["S", "scope"], ["C", "confidentiality_impact"], ["I", "integrity_impact"], ["A", "availability_impact"]];
  return parts.map(([code, field]) => `${code}:${short[r[field]] || "?"}`).join("/");
}

function renderDetail(job) {
  const running = job.status === "queued" || job.status === "running";
  const download = (format) => h("a", {class: "button ghost small", href: `/jobs/${job.id}/export?format=${format}`, download: `job-${job.id}.${format}`}, format.toUpperCase());

  $("detail").hidden = false;
  $("detail").replaceChildren(
    h("div", {class: "card-head"},
      h("h2", {}, `Job ${job.id}`),
      h("div", {class: "toolbar"},
        running ? h("button", {class: "ghost small danger", type: "button", onclick: () => cancel(job.id)}, "Cancel") : null,
        download("csv"), download("json"),
      ),
    ),
    h("div", {class: "table-wrap"}, h("table", {class: "batch-table"},
      h("thead", {}, h("tr", {}, h("th", {}, "#"), h("th", {}, "Description"), h("th", {}, "Vector"), h("th", {}, "CWE"), h("th", {}, "Products"), h("th", {}, ""))),
      h("tbody", {}, job.items.map((item, i) => h("tr", {class: item.status},
        h("td", {class: "mono muted"}, i + 1),
        h("td", {class: "desc", title: item.description}, item.description),
        item.result
          ? [h("td", {class: "mono"}, vector(item.result)), h("td", {class: "mono"}, item.result.cwe.join(" ")),
            h("td", {class: "mono"}, item.result.products.map((p) => `${p.vendor}/${p.product}`).join(", ")),
            h("td", {}, h("a", {class: "pdf-link", href: `/jobs/${job.id}/items/${i}/report`, download: "", title: "PDF report"}, "PDF"))]
          : h("td", {colspan: 4, class: "muted"}, item.error || item.status),
      ))),
    )),
  );
}

async function cancel(id) {
  if (!(await UI.confirm("Items not processed yet will be skipped.", {title: "Cancel this job?", confirm: "Cancel job", danger: true}))) return;
  await Auth.fetch(`/jobs/${id}`, {method: "DELETE"});
  await refresh();
}

async function refresh() {
  const response = await Auth.fetch("/jobs").catch(() => null);
  if (!response || !response.ok) return;
  state.jobs = await response.json();
  renderJobs();
  if (state.openId) await openJob(state.openId);

  clearTimeout(state.timer);
  if (state.jobs.some((j) => j.status === "queued" || j.status === "running")) state.timer = setTimeout(refresh, 2000);
}

async function init() {
  const user = await Auth.require();
  $("input").addEventListener("input", updateCount);
  $("file").addEventListener("change", (e) => {
    if (e.target.files[0]) loadFile(e.target.files[0]);
    e.target.value = "";
  });
  $("input").addEventListener("dragover", (e) => e.preventDefault());
  $("input").addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer.files[0]) loadFile(e.dataTransfer.files[0]);
  });
  $("start").addEventListener("click", start);
  await refresh();
}

init();
