"use strict";

const $ = (id) => document.getElementById(id);
const LABELS = {
  attack_vector: "Attack vector", attack_complexity: "Complexity", privileges_required: "Privileges",
  user_interaction: "User interaction", scope: "Scope", confidentiality_impact: "Confidentiality",
  integrity_impact: "Integrity", availability_impact: "Availability",
};

let api = null;
let ready = false;
let busy = false;
let current = null;
let pending = null;      // text that arrived from the Service while an extraction was running
let maxLength = 5000;
let lastSeconds = 4;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c != null) node.append(c);
  return node;
}

const pretty = (v) => (v ? v.replace(/_/g, " ").toLowerCase() : "—");

function setMessage(text) {
  $("message").hidden = !text;
  $("message").textContent = text || "";
}

function updateCount() {
  const n = $("input").value.length;
  $("count").textContent = n ? `${n} / ${maxLength}` : "";
  $("run").disabled = busy || !ready || !n;
  $("paste").disabled = busy || !ready;
}

// ---------- recent ----------

async function loadRecent() {
  const items = await api.recent();
  const list = $("recent");
  list.replaceChildren();
  if (!items.length) {
    list.append(el("li", { class: "none" }, "Nothing yet"));
    return;
  }
  for (const item of items) {
    const li = el("li", { title: item.title, onclick: () => openItem(item.id) },
      el("span", { class: "t" }, item.title),
      el("span", { class: "s" }, item.score != null ? item.score.toFixed(1) : "—"));
    if (current && current.id === item.id) li.classList.add("active");
    list.append(li);
  }
}

async function openItem(id) {
  const item = await api.open(id);
  if (item) {
    showCard(item);
    loadRecent();
  }
}

// ---------- extraction ----------

let timer = null;

function startProgress() {
  const started = Date.now();
  const expected = Math.max(lastSeconds, 2) * 1000;
  $("progress").hidden = false;
  $("empty").hidden = true;
  const bar = document.querySelector(".bar span");
  timer = setInterval(() => {
    const share = Math.min((Date.now() - started) / expected, 0.95);
    bar.style.width = `${share * 100}%`;
    $("progress-text").textContent = `Extracting on this Mac… ${((Date.now() - started) / 1000).toFixed(1)} s`;
  }, 100);
}

function stopProgress() {
  clearInterval(timer);
  $("progress").hidden = true;
  document.querySelector(".bar span").style.width = "0";
}

async function extract(text) {
  text = (text || "").trim();
  if (!text || busy) return;
  if (!ready) {
    pending = text;
    setMessage("The model is still loading, the text will run as soon as it is ready.");
    return;
  }
  busy = true;
  setMessage("");
  $("card").hidden = true;
  updateCount();
  startProgress();
  try {
    const res = await api.extract(text);
    if (res.ok) {
      lastSeconds = res.item.seconds;
      showCard(res.item);
      loadRecent();
    } else {
      setMessage(res.error);
      if (!current) $("empty").hidden = false;
    }
  } finally {
    stopProgress();
    busy = false;
    updateCount();
    if (pending) {
      const next = pending;
      pending = null;
      $("input").value = next;
      updateCount();
      extract(next);
    }
  }
}

function showCard(item) {
  current = item;
  $("empty").hidden = true;
  const a = item.answer;
  const cmp = item.compare || {};
  const mark = (k) => (k in cmp ? (cmp[k] ? " ✓" : " ≠") : "");
  const cweId = (a.cwe || [])[0];

  const cells = Object.entries(LABELS).map(([k, label]) =>
    el("div", { class: "cell" },
      el("div", { class: "k" }, label),
      el("div", { class: "v" }, pretty(a[k]),
        item.review.includes(k) ? el("span", { class: "flag" }, " check") : null,
        mark(k) ? el("span", { class: "flag", title: "compared with the NVD" }, mark(k)) : null)));

  const products = (a.products || []).map((p) =>
    el("span", {}, `${p.vendor} / ${p.product}${p.version_end ? " ≤ " + p.version_end : ""}`));

  let nvd = null;
  if (item.nvd) {
    const keys = Object.keys(cmp);
    const same = keys.filter((k) => cmp[k]).length;
    nvd = el("div", { class: "nvd" }, el("b", {}, `${same} of ${keys.length}`),
      ` fields match the NVD for ${item.cve_id} (✓ same, ≠ different).`);
  }

  $("card").replaceChildren(
    el("div", { class: "head" },
      el("div", {},
        el("div", { class: "score" }, item.score != null ? item.score.toFixed(1) : "—"),
        el("div", { class: "sev" }, item.severity || "not scored")),
      el("div", { class: "cwe" },
        el("b", {}, (cweId || "—") + mark("cwe")),
        el("div", {}, (cweId && item.cwe_names[cweId]) || ""))),
    el("div", { class: "vec", title: "CVSS 3.1 vector" }, item.vector),
    el("div", { class: "grid" }, cells),
    products.length ? el("div", { class: "products" }, el("div", { class: "k" }, "Products" + mark("products")), products) : null,
    nvd,
    el("div", { class: "desc" }, item.description),
    el("div", { class: "foot" },
      el("button", { class: "btn", type: "button", onclick: () => copy(JSON.stringify({ cve_id: item.cve_id, ...a, cvss: item.score, vector: item.vector }, null, 2), "JSON") }, "Copy JSON"),
      el("button", { class: "btn", type: "button", onclick: () => copy(item.vector, "Vector") }, "Copy vector"),
      el("button", { class: "btn", type: "button", onclick: () => savePdf(item.id) }, "Save PDF"),
      el("span", { class: "muted" }, `${item.seconds} s · local`)),
  );
  $("card").hidden = false;
}

async function copy(text, what) {
  await api.copy(text);
  setMessage(`${what} copied.`);
  setTimeout(() => setMessage(""), 1500);
}

async function savePdf(id) {
  const res = await api.save_pdf(id);
  if (res.ok) setMessage(`Saved to ${res.path}`);
  else if (!res.cancelled) setMessage(res.error);
}

async function pasteAndExtract() {
  const text = await api.clipboard();
  if (!text.trim()) {
    setMessage("The clipboard has no text. Copy a description first.");
    return;
  }
  $("input").value = text.trim();
  updateCount();
  extract(text);
}

// ---------- called from Python ----------

window.modelReady = () => {
  ready = true;
  $("status").className = "status ready";
  $("status-text").textContent = "Model ready · offline";
  updateCount();
  if (pending) {
    const next = pending;
    pending = null;
    setMessage("");
    extract(next);
  }
};

window.modelFailed = (error) => {
  $("status").className = "status failed";
  $("status-text").textContent = "Model failed to load";
  setMessage(error);
};

window.fromService = (text) => {
  $("input").value = text.trim();
  updateCount();
  if (busy) {
    pending = text;
    setMessage("Queued: it runs when the current extraction is done.");
  } else {
    extract(text);
  }
};

// ---------- start ----------

async function init() {
  api = window.pywebview.api;
  const status = await api.status();
  maxLength = status.max_length;
  $("input").maxLength = maxLength;
  if (status.ready) window.modelReady();
  loadRecent();
  updateCount();
}

$("input").addEventListener("input", updateCount);
$("run").addEventListener("click", () => extract($("input").value));
$("paste").addEventListener("click", pasteAndExtract);
$("clear").addEventListener("click", async () => {
  await api.clear();
  current = null;
  $("card").hidden = true;
  $("empty").hidden = false;
  loadRecent();
});
document.addEventListener("keydown", (e) => {
  if (e.metaKey && e.key === "Enter") { e.preventDefault(); extract($("input").value); }
  if (e.metaKey && e.shiftKey && e.key.toLowerCase() === "v") { e.preventDefault(); pasteAndExtract(); }
});

if (window.pywebview && window.pywebview.api) init();
else window.addEventListener("pywebviewready", init);
