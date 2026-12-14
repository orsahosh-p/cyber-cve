"use strict";


const VECTOR = {
  attack_vector: {code: "AV", title: "Attack vector", values: {NETWORK: "N", ADJACENT_NETWORK: "A", LOCAL: "L", PHYSICAL: "P"}},
  attack_complexity: {code: "AC", title: "Complexity", values: {LOW: "L", HIGH: "H"}},
  privileges_required: {code: "PR", title: "Privileges", values: {NONE: "N", LOW: "L", HIGH: "H"}},
  user_interaction: {code: "UI", title: "User interaction", values: {NONE: "N", REQUIRED: "R"}},
  scope: {code: "S", title: "Scope", values: {UNCHANGED: "U", CHANGED: "C"}},
  confidentiality_impact: {code: "C", title: "Confidentiality", values: {NONE: "N", LOW: "L", HIGH: "H"}},
  integrity_impact: {code: "I", title: "Integrity", values: {NONE: "N", LOW: "L", HIGH: "H"}},
  availability_impact: {code: "A", title: "Availability", values: {NONE: "N", LOW: "L", HIGH: "H"}},
};

const SAMPLES = [
  "SQL injection in the login form of Acme Shop 2.3.1 allows remote attackers to read the database via the username parameter.",
  "Stored cross-site scripting in the comments section of the Foo Blog plugin before 1.4.0 for WordPress allows authenticated contributors to inject scripts.",
  "A use-after-free in the USB driver of the Linux kernel before 6.1.2 allows local users to cause a denial of service or gain privileges.",
  "CVE-2021-44228",
];

const state = {chats: [], currentId: null, running: false};

const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

const current = () => state.chats.find((c) => c.id === state.currentId) || null;

function errorText(response, data) {
  return typeof data.detail === "string" ? data.detail : data.detail?.[0]?.msg || `Error ${response.status}`;
}

// Chats live on the server; a chat's messages are fetched the first time it is opened.
async function load() {
  const response = await Auth.fetch("/chats");
  const list = response.ok ? await response.json() : [];
  state.chats = list.map((chat) => ({...chat, messages: null}));
}

function toMessage(m) {
  return {id: m.id, extraction_id: m.id, description: m.data.cve_id || m.description, data: m.data,
    ms: Math.round((m.seconds || 0) * 1000), at: m.created_at, feedback: m.feedback};
}

async function loadMessages(chat) {
  if (chat.messages || chat.loading || typeof chat.id !== "number") return;
  chat.loading = true;
  try {
    const response = await Auth.fetch(`/chats/${chat.id}`);
    const data = await response.json().catch(() => ({}));
    chat.messages = response.ok ? data.messages.map(toMessage) : [];
    if (!response.ok) UI.toast(errorText(response, data), "error");
  } finally {
    chat.loading = false;
  }
}

async function removeChat(chat) {
  if (typeof chat.id === "number") {
    const response = await Auth.fetch(`/chats/${chat.id}`, {method: "DELETE"});
    if (!response.ok && response.status !== 404) {
      UI.toast(errorText(response, await response.json().catch(() => ({}))), "error");
      return;
    }
  }
  state.chats = state.chats.filter((c) => c !== chat);
  if (state.currentId === chat.id) state.currentId = null;
  render();
}

function title(chat) {
  return chat.title || chat.messages?.[0]?.description || "New chat";
}

function vector(data) {
  return Object.entries(VECTOR).map(([field, v]) => `${v.code}:${v.values[data[field]] || "?"}`).join("/");
}

function pretty(value) {
  if (!value) return "Unknown";
  const text = value.toLowerCase().replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

async function copy(text, button) {
  await navigator.clipboard.writeText(text);
  UI.toast("Copied");
  const label = button.textContent;
  button.textContent = "✓";
  setTimeout(() => (button.textContent = label), 1200);
}

function renderChats() {
  $("chats").replaceChildren(...state.chats.map((chat) => h("div", {
    class: `chat-item${chat.id === state.currentId ? " active" : ""}`,
    onclick: () => open(chat.id),
  },
  h("span", {class: "chat-title", title: title(chat)}, title(chat)),
  h("button", {
    class: "icon-btn",
    type: "button",
    title: "Delete",
    onclick: (e) => {
      e.stopPropagation();
      removeChat(chat);
    },
  }, "×"),
  )));
}

function renderThread() {
  const chat = current();
  const thread = $("thread");

  if (chat && !chat.messages) {
    thread.replaceChildren(h("div", {class: "welcome"}, h("div", {class: "typing"}, h("span"), h("span"), h("span"))));
    return;
  }

  if (!chat || chat.messages.length === 0) {
    thread.replaceChildren(h("div", {class: "welcome"},
      h("div", {class: "welcome-mark"}, ">_"),
      h("div", {class: "samples"}, SAMPLES.map((text) => h("button", {
        class: "sample",
        type: "button",
        onclick: () => send(text),
      }, text))),
    ));
    return;
  }

  thread.replaceChildren(...chat.messages.flatMap((m) => [
    h("div", {class: "msg user"}, h("div", {class: "bubble"}, m.description)),
    h("div", {class: "msg bot"}, answer(m)),
  ]));
  thread.scrollTop = thread.scrollHeight;
}

function answer(m) {
  if (m.pending) {
    return h("div", {class: "typing"}, h("span"), h("span"), h("span"));
  }

  if (m.error) {
    return h("div", {class: "result error"},
      h("span", {}, m.error),
      h("button", {class: "ghost small", type: "button", onclick: () => retry(m)}, "Retry"),
    );
  }

  const data = m.data;
  const {description, context, nvd, cve_id: cveId, ...rest} = data;
  const official = nvd ? compareWithNvd(data, nvd) : null;
  const json = JSON.stringify(rest, null, 2);
  const text = vector(data);
  const score = cvssScore(data);
  const fields = context?.fields || {};
  const raw = h("pre", {class: "prompt-view", hidden: true}, json);

  const review = new Set(context?.review || []);
  const metric = (field) => {
    const info = fields[field];
    const share = info && info.of ? info.agree / info.of : null;
    return h("div", {class: `metric${review.has(field) ? " doubt" : ""}`, title: info ? `${info.source === "vote" ? "Similar CVEs" : "Model"} · ${info.agree}/${info.of} similar agree` : ""},
      h("span", {class: "metric-label"}, VECTOR[field].title, review.has(field) ? h("b", {class: "doubt-mark", title: "Low agreement, check this value"}, "?") : null),
      h("span", {class: "metric-value"}, pretty(data[field]),
        official && nvd[field] ? h("span", {class: `nvd-mark${official.fields[field] ? "" : " off"}`,
          title: official.fields[field] ? "Same as the NVD" : `NVD: ${pretty(nvd[field])}`},
        official.fields[field] ? "✓ NVD" : `NVD: ${pretty(nvd[field])}`) : null),
      h("span", {class: "agree"}, h("span", {style: `width: ${share === null ? 0 : share * 100}%`})),
    );
  };

  const cwes = (context?.cwe || data.cwe.map((id) => ({id}))).map((c) => h("a", {
    class: "row-link",
    href: `https://cwe.mitre.org/data/definitions/${c.id.replace(/\D/g, "")}.html`,
    target: "_blank",
    rel: "noopener noreferrer",
  }, h("span", {class: "mono"}, c.id), c.name ? h("span", {class: "muted"}, c.name) : null));

  const products = data.products.map((p) => h("div", {class: "row-link"},
    h("span", {class: "mono"}, `${p.vendor}/${p.product}`),
    h("span", {class: "muted"}, p.version_end ? `≤ ${p.version_end}` : "all versions"),
  ));

  const similar = (context?.similar || []).filter((c) => c.cve_id).map((c) => h("a", {
    class: "row-link",
    href: `https://nvd.nist.gov/vuln/detail/${c.cve_id}`,
    target: "_blank",
    rel: "noopener noreferrer",
  }, h("span", {class: "mono"}, c.cve_id), h("span", {class: "muted"}, `${Math.round(c.similarity * 100)}% · ${c.cwe.join(", ")}`)));

  const section = (label, rows) => rows.length ? h("div", {class: "section"}, h("div", {class: "section-label"}, label), rows) : null;

  return h("div", {class: "result"},
    h("div", {class: "result-head"},
      score ? h("div", {class: `score sev-${score.severity.toLowerCase()}`, title: score.estimated ? "Estimated CVSS 3.1 base score, assuming AC:L and S:U" : "CVSS 3.1 base score"},
        h("strong", {}, score.value.toFixed(1)), h("span", {}, score.severity)) : null,
      h("div", {class: "vector small-vector"}, Object.entries(VECTOR).map(([field, v], i) => [
        i ? h("span", {class: "vector-sep"}, "/") : null,
        h("span", {class: "vector-part", title: `${v.title}: ${pretty(data[field])}`},
          h("span", {class: "vector-key"}, `${v.code}:`), v.values[data[field]] || "?"),
      ])),
    ),
    context?.confidence != null ? h("div", {class: "confidence", title: "How many similar CVEs agree with the answer"},
      h("span", {}, "confidence"), h("i", {}, h("span", {style: `width: ${context.confidence * 100}%`})), h("b", {}, `${Math.round(context.confidence * 100)}%`)) : null,
    official ? h("a", {
      class: "nvd-summary",
      href: `https://nvd.nist.gov/vuln/detail/${cveId}`,
      target: "_blank",
      rel: "noopener noreferrer",
      title: "Open the official NVD record",
    }, h("span", {class: "mono"}, cveId), h("span", {}, official.total
      ? `${official.matched} of ${official.total} fields match the NVD` : "The NVD has not scored this CVE yet")) : null,
    h("div", {class: "metrics"}, Object.keys(VECTOR).map(metric)),
    section("CWE", cwes),
    section("Products", products),
    section("Similar", similar),
    raw,
    h("div", {class: "result-actions"},
      h("span", {class: "muted"}, `${(m.ms / 1000).toFixed(1)} s`),
      h("button", {class: "icon-btn", type: "button", title: "Copy vector", onclick: (e) => copy(text, e.currentTarget)}, "⧉"),
      h("button", {class: "icon-btn", type: "button", title: "JSON", onclick: () => (raw.hidden = !raw.hidden)}, "{ }"),
      h("button", {class: "icon-btn", type: "button", title: "Copy JSON", onclick: (e) => copy(json, e.currentTarget)}, "⎘"),
      h("button", {class: "icon-btn pdf-btn", type: "button", title: "Download PDF report", onclick: (e) => downloadReport(m, e.currentTarget)}, "PDF"),
      m.feedback
        ? h("span", {class: "muted feedback-sent"}, "✓ correction sent")
        : h("button", {class: "icon-btn", type: "button", title: "Correct the answer", onclick: (e) => openEditor(m, e.currentTarget.closest(".result"))}, "✎"),
    ),
  );
}

// How the answer compares with the official NVD record, field by field (only fields the NVD has).
function compareWithNvd(data, nvd) {
  const fields = {};
  for (const field of Object.keys(VECTOR)) {
    if (nvd[field]) fields[field] = data[field] === nvd[field];
  }
  if (nvd.cwe?.length) fields.cwe = data.cwe.some((c) => nvd.cwe.includes(c));
  if (nvd.products?.length) {
    const key = (p) => `${p.vendor}/${p.product}`;
    fields.products = data.products.some((p) => nvd.products.some((q) => key(q) === key(p)));
  }
  const values = Object.values(fields);
  return {fields, matched: values.filter(Boolean).length, total: values.length};
}

async function downloadReport(m, button) {
  button.disabled = true;
  try {
    const {description, ...result} = m.data;
    const response = await Auth.fetch("/report", {method: "POST", body: JSON.stringify({description: m.description, result})});
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      UI.toast(typeof body.detail === "string" ? body.detail : `Error ${response.status}`, "error");
      return;
    }
    const name = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") || "")?.[1] || "cve-report.pdf";
    const url = URL.createObjectURL(await response.blob());
    const link = h("a", {href: url, download: name});
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    UI.toast("Report downloaded");
  } finally {
    button.disabled = false;
  }
}

function openEditor(m, card) {
  const data = m.data;
  const selects = Object.entries(VECTOR).map(([field, v]) => {
    const select = h("select", {name: field}, Object.keys(v.values).map((value) => h("option", {value, selected: data[field] === value}, pretty(value))));
    return h("label", {class: "metric"}, h("span", {class: "metric-label"}, v.title), select);
  });
  const cwe = h("input", {type: "text", value: data.cwe.join(", "), placeholder: "CWE-79"});
  const products = h("textarea", {rows: Math.max(2, data.products.length), placeholder: "vendor/product <= version"},
    data.products.map((p) => `${p.vendor}/${p.product}${p.version_end ? ` <= ${p.version_end}` : ""}`).join("\n"));
  const status = h("span", {class: "muted"});

  const editor = h("form", {class: "editor-card", onsubmit: async (e) => {
    e.preventDefault();
    const answer = {
      cwe: cwe.value.split(/[,\s]+/).filter(Boolean).map((c) => c.toUpperCase().startsWith("CWE-") ? c.toUpperCase() : `CWE-${c}`),
      products: products.value.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
        const [name, version] = line.split("<=").map((part) => part.trim());
        const [vendor, product] = name.includes("/") ? name.split("/") : [name, name];
        return {vendor: vendor.trim(), product: product.trim(), version_end: version || null};
      }),
      ...Object.fromEntries(selects.map((label) => {
        const select = label.querySelector("select");
        return [select.name, select.value];
      })),
    };
    const {description, context, ...original} = data;
    const response = await Auth.fetch("/feedback", {method: "POST", body: JSON.stringify({
      description: m.description, answer, original, extraction_id: m.extraction_id ?? null,
    })});
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      status.textContent = typeof body.detail === "string" ? body.detail : body.detail?.[0]?.msg || `Error ${response.status}`;
      return;
    }
    m.feedback = true;
    render();
  }},
  h("div", {class: "metrics"}, selects),
  h("label", {class: "section"}, h("span", {class: "section-label"}, "CWE"), cwe),
  h("label", {class: "section"}, h("span", {class: "section-label"}, "Products"), products),
  h("div", {class: "editor-actions"},
    h("button", {class: "primary small", type: "submit"}, "Send"),
    h("button", {class: "ghost small", type: "button", onclick: () => editor.remove()}, "Cancel"),
    status,
  ));

  card.querySelector(".editor-card")?.remove();
  card.append(editor);
  editor.scrollIntoView({behavior: "smooth", block: "nearest"});
}

const WEIGHTS = {
  attack_vector: {NETWORK: 0.85, ADJACENT_NETWORK: 0.62, LOCAL: 0.55, PHYSICAL: 0.2},
  attack_complexity: {LOW: 0.77, HIGH: 0.44},
  privileges: {UNCHANGED: {NONE: 0.85, LOW: 0.62, HIGH: 0.27}, CHANGED: {NONE: 0.85, LOW: 0.68, HIGH: 0.5}},
  user_interaction: {NONE: 0.85, REQUIRED: 0.62},
  impact: {NONE: 0, LOW: 0.22, HIGH: 0.56},
};

const roundUp = (x) => Math.ceil(Math.round(x * 100000) / 10000) / 10;

function cvssScore(data) {
  const estimated = !data.attack_complexity || !data.scope;
  const scope = data.scope || "UNCHANGED";
  const av = WEIGHTS.attack_vector[data.attack_vector];
  const ac = WEIGHTS.attack_complexity[data.attack_complexity || "LOW"];
  const pr = WEIGHTS.privileges[scope]?.[data.privileges_required];
  const ui = WEIGHTS.user_interaction[data.user_interaction];
  const [c, i, a] = ["confidentiality_impact", "integrity_impact", "availability_impact"].map((f) => WEIGHTS.impact[data[f]]);
  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "CHANGED" ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  const value = impact <= 0 ? 0 : roundUp(Math.min((scope === "CHANGED" ? 1.08 : 1) * (impact + exploitability), 10));
  const severity = value === 0 ? "None" : value < 4 ? "Low" : value < 7 ? "Medium" : value < 9 ? "High" : "Critical";
  return {value, severity, estimated};
}

function render() {
  renderChats();
  renderThread();
}

async function open(id) {
  state.currentId = id;
  render();
  $("description").focus();
  const chat = current();
  if (chat && !chat.messages) {
    await loadMessages(chat);
    if (state.currentId === id) render();
  }
}

function newChat() {
  state.currentId = null;
  render();
  $("description").focus();
}

async function extract(chat, message) {
  message.pending = true;
  message.error = null;
  render();

  try {
    const body = {description: message.description, chat_id: typeof chat.id === "number" ? chat.id : null};
    const response = await Auth.fetch("/extract", {method: "POST", body: JSON.stringify(body)});
    const data = await response.json().catch(() => ({}));

    if (response.ok) {
      const {extraction_id, chat_id, ...result} = data;
      message.data = result;
      message.extraction_id = extraction_id;
      message.ms = Math.round((performance.now() - message.started));
      if (chat_id && chat.id !== chat_id) {
        if (state.currentId === chat.id) state.currentId = chat_id;
        chat.id = chat_id;
      }
      chat.updated_at = new Date().toISOString();
      state.chats = [chat, ...state.chats.filter((c) => c !== chat)];
    } else {
      message.error = errorText(response, data);
    }
  } catch (error) {
    message.error = `Cannot reach the server: ${error.message}`;
  } finally {
    message.pending = false;
    render();
  }
}

async function send(text) {
  const description = (text ?? $("description").value).trim();
  if (!description || state.running) return;

  let chat = current();
  if (!chat) {
    // a draft until the server answers with the new chat's id
    chat = {id: `draft-${crypto.randomUUID()}`, title: description, messages: []};
    state.chats.unshift(chat);
    state.currentId = chat.id;
  }
  if (!chat.messages) await loadMessages(chat);

  const message = {id: crypto.randomUUID(), description, at: new Date().toISOString(), started: performance.now()};
  chat.messages.push(message);
  $("description").value = "";
  resize();

  setRunning(true);
  await extract(chat, message);
  setRunning(false);
}

async function retry(message) {
  const chat = current();
  if (state.running || !chat) return;
  message.started = performance.now();
  setRunning(true);
  await extract(chat, message);
  setRunning(false);
}

function setRunning(running) {
  state.running = running;
  $("send").disabled = running;
}

function resize() {
  const box = $("description");
  box.style.height = "auto";
  box.style.height = `${Math.min(box.scrollHeight, 220)}px`;
}

UI.shortcuts = [["/", "Focus the input"], ["Enter", "Send"], ["Shift Enter", "New line"]];

async function init() {
  await Auth.require();
  Resizer.attach({
    container: document.querySelector(".chat"),
    target: document.querySelector(".chat-side"),
    variable: "--chat-side",
    key: "cve-lab.chat-side",
    min: 160,
    max: () => Math.min(520, innerWidth - 420),
  });
  await load();
  render();
  if (state.chats[0]) await open(state.chats[0].id);

  $("composer").addEventListener("submit", (e) => {
    e.preventDefault();
    send();
  });
  $("description").addEventListener("input", resize);
  $("description").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      send();
    }
  });
  $("new-chat").addEventListener("click", newChat);
  document.addEventListener("keydown", (e) => {
    if (e.target.closest("input, textarea")) return;
    if (e.key === "/") {
      e.preventDefault();
      $("description").focus();
    }
  });
  $("description").focus();
}

init();
