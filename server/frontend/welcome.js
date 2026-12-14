"use strict";

const DEMOS = [
  {
    text: "SQL injection in the login form of Acme Shop 2.3.1 allows remote attackers to read the database.",
    score: "9.8", severity: "Critical", vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", tags: ["CWE-89", "acme/shop ≤ 2.3.1"],
  },
  {
    text: "Stored XSS in the Foo Blog plugin before 1.4.0 for WordPress allows contributors to inject scripts.",
    score: "5.4", severity: "Medium", vector: "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", tags: ["CWE-79", "foo/blog ≤ 1.4.0"],
  },
  {
    text: "Use-after-free in the USB driver of the Linux kernel before 6.1.2 allows local users to gain privileges.",
    score: "7.8", severity: "High", vector: "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", tags: ["CWE-416", "linux/linux_kernel ≤ 6.1.2"],
  },
];

const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const $ = (id) => document.getElementById(id);

function link(href, text, className = "") {
  return Object.assign(document.createElement("a"), {href, textContent: text, className});
}

async function setupNav() {
  const response = await fetch("/auth/me", {credentials: "same-origin"}).catch(() => null);

  if (response && response.ok) {
    Auth.user = await response.json();
    Auth.nav();
    $("actions").replaceChildren(link("/", "Open", "button primary"));
    $("cta").href = "/";
    return;
  }

  document.querySelector(".nav").replaceChildren(
    link("#how", "How it works"),
    MacApp.link(),
    link("/docs", "API"),
    link("/login.html", "Sign in"),
    link("/login.html?mode=register", "Get started", "button primary small"),
    Theme.button(),
  );
}

function showResult(demo) {
  $("demo-score").textContent = demo.score;
  $("demo-sev").textContent = demo.severity;
  $("demo-vector").replaceChildren(...demo.vector.split("/").map((part, i) => {
    const [key, value] = part.split(":");
    const span = document.createElement("span");
    span.style.animationDelay = `${i * 70}ms`;
    span.innerHTML = `<em>${key}:</em>${value}`;
    return span;
  }));
  $("demo-tags").replaceChildren(...demo.tags.map((tag) => Object.assign(document.createElement("span"), {textContent: tag})));
  $("demo-output").classList.add("shown");
}

async function runDemo() {
  for (let i = 0; ; i = (i + 1) % DEMOS.length) {
    const demo = DEMOS[i];
    $("demo-output").classList.remove("shown");
    $("demo-text").textContent = "";
    $("demo-score").textContent = "—";
    $("demo-sev").textContent = "";
    $("demo-vector").replaceChildren();
    $("demo-tags").replaceChildren();

    if (reduced) {
      $("demo-text").textContent = demo.text;
    } else {
      for (const char of demo.text) {
        $("demo-text").textContent += char;
        await sleep(22);
      }
    }

    await sleep(500);
    showResult(demo);
    await sleep(reduced ? 6000 : 3800);
  }
}

function fillMarquee() {
  const items = ["CWE-79", "AV:N", "CWE-89", "PR:L", "CWE-787", "UI:R", "CWE-22", "C:H", "CWE-416", "I:H", "CWE-352", "A:N", "CWE-78", "S:U"];
  const row = items.map((item) => `<span>${item}</span>`).join("");
  $("marquee").innerHTML = row + row;
}

function countUp(node) {
  const target = Number(node.dataset.count);
  if (reduced) {
    node.textContent = target;
    return;
  }
  const started = performance.now();
  const tick = (now) => {
    const t = Math.min(1, (now - started) / 1200);
    node.textContent = Math.round(target * (1 - (1 - t) ** 3));
    if (t < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

// The latest evaluation run, published by scripts/publish_accuracy.py; the numbers in the page are the fallback
async function loadAccuracy() {
  const data = await fetch("/accuracy.json", {cache: "no-store"}).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (!data) return;
  const count = data.count.toLocaleString("en-US");

  const score = $("acc-score");
  score.dataset.count = data.score;
  if ($("accuracy").classList.contains("in")) score.textContent = data.score;
  $("acc-note").textContent = `of 10 fields match NVD on ${count} unseen CVEs from ${data.years}, including attack complexity and scope`;

  $("acc-bars").replaceChildren(...data.fields.map((f) => {
    const bar = document.createElement("div");
    bar.className = "bar";
    bar.style.setProperty("--v", f.value);
    bar.append(Object.assign(document.createElement("span"), {textContent: f.label}), document.createElement("i"),
      Object.assign(document.createElement("b"), {textContent: f.value}));
    return bar;
  }));

  const perfect = Math.round((data.perfect / data.count) * 100);
  $("acc-stats").replaceChildren(...[`${count} CVEs tested`, `${perfect}% with 9–10 fields right`, `${data.avg_seconds.toFixed(1)} s each`]
    .map((text) => Object.assign(document.createElement("span"), {textContent: text})));
  $("acc-stats").hidden = false;
}

function reveal() {
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add("in");
      entry.target.querySelectorAll("[data-count]").forEach(countUp);
      observer.unobserve(entry.target);
    }
  }, {threshold: 0.2});

  document.querySelectorAll(".l-section, .l-cta").forEach((node) => observer.observe(node));
}

function linkMetrics() {
  const code = $("output-code");
  if (!code) return;
  const show = (field) => {
    code.classList.toggle("focus", Boolean(field));
    for (const node of document.querySelectorAll(".m-row, #output-code .ln")) {
      node.classList.toggle("on", Boolean(field) && node.dataset.field === field);
    }
  };
  for (const row of document.querySelectorAll(".m-row")) {
    row.addEventListener("mouseenter", () => show(row.dataset.field));
    row.addEventListener("focus", () => show(row.dataset.field));
    row.addEventListener("mouseleave", () => show(null));
    row.addEventListener("blur", () => show(null));
  }
}

setupNav();
loadAccuracy();
linkMetrics();
fillMarquee();
reveal();
runDemo();

async function setupMacDownload() {
  const info = await MacApp.load();
  if (!info || !info.available) return;
  const button = $("mac-button");
  button.href = info.url;
  button.setAttribute("download", info.file);
  button.textContent = `Download for Mac · ${(info.size / 1024 ** 3).toFixed(1)} GB`;
  $("mac").hidden = false;
}

setupMacDownload();
