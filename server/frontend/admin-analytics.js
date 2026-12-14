"use strict";

// Analytics tab of the admin page: site activity from the database and live server load.
// Uses h(), svg(), emptyState() and the formatters from admin.js.

const analytics = {days: 30, user: "", action: "", timer: null, box: null};

const fmtNum = (value) => (value === null || value === undefined ? "—" : Number(value).toLocaleString());
const fmtDay = (iso) => new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, {month: "short", day: "numeric", timeZone: "UTC"});
const fmtClock = (t) => new Date(t * 1000).toLocaleTimeString(undefined, {hour: "2-digit", minute: "2-digit"});

function viewAnalytics() {
  const box = h("div", {class: "service analytics"}, emptyState("Loading…"));
  analytics.box = box;
  loadAnalytics(box);
  return box;
}

async function getJson(path) {
  const response = await Auth.fetch(path);
  if (!response.ok) throw new Error(`${path}: ${response.status}`);
  return response.json();
}

async function loadAnalytics(box) {
  try {
    const [report, system, users, actions] = await Promise.all([
      getJson(`/admin/analytics?days=${analytics.days}`),
      getJson("/admin/system"),
      getJson("/admin/users"),
      getJson("/admin/audit/actions"),
    ]);
    if (state.tab !== "analytics") return;
    const load = h("div", {class: "card", id: "an-load"}, loadCard(system));
    const feed = h("div", {class: "card"}, feedCard(users, actions));
    box.replaceChildren(periodBar(box), kpiRow(report.totals, report.days), load, ...activityCards(report), feed);
    startLoadTimer(system.interval);
  } catch (error) {
    box.replaceChildren(emptyState(`Cannot load analytics: ${error.message}`));
  }
}

function startLoadTimer(seconds) {
  clearInterval(analytics.timer);
  analytics.timer = setInterval(async () => {
    const card = document.getElementById("an-load");
    if (state.tab !== "analytics" || !card || document.hidden) {
      if (state.tab !== "analytics") clearInterval(analytics.timer);
      return;
    }
    try {
      card.replaceChildren(...loadCard(await getJson("/admin/system")));
    } catch {
      // keep the last picture; the next tick tries again
    }
  }, Math.max(5, seconds) * 1000);
}

function periodBar(box) {
  return h("div", {class: "an-toolbar"},
    h("div", {class: "seg", role: "group", "aria-label": "Period"}, [7, 30, 90].map((days) => h("button", {
      type: "button",
      class: days === analytics.days ? "active" : "",
      "aria-pressed": String(days === analytics.days),
      onclick: () => {
        analytics.days = days;
        loadAnalytics(box);
      },
    }, `${days} days`))),
    h("span", {class: "muted mono"}, "UTC days"),
    h("button", {class: "ghost small", type: "button", onclick: () => loadAnalytics(box)}, "Refresh"),
  );
}

function tile(label, value, sub) {
  return h("div", {class: "kpi"}, h("div", {class: "kpi-label"}, label), h("div", {class: "kpi-value"}, value),
    sub ? h("div", {class: "kpi-sub"}, h("span", {}, sub)) : null);
}

function kpiRow(t, days) {
  return h("div", {class: "kpis kpis-6"},
    tile("Users", fmtNum(t.users), `+${fmtNum(t.new_users)} in ${days} days`),
    tile("Active today", fmtNum(t.active_today), `${fmtNum(t.active_7d)} in 7 days`),
    tile(`Active · ${days} d`, fmtNum(t.active_period), "signed in or extracted"),
    tile("Extractions", fmtNum(t.extractions), `${fmtNum(t.extractions_today)} today`),
    tile("Model / CVE", fmtSec(t.avg_seconds), `${fmtNum(t.jobs)} batches · ${fmtNum(t.job_items)} items`),
    tile("Failed sign-ins", fmtNum(t.failed_logins_24h), `last 24 h · ${fmtNum(t.pending_reviews)} reviews pending`),
  );
}

// ------------------------------------------------------------------ server load

function loadCard(s) {
  const series = s.series || [];
  const cores = s.cpu_count ? `${s.cpu_count} cores` : "";
  const load = s.load?.[0] !== null && s.load?.[0] !== undefined ? `load ${s.load.map((v) => v.toFixed(2)).join(" · ")}` : cores;
  const queue = s.jobs ? `${fmtNum(s.jobs.queued_items)} queued · ${fmtNum(s.jobs.running_items)} running` : "—";

  return [
    h("div", {class: "card-head"},
      h("div", {}, h("h2", {}, "Server load"), h("p", {}, `Live, sampled every ${s.interval} s; the charts show the last hour`)),
      h("span", {class: "live-dot", title: "Updates by itself"}, "live")),
    h("div", {class: "kpis kpis-5"},
      tile("CPU", fmtPct(s.cpu), load),
      tile("Memory", fmtPct(s.memory.percent), `${fmtNum(s.memory.used_mb)} of ${fmtNum(s.memory.total_mb)} MB`),
      tile("Service process", `${fmtNum(Math.round(s.process.rss_mb))} MB`, `${s.process.threads} threads · CPU ${fmtPct(s.process.cpu)}`),
      tile("Disk", fmtPct(s.disk.percent), `${s.disk.free_gb} GB free`),
      tile("Batch queue", fmtNum((s.jobs?.queued_items || 0) + (s.jobs?.running_items || 0)), queue),
    ),
    series.length < 2
      ? h("p", {class: "muted an-note"}, "Collecting samples… the charts appear after the first minute.")
      : h("div", {class: "an-grid an-grid-3"},
        miniLine("CPU, %", series, "cpu", {max: 100, fmt: (v) => `${Math.round(v)}%`}),
        miniLine("Requests per minute", series, "rpm", {fmt: (v) => `${v.toFixed(1)} / min`}),
        miniLine("Service memory, MB", series, "process_mb", {fmt: (v) => `${Math.round(v)} MB`}),
      ),
  ];
}

// ------------------------------------------------------------------ activity from the database

function activityCards(r) {
  const daily = r.daily;
  const charts = h("div", {class: "an-grid an-grid-2"},
    chartCard("Extractions per day", `${fmtNum(r.totals.extractions)} in ${r.days} days`,
      barChart(daily, "extractions", (d) => `${fmtNum(d.extractions)} extractions`)),
    chartCard("Active users per day", "signed in, extracted or used the API",
      barChart(daily, "active_users", (d) => `${fmtNum(d.active_users)} active`)),
    chartCard("Sign-ins per day", `${fmtNum(sum(daily, "registrations"))} new accounts`,
      barChart(daily, "logins", (d) => `${fmtNum(d.logins)} sign-ins · ${fmtNum(d.registrations)} new`)),
    chartCard("Failed sign-ins per day", "wrong password, 2FA code or locked account",
      barChart(daily, "failed_logins", (d) => `${fmtNum(d.failed_logins)} failed`)),
  );

  const users = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Most active users"), h("span", {class: "muted"}, `${r.days} days`)),
    r.top_users.length ? h("div", {class: "table-wrap"}, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "User"), h("th", {class: "num"}, "Extractions"), h("th", {class: "num"}, "Avg time"),
        h("th", {class: "num"}, "Last day"))),
      h("tbody", {}, r.top_users.map((u) => h("tr", {class: "clickable", title: "Show this user's actions", onclick: () => filterFeed(u.username, "")},
        h("td", {class: "mono"}, u.username),
        h("td", {class: "num"}, fmtNum(u.extractions)),
        h("td", {class: "num"}, fmtSec(u.avg_seconds)),
        h("td", {class: "num"}, fmtDay(u.last_day)),
      ))),
    )) : h("p", {class: "muted"}, "No extractions in this period."),
  );

  const actions = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Actions"), h("span", {class: "muted"}, `${r.days} days`)),
    meters(r.actions.map((a) => ({label: a.action.replaceAll("_", " "), value: a.count, onclick: () => filterFeed("", a.action)}))),
  );

  const severity = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Severity of results"), h("span", {class: "muted"}, sourcesText(r.sources))),
    meters(r.severity.map((s) => ({label: s.severity, value: s.count}))),
  );

  const cwe = h("div", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Most common CWE"), h("span", {class: "muted"}, "in the history")),
    meters(r.top_cwe.map((c) => ({label: c.cwe, value: c.count, mono: true}))),
  );

  return [charts, h("div", {class: "an-grid an-grid-2"}, users, actions), h("div", {class: "an-grid an-grid-2"}, severity, cwe)];
}

function sourcesText(sources) {
  return sources.length ? sources.map((s) => `${s.source} ${fmtNum(s.count)}`).join(" · ") : "";
}

function sum(rows, key) {
  return rows.reduce((total, row) => total + (row[key] || 0), 0);
}

function chartCard(title, sub, chart) {
  return h("div", {class: "card"}, h("div", {class: "card-head"}, h("div", {}, h("h2", {}, title), h("p", {}, sub))), chart);
}

function meters(items) {
  if (!items.length || items.every((i) => !i.value)) return h("p", {class: "muted"}, "Nothing in this period.");
  const max = Math.max(...items.map((i) => i.value), 1);
  return h("div", {class: "meters"}, items.map((i) => h("div", {
    class: `meter${i.onclick ? " clickable" : ""}`,
    onclick: i.onclick || null,
    title: i.onclick ? "Show these actions" : null,
  },
  h("span", {class: i.mono ? "mono" : ""}, i.label),
  h("i", {}, h("b", {style: {width: `${i.value ? Math.max(1, (i.value / max) * 100) : 0}%`}})),
  h("span", {class: "num mono"}, fmtNum(i.value)),
  )));
}

// ------------------------------------------------------------------ charts

const tip = (() => {
  let node = null;
  return {
    show(event, text) {
      if (!node) {
        node = h("div", {class: "chart-tip", role: "tooltip"});
        document.body.append(node);
      }
      node.replaceChildren(...[text].flat());
      node.hidden = false;
      const x = Math.min(event.clientX + 14, innerWidth - node.offsetWidth - 8);
      node.style.left = `${x}px`;
      node.style.top = `${event.clientY - node.offsetHeight - 12}px`;
    },
    hide() {
      if (node) node.hidden = true;
    },
  };
})();

function niceMax(value) {
  if (value <= 4) return 4;
  const power = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 2.5, 5, 10].find((s) => s * power * 4 >= value) * power;
  return step * 4;
}

function axis(chart, W, L, R, T, B, H, max, fmt) {
  for (const v of [0, max / 2, max]) {
    const y = T + (H - T - B) * (1 - v / max);
    chart.append(svg("line", {class: v === 0 ? "axis" : "gridline", x1: L, x2: W - R, y1: y, y2: y}));
    chart.append(svg("text", {class: "tick", x: L - 6, y: y + 3, "text-anchor": "end"}, fmt(v)));
  }
}

function barChart(rows, key, label) {
  const W = 560, H = 190, L = 34, R = 6, T = 10, B = 24;
  const max = niceMax(Math.max(...rows.map((r) => r[key]), 0));
  const chart = svg("svg", {class: "an-chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label(rows.at(-1))});
  axis(chart, W, L, R, T, B, H, max, (v) => fmtNum(Math.round(v)));

  const slot = (W - L - R) / rows.length;
  const width = Math.max(1.5, Math.min(18, slot - 2));
  rows.forEach((row, i) => {
    const x = L + slot * i + (slot - width) / 2;
    const height = ((H - T - B) * row[key]) / max;
    const y = H - B - height;
    const r = Math.min(4, width / 2, height);
    if (row[key] > 0) {
      chart.append(svg("path", {class: "bar-mark",
        d: `M${x},${H - B} V${y + r} Q${x},${y} ${x + r},${y} H${x + width - r} Q${x + width},${y} ${x + width},${y + r} V${H - B} Z`}));
    }
    const hit = svg("rect", {class: "hit", x: L + slot * i, y: T, width: slot, height: H - T - B});
    hit.addEventListener("mousemove", (e) => tip.show(e, [h("b", {}, fmtDay(row.day)), " · ", label(row)]));
    hit.addEventListener("mouseleave", tip.hide);
    chart.append(hit);
  });

  const ticks = rows.length <= 7 ? rows.map((_, i) => i) : [0, Math.floor((rows.length - 1) / 2), rows.length - 1];
  for (const i of ticks) {
    chart.append(svg("text", {class: "tick", x: L + slot * i + slot / 2, y: H - 6, "text-anchor": "middle"}, fmtDay(rows[i].day)));
  }
  return h("div", {class: "an-chart-wrap"}, chart);
}

function miniLine(title, series, key, {max, fmt}) {
  const W = 360, H = 130, L = 40, R = 6, T = 10, B = 22;
  const top = max || niceMax(Math.max(...series.map((s) => s[key]), 0));
  const chart = svg("svg", {class: "an-chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${title}: ${fmt(series.at(-1)[key])}`});
  axis(chart, W, L, R, T, B, H, top, (v) => (top <= 10 ? v.toFixed(1) : fmtNum(Math.round(v))));

  const t0 = series[0].t, t1 = series.at(-1).t || t0 + 1;
  const x = (t) => L + ((W - L - R) * (t - t0)) / Math.max(t1 - t0, 1);
  const y = (v) => T + (H - T - B) * (1 - Math.min(v, top) / top);
  chart.append(svg("polyline", {class: "line-mark", points: series.map((s) => `${x(s.t)},${y(s[key])}`).join(" ")}));
  const last = series.at(-1);
  chart.append(svg("circle", {class: "line-end", cx: x(last.t), cy: y(last[key]), r: 3.5}));
  chart.append(svg("text", {class: "tick", x: L, y: H - 5}, fmtClock(t0)));
  chart.append(svg("text", {class: "tick", x: W - R, y: H - 5, "text-anchor": "end"}, fmtClock(last.t)));

  const cross = svg("line", {class: "crosshair", x1: 0, x2: 0, y1: T, y2: H - B, visibility: "hidden"});
  const dot = svg("circle", {class: "line-end", r: 4, visibility: "hidden"});
  chart.append(cross, dot);
  const hit = svg("rect", {class: "hit", x: L, y: T, width: W - L - R, height: H - T - B});
  hit.addEventListener("mousemove", (e) => {
    const box = chart.getBoundingClientRect();
    const px = ((e.clientX - box.left) / box.width) * W;
    const s = series.reduce((best, p) => (Math.abs(x(p.t) - px) < Math.abs(x(best.t) - px) ? p : best), series[0]);
    for (const node of [cross, dot]) node.setAttribute("visibility", "visible");
    cross.setAttribute("x1", x(s.t));
    cross.setAttribute("x2", x(s.t));
    dot.setAttribute("cx", x(s.t));
    dot.setAttribute("cy", y(s[key]));
    tip.show(e, [h("b", {}, fmtClock(s.t)), " · ", fmt(s[key])]);
  });
  hit.addEventListener("mouseleave", () => {
    for (const node of [cross, dot]) node.setAttribute("visibility", "hidden");
    tip.hide();
  });
  chart.append(hit);

  return h("div", {class: "an-mini"},
    h("div", {class: "an-mini-head"}, h("span", {}, title), h("b", {class: "mono"}, fmt(last[key]))),
    h("div", {class: "an-chart-wrap"}, chart));
}

// ------------------------------------------------------------------ user actions

function feedCard(users, actions) {
  const userSelect = h("select", {class: "inline-select", "aria-label": "User",
    onchange: (e) => filterFeed(e.target.value, analytics.action)},
  h("option", {value: ""}, "All users"),
  users.map((u) => h("option", {value: u.username, selected: u.username === analytics.user}, u.username)));
  const actionSelect = h("select", {class: "inline-select", "aria-label": "Action",
    onchange: (e) => filterFeed(analytics.user, e.target.value)},
  h("option", {value: ""}, "All actions"),
  actions.map((a) => h("option", {value: a, selected: a === analytics.action}, a.replaceAll("_", " "))));

  const list = h("div", {id: "an-feed"}, emptyState("Loading…"));
  loadFeed(list);
  return [
    h("div", {class: "card-head"}, h("div", {}, h("h2", {}, "User actions"), h("p", {}, "The latest 100 entries of the audit log")),
      h("div", {class: "an-filters"}, userSelect, actionSelect)),
    list,
  ];
}

function filterFeed(user, action) {
  analytics.user = user;
  analytics.action = action;
  const card = document.getElementById("an-feed")?.closest(".card");
  if (!card) return;
  for (const select of card.querySelectorAll("select")) {
    select.value = select.getAttribute("aria-label") === "User" ? user : action;
  }
  loadFeed(document.getElementById("an-feed"));
  card.scrollIntoView({behavior: "smooth", block: "start"});
}

async function loadFeed(list) {
  const query = new URLSearchParams({limit: "100"});
  if (analytics.user) query.set("user", analytics.user);
  if (analytics.action) query.set("action", analytics.action);
  try {
    const entries = await getJson(`/admin/audit?${query}`);
    list.replaceChildren(entries.length ? h("div", {class: "table-wrap"}, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Time"), h("th", {}, "User"), h("th", {}, "Action"), h("th", {}, "IP"), h("th", {}, "Details"))),
      h("tbody", {}, entries.map((e) => h("tr", {},
        h("td", {class: "mono muted"}, fmtDate(e.at)),
        h("td", {class: "mono"}, e.user || "—"),
        h("td", {}, e.action.replaceAll("_", " ")),
        h("td", {class: "muted mono"}, e.ip || ""),
        h("td", {class: "muted"}, e.details ? Object.entries(e.details).map(([k, v]) => `${k}: ${v}`).join(", ") : ""),
      ))),
    )) : h("p", {class: "muted"}, "No actions match."));
  } catch (error) {
    list.replaceChildren(emptyState(`Cannot load actions: ${error.message}`));
  }
}
