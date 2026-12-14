"use strict";

const Theme = {
  key: "cve-lab.theme",

  get() {
    return localStorage.getItem(Theme.key) || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  },

  apply(theme = Theme.get()) {
    document.documentElement.dataset.theme = theme;
    const canvas = document.getElementById("rain");
    canvas?.getContext("2d").clearRect(0, 0, canvas.width, canvas.height);
    document.dispatchEvent(new CustomEvent("themechange", {detail: theme}));
  },

  toggle() {
    const next = Theme.get() === "light" ? "dark" : "light";
    localStorage.setItem(Theme.key, next);
    Theme.apply(next);
  },

  button() {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ghost small theme-toggle";
    const label = () => (button.textContent = Theme.get() === "light" ? "☾" : "☀");
    label();
    button.title = "Theme";
    button.addEventListener("click", () => {
      Theme.toggle();
      label();
    });
    return button;
  },
};

Theme.apply();

const Auth = {
  user: null,

  async fetch(path, options = {}) {
    const response = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers: {"Content-Type": "application/json", ...(options.headers || {})},
    });
    if (response.status === 401) {
      Auth.toLogin();
      throw new Error("Sign in first");
    }
    return response;
  },

  toLogin() {
    const path = location.pathname;
    location.href = path === "/" || path === "/index.html" ? "/welcome.html" : `/login.html?next=${encodeURIComponent(path)}`;
  },

  async require(role) {
    const response = await fetch("/auth/me", {credentials: "same-origin"}).catch(() => null);
    if (!response || !response.ok) {
      Auth.toLogin();
      return new Promise(() => {});
    }
    Auth.user = await response.json();
    if (role && Auth.user.role !== role) {
      location.href = "/";
      return new Promise(() => {});
    }
    Auth.nav();
    document.body.classList.remove("pending");
    return Auth.user;
  },

  nav() {
    const nav = document.querySelector(".nav");
    const user = Auth.user;
    const links = [["/", "Extractor"], ["/batch.html", "Batch"], ["/account.html", "Account"]];
    if (user.role === "admin") links.push(["/admin.html", "Admin"]);

    const here = location.pathname === "/index.html" ? "/" : location.pathname;
    nav.replaceChildren(...links.map(([href, text]) => {
      const link = el("a", {href, class: href === here ? "active" : ""}, text);
      if (href === here) link.setAttribute("aria-current", "page");
      return link;
    }));
    nav.append(MacApp.link(), Theme.button(), Auth.userMenu());

    const menu = el("button", {type: "button", class: "ghost small menu-toggle", title: "Menu", "aria-expanded": "false"}, "☰");
    menu.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      menu.setAttribute("aria-expanded", String(open));
    });
    nav.before(menu);
    Auth.banner();
  },

  userMenu() {
    const user = Auth.user;
    const wrap = el("div", {class: "user-menu"});
    const button = el("button", {type: "button", class: "ghost small user-button", "aria-haspopup": "menu", "aria-expanded": "false"},
      user.username);
    const signOut = el("button", {type: "button", role: "menuitem"}, "Sign out");
    const panel = el("div", {class: "user-panel", role: "menu", hidden: ""},
      el("div", {class: "user-panel-head"}, el("b", {}, user.username), el("span", {}, user.email || "no e-mail yet")),
      el("a", {href: "/account.html", role: "menuitem"}, "Account and security"),
      el("a", {href: "/docs", role: "menuitem", target: "_blank", rel: "noopener"}, "API documentation"),
      user.role === "admin" ? el("a", {href: "/admin.html", role: "menuitem"}, "Admin") : null,
      signOut,
    );
    const toggle = (open) => {
      panel.hidden = !open;
      button.setAttribute("aria-expanded", String(open));
    };
    button.addEventListener("click", (e) => {
      e.stopPropagation();
      toggle(panel.hidden);
    });
    document.addEventListener("click", (e) => {
      if (!wrap.contains(e.target)) toggle(false);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") toggle(false);
    });
    signOut.addEventListener("click", async () => {
      await fetch("/auth/logout", {method: "POST", credentials: "same-origin"});
      location.href = "/welcome.html";
    });
    wrap.append(button, panel);
    return wrap;
  },

  // A reminder on every page while the account still needs something before it can extract.
  banner() {
    const user = Auth.user;
    if (location.pathname === "/account.html") return;
    let text = null;
    if (user.must_change_password) text = "You signed in with a temporary password: choose your own first.";
    else if (user.role !== "admin" && !user.email) text = "Add an e-mail address to start using the extractor.";
    else if (user.role !== "admin" && !user.email_verified) text = `Confirm your e-mail: open the link we sent to ${user.email}.`;
    if (!text) return;
    document.querySelector(".topbar")?.after(el("div", {class: "app-banner", role: "status"}, el("span", {}, text),
      el("a", {href: "/account.html"}, "Open account")));
  },
};

// The Mac app (.dmg), free to download without an account; the link hides itself while none is published
const MacApp = {
  info: null,
  load() {
    MacApp.info ??= fetch("/downloads/mac").then((r) => (r.ok ? r.json() : null)).catch(() => null);
    return MacApp.info;
  },
  link(className = "") {
    const link = el("a", {href: "/downloads/mac", class: `mac-link ${className}`.trim(), hidden: ""}, "Download for Mac");
    MacApp.load().then((info) => {
      if (!info || !info.available) return link.remove();
      link.href = info.url;
      link.setAttribute("download", info.file);
      link.textContent = `Download for Mac · ${(info.size / 1024 ** 3).toFixed(1)} GB`;
      link.hidden = false;
    });
    return link;
  },
};

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) if (child !== null && child !== undefined) node.append(child);
  return node;
}

const Resizer = {
  attach({container, target, variable, key, min, max}) {
    const handle = document.createElement("div");
    handle.className = "resizer";
    handle.tabIndex = 0;
    handle.title = "Drag to resize, double-click to reset";
    handle.setAttribute("role", "separator");
    handle.setAttribute("aria-orientation", "vertical");
    container.append(handle);

    const set = (px) => {
      const value = Math.round(Math.max(min, Math.min(max(), px)));
      container.style.setProperty(variable, `${value}px`);
      return value;
    };
    const store = (value) => localStorage.setItem(key, String(value));

    const saved = Number(localStorage.getItem(key));
    if (saved) set(saved);

    handle.addEventListener("pointerdown", (event) => {
      event.preventDefault();
      handle.setPointerCapture(event.pointerId);
      const startX = event.clientX;
      const startWidth = target.getBoundingClientRect().width;
      let last = startWidth;
      document.body.classList.add("resizing");

      const move = (e) => (last = set(startWidth + e.clientX - startX));
      const up = () => {
        store(last);
        document.body.classList.remove("resizing");
        handle.removeEventListener("pointermove", move);
        handle.removeEventListener("pointerup", up);
        handle.removeEventListener("pointercancel", up);
      };

      handle.addEventListener("pointermove", move);
      handle.addEventListener("pointerup", up);
      handle.addEventListener("pointercancel", up);
    });

    handle.addEventListener("dblclick", () => {
      localStorage.removeItem(key);
      container.style.removeProperty(variable);
    });

    handle.addEventListener("keydown", (event) => {
      const step = event.shiftKey ? 64 : 16;
      const delta = {ArrowLeft: -step, ArrowRight: step}[event.key];
      if (!delta) return;
      event.preventDefault();
      store(set(target.getBoundingClientRect().width + delta));
    });

    addEventListener("resize", () => {
      const current = Number(localStorage.getItem(key));
      if (current) set(current);
    });
  },
};

const UI = {
  el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  },

  toast(text, kind = "info") {
    let box = document.querySelector(".toasts");
    if (!box) {
      box = UI.el("div", "toasts");
      box.setAttribute("role", "status");
      box.setAttribute("aria-live", "polite");
      document.body.append(box);
    }
    const toast = UI.el("div", `toast ${kind}`, text);
    box.append(toast);
    setTimeout(() => toast.classList.add("out"), 3200);
    setTimeout(() => toast.remove(), 3600);
  },

  dialog({title, text, value, input, confirm = "OK", cancel = "Cancel", danger = false}) {
    return new Promise((resolve) => {
      const backdrop = UI.el("div", "modal-backdrop");
      const box = UI.el("div", "modal");
      box.setAttribute("role", "dialog");
      box.setAttribute("aria-modal", "true");
      if (title) box.append(UI.el("h3", "", title));
      if (text) box.append(UI.el("p", "muted", text));

      if (value) {
        const row = UI.el("div", "key-row");
        const code = UI.el("code", "key", value);
        const copy = UI.el("button", "ghost small", "Copy");
        copy.type = "button";
        copy.addEventListener("click", async () => {
          await navigator.clipboard.writeText(value);
          copy.textContent = "Copied";
        });
        row.append(code, copy);
        box.append(row);
      }

      let field = null;
      if (input) {
        field = UI.el("input");
        field.type = input.type || "text";
        field.placeholder = input.placeholder || "";
        field.autocomplete = input.autocomplete || "off";
        box.append(field);
      }

      const actions = UI.el("div", "modal-actions");
      const ok = UI.el("button", danger ? "primary danger-fill" : "primary", confirm);
      ok.type = "button";
      actions.append(ok);
      if (cancel) {
        const no = UI.el("button", "ghost", cancel);
        no.type = "button";
        no.addEventListener("click", () => close(false));
        actions.append(no);
      }
      box.append(actions);
      backdrop.append(box);
      document.body.append(backdrop);
      (field || ok).focus();

      const onKey = (e) => {
        if (e.key === "Escape") close(false);
        if (e.key === "Enter") close(true);
      };
      function close(result) {
        document.removeEventListener("keydown", onKey, true);
        backdrop.remove();
        resolve(result && field ? field.value : result);
      }
      ok.addEventListener("click", () => close(true));
      backdrop.addEventListener("click", (e) => e.target === backdrop && close(false));
      document.addEventListener("keydown", onKey, true);
    });
  },

  confirm(text, options = {}) {
    return UI.dialog({text, confirm: options.confirm || "Confirm", danger: options.danger, title: options.title});
  },

  shortcuts: [],

  help() {
    if (document.querySelector(".modal-backdrop")) return;
    const rows = [["?", "Shortcuts"], ...UI.shortcuts];
    const list = UI.el("div", "shortcut-list");
    for (const [key, label] of rows) {
      const row = UI.el("div", "shortcut");
      row.append(UI.el("kbd", "", key), UI.el("span", "", label));
      list.append(row);
    }
    const backdrop = UI.el("div", "modal-backdrop");
    const box = UI.el("div", "modal");
    box.append(UI.el("h3", "", "Shortcuts"), list);
    backdrop.append(box);
    document.body.append(backdrop);
    const close = (e) => {
      if (e.type === "click" || e.key === "Escape" || e.key === "?") {
        backdrop.remove();
        document.removeEventListener("keydown", close, true);
        e.preventDefault();
      }
    };
    backdrop.addEventListener("click", close);
    setTimeout(() => document.addEventListener("keydown", close, true));
  },
};

document.addEventListener("keydown", (e) => {
  if (e.key === "?" && !e.target.closest?.("input, textarea, select")) UI.help();
});

(() => {
  if (document.querySelector('link[rel="icon"]')) return;
  const icon = document.createElement("link");
  icon.rel = "icon";
  icon.href = "/favicon.svg";
  document.head.append(icon);
})();
