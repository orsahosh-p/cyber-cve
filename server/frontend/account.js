"use strict";

const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined) node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

function fmtShort(iso) {
  return iso ? new Date(iso).toLocaleString(undefined, {dateStyle: "short", timeStyle: "short"}) : "—";
}

function setStatus(text, isError = false) {
  $("status").textContent = text;
  $("status").className = isError ? "status error" : "status";
}

async function errorText(response) {
  const data = await response.json().catch(() => ({}));
  return Array.isArray(data.detail) ? data.detail[0]?.msg : data.detail || `Error ${response.status}`;
}

const params = new URLSearchParams(location.search);

function notice(title, text, ...actions) {
  return h("div", {class: "notice", role: "status"}, h("strong", {}, title), h("span", {class: "grow"}, text), ...actions);
}

function renderNotices(user) {
  const items = [];
  const flash = {
    "email=confirmed": ["Confirmed", "Your e-mail address is confirmed. You can use the extractor now."],
    "email=invalid": ["Link expired", "This confirmation link is invalid or was already used. Send a new one below."],
    "welcome=1": ["Welcome", "We sent a confirmation link to your e-mail. Open it to start extracting."],
  };
  for (const [key, [title, text]] of Object.entries(flash)) {
    const [name, value] = key.split("=");
    if (params.get(name) === value) items.push(notice(title, text));
  }
  if (user.must_change_password) {
    items.push(notice("Action needed", "You signed in with a temporary password. Choose your own before using the service.",
      h("button", {class: "primary small", type: "button", onclick: () => togglePassword(true)}, "Change password")));
  }
  if (!user.email && user.role !== "admin") {
    items.push(notice("Add e-mail", "An e-mail address is needed to use the extractor and to reset a forgotten password.",
      h("button", {class: "primary small", type: "button", onclick: () => toggleEmail(true)}, "Add e-mail")));
  } else if (user.email && !user.email_verified && params.get("email") !== "confirmed" && !params.has("welcome")) {
    items.push(notice("Confirm e-mail", `Open the link we sent to ${user.email}.`,
      h("button", {class: "ghost small", type: "button", onclick: resendLink}, "Resend link")));
  }
  $("notices").replaceChildren(...items);
  if (params.size) history.replaceState(null, "", "/account.html");
}

async function resendLink() {
  const response = await Auth.fetch("/auth/me/email/verify", {method: "POST"});
  UI.toast(response.ok ? "Confirmation link sent" : await errorText(response), response.ok ? undefined : "error");
}

function toggleEmail(show) {
  $("email-form").reset();
  $("email-form").hidden = !show;
  $("email-open").hidden = show;
  if (show) $("new-email").focus();
}

async function changeEmail(event) {
  event.preventDefault();
  const response = await Auth.fetch("/auth/me/email", {
    method: "POST",
    body: JSON.stringify({email: $("new-email").value, password: $("email-password").value}),
  });
  if (!response.ok) return UI.toast(await errorText(response), "error");
  toggleEmail(false);
  UI.toast("Saved. Open the link we sent to confirm the address");
  await refresh();
}

async function endSessions() {
  if (!(await UI.confirm("Every other browser and device will have to sign in again.", {title: "Sign out other devices?", confirm: "Sign out"}))) return;
  const response = await Auth.fetch("/auth/me/sessions/end", {method: "POST"});
  UI.toast(response.ok ? "Other devices are signed out" : await errorText(response), response.ok ? undefined : "error");
  loadActivity();
}

function render(user) {
  $("username").textContent = user.username;
  $("role").textContent = user.role;
  renderNotices(user);
  $("email-meta").textContent = user.email || "No e-mail yet";
  $("email-state").textContent = user.email ? (user.email_verified ? "confirmed" : "not confirmed") : "missing";
  $("email-resend").hidden = !user.email || user.email_verified;
  $("email-open").textContent = user.email ? "Change" : "Add";

  const kpi = (label, value) => h("div", {class: "kpi"}, h("div", {class: "kpi-label"}, label), h("div", {class: "kpi-value"}, value));
  $("usage").replaceChildren(
    kpi("Requests", user.usage.requests),
    kpi("Avg time", user.usage.avg_seconds === null ? "—" : `${user.usage.avg_seconds.toFixed(1)} s`),
    kpi("Today", user.quota.limit ? `${user.quota.used} / ${user.quota.limit}` : `${user.quota.used}`),
  );

  $("tfa-state").textContent = user.two_factor ? "on" : "off";
  $("tfa-toggle").textContent = user.two_factor ? "Disable" : "Enable";

  $("key-create").textContent = user.has_api_key ? "Regenerate" : "Create";
  $("key-meta").textContent = user.api_key
    ? `created ${fmtShort(user.api_key.created_at)} · last used ${user.api_key.last_used_at ? fmtShort(user.api_key.last_used_at) : "never"}`
    : "";
  $("key-revoke").hidden = !user.has_api_key;
  if (!$("key").dataset.fresh) {
    $("key").replaceChildren(h("p", {class: "muted mono"}, user.has_api_key ? "cve_••••••••" : "—"));
  }
}

function showKey(key) {
  $("key").dataset.fresh = "1";
  const copy = h("button", {
    class: "ghost small",
    type: "button",
    onclick: async () => {
      await navigator.clipboard.writeText(key);
      copy.textContent = "Copied";
    },
  }, "Copy");

  $("key").replaceChildren(
    h("div", {class: "key-row"}, h("code", {class: "key"}, key), copy),
    h("pre", {class: "prompt-view"},
      `curl -X POST ${location.origin}/extract \\\n  -H "X-API-Key: ${key}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"description": "..."}'`),
  );
}

async function refresh() {
  const response = await Auth.fetch("/auth/me");
  Auth.user = await response.json();
  render(Auth.user);
}

async function createKey() {
  if (Auth.user.has_api_key && !(await UI.confirm("The old key will stop working.", {title: "Regenerate the key?", confirm: "Regenerate"}))) return;
  const response = await Auth.fetch("/auth/me/api-key", {method: "POST"});
  if (!response.ok) return setStatus(await errorText(response), true);
  showKey((await response.json()).api_key);
  await refresh();
}

async function revokeKey() {
  if (!(await UI.confirm("Scripts using it will stop working.", {title: "Revoke the API key?", confirm: "Revoke", danger: true}))) return;
  await Auth.fetch("/auth/me/api-key", {method: "DELETE"});
  delete $("key").dataset.fresh;
  await refresh();
}

async function changePassword(event) {
  event.preventDefault();
  const response = await Auth.fetch("/auth/me/password", {
    method: "POST",
    body: JSON.stringify({old_password: $("old-password").value, new_password: $("new-password").value}),
  }).catch(() => null);

  if (!response) return;
  if (!response.ok) return setStatus(await errorText(response), true);

  togglePassword(false);
  UI.toast("Password changed");
  await refresh();
}

const ACTIONS = {
  login: "Signed in", login_failed: "Failed sign-in", logout: "Signed out", register: "Account created",
  password_changed: "Password changed", api_key_created: "API key created", api_key_revoked: "API key revoked",
  two_factor_enabled: "Two-factor on", two_factor_disabled: "Two-factor off", password_reset: "Password reset",
  password_reset_requested: "Reset link requested", email_verified: "E-mail confirmed", email_changed: "E-mail changed",
  sessions_ended: "Other devices signed out", checkout_started: "Upgrade started", plan_changed: "Plan changed",
  report_created: "PDF report",
  role_changed: "Role changed", user_disabled: "Account disabled", user_enabled: "Account enabled",
  job_created: "Batch started", feedback_approved: "Correction approved", feedback_rejected: "Correction rejected",
};

async function loadActivity() {
  const response = await Auth.fetch("/auth/me/activity");
  const items = response.ok ? await response.json() : [];
  $("activity").replaceChildren(...(items.length ? items.slice(0, 8).map((e) => h("div", {class: "activity-row"},
    h("span", {}, ACTIONS[e.action] || e.action),
    h("span", {class: "muted mono"}, e.ip || ""),
    h("span", {class: "muted"}, new Date(e.at).toLocaleString(undefined, {dateStyle: "short", timeStyle: "short"})),
  )) : [h("p", {class: "muted"}, "—")]));
}

async function toggleTwoFactor() {
  const enabling = !Auth.user.two_factor;
  $("tfa-form").hidden = false;
  $("tfa-toggle").hidden = true;
  $("tfa-password").hidden = enabling;
  $("tfa-setup").replaceChildren();

  if (enabling) {
    const response = await Auth.fetch("/auth/me/2fa/setup", {method: "POST"});
    if (!response.ok) return setStatus(await errorText(response), true);
    const {secret, uri} = await response.json();
    $("tfa-setup").replaceChildren(
      h("p", {class: "muted"}, "Add this key to an authenticator app, then enter the code."),
      h("div", {class: "key-row"}, h("code", {class: "key"}, secret.match(/.{1,4}/g).join(" "))),
      h("p", {class: "muted mono tfa-uri"}, uri),
    );
  }
  $("tfa-code").focus();
}

function closeTwoFactor() {
  $("tfa-form").reset();
  $("tfa-form").hidden = true;
  $("tfa-toggle").hidden = false;
}

async function confirmTwoFactor(event) {
  event.preventDefault();
  const enabling = !Auth.user.two_factor;
  const response = await Auth.fetch(`/auth/me/2fa/${enabling ? "enable" : "disable"}`, {
    method: "POST",
    body: JSON.stringify(enabling ? {code: $("tfa-code").value} : {password: $("tfa-password").value, code: $("tfa-code").value}),
  });
  if (!response.ok) return setStatus(await errorText(response), true);
  closeTwoFactor();
  UI.toast(enabling ? "Two-factor enabled" : "Two-factor disabled");
  await refresh();
  await loadActivity();
}

async function deleteAccount() {
  const password = await UI.dialog({
    title: "Delete the account?",
    text: "Your chats, jobs and pending corrections are deleted. This cannot be undone.",
    input: {type: "password", placeholder: "password", autocomplete: "current-password"},
    confirm: "Delete",
    danger: true,
  });
  if (!password) return;
  const response = await Auth.fetch("/auth/me", {method: "DELETE", body: JSON.stringify({password})}).catch(() => null);
  if (!response) return;
  if (!response.ok) return UI.toast(await errorText(response), "error");
  location.href = "/welcome.html";
}

function togglePassword(show) {
  $("password-form").reset();
  $("password-form").hidden = !show;
  $("password-open").hidden = show;
  setStatus("");
  if (show) $("old-password").focus();
}

async function init() {
  const user = await Auth.require();
  render(user);
  $("email-form").addEventListener("submit", changeEmail);
  $("email-open").addEventListener("click", () => toggleEmail(true));
  $("email-cancel").addEventListener("click", () => toggleEmail(false));
  $("email-resend").addEventListener("click", resendLink);
  $("sessions-end").addEventListener("click", endSessions);
  if (user.must_change_password) togglePassword(true);
  $("key-create").addEventListener("click", createKey);
  $("key-revoke").addEventListener("click", revokeKey);
  $("password-form").addEventListener("submit", changePassword);
  $("password-open").addEventListener("click", () => togglePassword(true));
  $("tfa-toggle").addEventListener("click", toggleTwoFactor);
  $("delete-account").addEventListener("click", deleteAccount);
  $("tfa-cancel").addEventListener("click", closeTwoFactor);
  $("tfa-form").addEventListener("submit", confirmTwoFactor);
  loadActivity();
  $("password-cancel").addEventListener("click", () => togglePassword(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("password-form").hidden) togglePassword(false);
  });
}

init();
