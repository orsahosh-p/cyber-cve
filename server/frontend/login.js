"use strict";

const $ = (id) => document.getElementById(id);
let mode = "login";

const MODES = {
  login: {button: "Sign in", path: "/auth/login"},
  register: {button: "Create account", path: "/auth/register"},
  forgot: {button: "Send reset link", path: "/auth/forgot"},
};

function setMode(next) {
  mode = next;
  for (const tab of document.querySelectorAll("[data-mode]")) tab.classList.toggle("active", tab.dataset.mode === mode);
  const forgot = mode === "forgot";
  $("submit").textContent = MODES[mode].button;
  $("username").hidden = forgot;
  $("username").required = !forgot;
  $("username").placeholder = mode === "register" ? "username" : "username or e-mail";
  $("email").hidden = mode === "login";
  $("email").required = mode !== "login";
  $("password").hidden = forgot;
  $("password").required = !forgot;
  $("password").autocomplete = mode === "login" ? "current-password" : "new-password";
  $("password-hint").hidden = mode !== "register";
  $("code").hidden = true;
  $("forgot").textContent = forgot ? "Back to sign in" : "Forgot password?";
  $("intro").hidden = !forgot;
  $("intro").textContent = forgot ? "Enter the e-mail of your account and we will send a link to set a new password." : "";
  say("");
  (forgot ? $("email") : $("username")).focus();
}

function say(text, kind = "error") {
  $("status").textContent = text;
  $("status").className = `status ${text ? kind : ""}`;
}

function body() {
  if (mode === "forgot") return {email: $("email").value};
  if (mode === "register") return {username: $("username").value, email: $("email").value, password: $("password").value};
  return {username: $("username").value, password: $("password").value, code: $("code").value || null};
}

async function submit(event) {
  event.preventDefault();
  $("submit").disabled = true;
  say("");

  try {
    const response = await fetch(MODES[mode].path, {
      method: "POST",
      credentials: "same-origin",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body()),
    });
    const data = await response.json().catch(() => ({}));

    if (response.status === 401 && data.two_factor) {
      $("code").hidden = false;
      $("code").focus();
      say($("code").value ? data.detail : "");
      return;
    }
    if (!response.ok) {
      const detail = Array.isArray(data.detail) ? data.detail[0]?.msg : data.detail;
      say(detail || `Error ${response.status}`);
      return;
    }
    if (mode === "forgot") {
      say(data.detail, "ok");
      return;
    }

    const next = new URLSearchParams(location.search).get("next");
    const safe = next && next.startsWith("/") && !next.startsWith("//") ? next : "/";
    location.href = mode === "register" ? "/account.html?welcome=1" : safe;
  } catch (error) {
    say(`Cannot reach the server: ${error.message}`);
  } finally {
    $("submit").disabled = false;
  }
}

for (const tab of document.querySelectorAll("[data-mode]")) tab.addEventListener("click", () => setMode(tab.dataset.mode));
$("forgot").addEventListener("click", () => setMode(mode === "forgot" ? "login" : "forgot"));
$("form").addEventListener("submit", submit);
$("corner").append(Theme.button());
setMode(new URLSearchParams(location.search).get("mode") === "register" ? "register" : "login");
