"use strict";

const $ = (id) => document.getElementById(id);
const token = new URLSearchParams(location.search).get("token") || "";

function say(text, kind = "error") {
  $("status").textContent = text;
  $("status").className = `status ${kind}`;
}

$("corner").append(Theme.button());
if (!token) say("This link is incomplete: open the link from the e-mail again.");

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if ($("password").value !== $("repeat").value) return say("The passwords do not match");
  $("submit").disabled = true;
  try {
    const response = await fetch("/auth/reset", {
      method: "POST",
      credentials: "same-origin",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({token, password: $("password").value}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) return say(Array.isArray(data.detail) ? data.detail[0]?.msg : data.detail || `Error ${response.status}`);
    say(`${data.detail}. Taking you there…`, "ok");
    history.replaceState(null, "", "/reset.html");
    setTimeout(() => (location.href = "/login.html"), 1800);
  } catch (error) {
    say(`Cannot reach the server: ${error.message}`);
  } finally {
    $("submit").disabled = false;
  }
});
$("password").focus();
