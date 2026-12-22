// Sign-in screen: the form, and returning to it after sign-out or session end.

import { api } from "../api.js";
import { $ } from "../dom.js";

export function initLogin(onSignedIn) {
  const form = $("login-form");
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const user = $("login-user").value.trim();
    const pass = $("login-pass").value;
    const err = $("login-error");
    err.dataset.tone = "error";
    if (!user || !pass) { err.textContent = "Enter your username and password."; return; }
    const btn = $("login-btn");
    btn.disabled = true;
    btn.textContent = "Signing in…";
    let r;
    try {
      r = await api("/api/login", { method: "POST", body: { username: user, password: pass } });
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign in";
      $("login-pass").value = "";
    }
    if (r.ok) { err.textContent = ""; onSignedIn(r.body); }
    else err.textContent = r.body.error || "Sign-in failed.";
  });
  // Demo account picker: fills the username only; the password is always typed.
  document.querySelectorAll(".account").forEach((b) => b.addEventListener("click", () => {
    $("login-user").value = b.dataset.user;
    $("login-pass").focus();
  }));
}

export function showLogin(message = "", tone = "error") {
  $("screen-app").hidden = true;
  $("screen-login").hidden = false;
  $("login-user").value = "";
  $("login-error").textContent = message;
  $("login-error").dataset.tone = tone;
  $("login-user").focus();
}
