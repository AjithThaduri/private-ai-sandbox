// Entry point: decides which screen to show and wires the views together.

import { api, onSessionEnded } from "./api.js";
import { $ } from "./dom.js";
import { ROLE } from "./labels.js";
import { startSeal } from "./seal.js";
import { enterAsk, initAsk, resetAsk } from "./views/ask.js";
import { initAudit, loadAudit } from "./views/audit.js";
import { initBoundary, loadBoundary } from "./views/boundary.js";
import { initLogin, showLogin } from "./views/login.js";

let profile = null;

const VIEWS = {
  ask: () => enterAsk(profile),
  audit: loadAudit,
  boundary: loadBoundary,
};

function allowedViews(p) {
  const v = [];
  if (p.permissions.includes("query_documents")) v.push("ask");
  if (p.permissions.includes("view_audit")) v.push("audit");
  v.push("boundary");
  return v;
}

function go(view) {
  document.querySelectorAll(".tab").forEach((t) => {
    const on = t.dataset.view === view;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
  });
  Object.keys(VIEWS).forEach((v) => { $(`view-${v}`).hidden = v !== view; });
  VIEWS[view]();
}

function signedIn(p) {
  profile = p;
  $("screen-login").hidden = true;
  $("screen-app").hidden = false;
  $("user-name").textContent = p.display_name;
  $("user-initials").textContent = p.display_name.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  $("user-role").textContent = ROLE[p.role] || p.role;
  const views = allowedViews(p);
  document.querySelectorAll(".tab").forEach((t) => { t.hidden = !views.includes(t.dataset.view); });
  go(views[0]);
}

function signedOut(message, tone = "error") {
  profile = null;
  resetAsk();
  showLogin(message, tone);
}

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => go(t.dataset.view)));
// Keyboard: arrow keys move between tabs, Home and End jump to the first and last.
document.querySelector(".tabs").addEventListener("keydown", (ev) => {
  const tabs = [...document.querySelectorAll(".tab:not([hidden])")];
  const i = tabs.indexOf(document.activeElement);
  const target = {
    ArrowRight: (i + 1) % tabs.length,
    ArrowLeft: (i + tabs.length - 1) % tabs.length,
    Home: 0,
    End: tabs.length - 1,
  }[ev.key];
  if (target === undefined) return;
  ev.preventDefault();
  tabs[target].focus();
  go(tabs[target].dataset.view);
});
$("seal-pill").addEventListener("click", () => go("boundary"));
$("logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" });
  signedOut("You signed out.", "info");
});
onSessionEnded(() => { if (profile) signedOut("Your session ended. Sign in again."); });

initLogin(signedIn);
initAsk();
initAudit();
initBoundary();
startSeal();

const me = await api("/api/me");
if (me.ok) signedIn(me.body); else showLogin();
