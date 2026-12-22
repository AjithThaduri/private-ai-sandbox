// Sandbox: what the app tried, from inside, and what the kernel did about it.

import { api } from "../api.js";
import { $, h } from "../dom.js";
import { ago } from "../format.js";
import { INFO_PROBES, PROBE_GROUPS } from "../labels.js";
import { refreshSeal } from "../seal.js";

export function initBoundary() {
  $("boundary-refresh").addEventListener("click", async () => {
    const b = $("boundary-refresh");
    b.disabled = true;
    b.textContent = "Checking…";
    try {
      await loadBoundary();
    } finally {
      b.disabled = false;
      b.textContent = "Run checks now";
    }
  });
}

export async function loadBoundary() {
  const r = await api("/api/security");
  if (!r.ok) {
    $("boundary").replaceChildren(h("p", { class: "form-error", text: r.body.error || "Sandbox status is unavailable." }));
    return;
  }
  const s = r.body;
  $("b-interval").textContent = s.reattestation_interval_s;
  $("boundary").replaceChildren(enclosure(s), attempts(s.live));
  $("model-card").replaceChildren(modelCard(s));
  refreshSeal();
}

function enclosure(s) {
  const live = s.live;
  const proc = (name, pid, sandboxed, note) => h("div", { class: "proc", "data-ok": String(sandboxed) },
    h("span", { class: "proc-name", text: name }),
    h("span", { class: "proc-state", text: sandboxed ? "Sandboxed by the kernel" : "NOT sandboxed" }),
    h("span", { class: "proc-note", text: `${note}, process ${pid ?? "not running"}` }));
  return h("div", { class: "enclosure", "data-ok": String(live.egress_blocked && live.filesystem_confined) },
    h("div", { class: "enclosure-label", text: "Inside the sandbox" }),
    h("div", { class: "procs" },
      proc("Assistant app", live.pid, live.kernel_sandboxed, `Accepts connections on ${s.listen} only`),
      h("span", { class: "link", "aria-hidden": "true" }),
      proc("Local model", s.llm.pid, s.llm.kernel_sandboxed, "Reachable only through a private socket")),
    h("p", { class: "enclosure-foot", text: `Last checked ${ago(live.checked_at)}.` }));
}

function attempts(live) {
  const byId = Object.fromEntries(live.probes.concat(live.filesystem).map((p) => [p.id, p]));
  const groups = PROBE_GROUPS.map((g) => {
    const items = Object.entries(g.probes).filter(([k]) => byId[k]).map(([k, label]) => attempt(label, byId[k]));
    return h("section", { class: "attempt-group" }, h("h2", { text: `Tried to ${g.title.toLowerCase()}` }), h("ul", {}, items));
  });
  const info = Object.entries(INFO_PROBES).filter(([k]) => byId[k]).map(([k, label]) =>
    h("p", { class: "attempt-info" }, `${label}: `, h("span", { text: byId[k].blocked ? "failed, as expected" : "succeeded" }),
      ". This only supports the resolver check above, because a failed lookup alone does not prove the kernel refused it."));
  return h("div", { class: "attempts" }, groups, info);
}

function attempt(label, p) {
  return h("li", { class: "attempt", "data-blocked": String(p.blocked) },
    h("span", { class: "attempt-mark", "aria-hidden": "true" }),
    h("span", { class: "attempt-label", text: label }),
    h("code", { class: "attempt-target", text: p.target }),
    h("span", { class: "attempt-result", text: p.blocked ? "Refused by the kernel" : `Allowed: ${p.outcome}` }));
}

function modelCard(s) {
  const m = s.model;
  const pin = m.engine_pin || {};
  const row = (k, v, mono) => [h("dt", { text: k }), h("dd", { class: mono ? "mono" : null, text: v })];
  return h("section", {},
    h("h2", { text: "The model" }),
    h("p", { class: "muted", text: "Loaded from a local file and refused at startup if its fingerprint differs from the one pinned in the code." }),
    h("dl", { class: "kv" },
      row("Model", m.name),
      row("Licence", m.license),
      row("Source", m.revision ? `${m.source}, revision ${m.revision.slice(0, 12)}` : m.source),
      row("SHA-256", m.sha256, true),
      row("Engine", m.engine),
      row("Engine fingerprint", pin.files ? `${pin.files} files pinned on ${new Date(pin.pinned_at).toLocaleDateString()}` : "Not pinned"),
      row("Engine flags", s.llm.flags.join(" "), true)));
}
