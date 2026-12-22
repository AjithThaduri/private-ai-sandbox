// Audit trail (auditor role): integrity banner, summary, filters, and an
// event table whose rows open to show the full record.

import { api } from "../api.js";
import { $, h } from "../dom.js";
import { plural } from "../format.js";
import { AUDIT_ACTION, AUDIT_STATUS, ROLE } from "../labels.js";

const isFlagged = (e) => e.status === "REFUSED_OTHERS_DATA";
const isRefused = (e) => e.access_decision === "DENIED" || String(e.status || "").startsWith("BLOCKED");
const hidden = (e) => (e.sensitive_values_masked ? (e.sensitive_values_masked.context || 0) + (e.sensitive_values_masked.output || 0) : null);

const outcomeLabel = (e) =>
  e.status === "SUCCESS" && e.action !== "DOCUMENT_QUERY" ? "Done" : AUDIT_STATUS[e.status] || e.status || "";

// Fields shown when a row is opened, in this order.
const DETAIL = [
  ["event_id", "Event"], ["timestamp", "Time"], ["request_id", "Request"], ["username", "User"],
  ["user_id", "User ID"], ["role", "Role"], ["client_ip", "IP address"], ["user_agent", "Browser"],
  ["access_decision", "Decision"], ["status", "Outcome code"], ["document_ids", "Documents used"],
  ["sensitive_values_masked", "Values hidden"], ["model", "Model"], ["latency_ms", "Time taken (ms)"],
  ["detail", "Detail"], ["prev_hmac", "Previous record hash"], ["hmac", "Record hash"],
];

let events = [];
let filter = "all";
let open = null;

export function initAudit() {
  $("audit-refresh").addEventListener("click", loadAudit);
  $("audit-search").addEventListener("input", render);
  $("audit-filter").addEventListener("click", (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    filter = b.dataset.f;
    $("audit-filter").querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    render();
  });
}

export async function loadAudit() {
  const r = await api("/api/audit");
  const banner = $("audit-integrity");
  if (!r.ok) {
    banner.dataset.state = "broken";
    banner.replaceChildren(h("strong", { text: r.body.error || "The audit trail is unavailable." }));
    events = [];
    renderStats();
    return render();
  }
  const i = r.body.integrity;
  banner.dataset.state = i.valid ? "ok" : "broken";
  banner.replaceChildren(i.valid
    ? h("strong", { text: `Chain intact: all ${plural(i.records, "record")} verified just now.` })
    : h("strong", { text: `Tampering detected at record ${i.broken_at_line}: ${i.reason}` }),
    h("span", { text: " Each record carries a keyed hash of the one before it, so an edited or removed record breaks the chain and shows up here." }),
    i.valid && r.body.anchor ? anchorLine(i.head, r.body.anchor) : null);
  events = r.body.events;
  renderStats();
  render();
}

// The chain head, to keep outside this Mac: deleting the newest records is only detectable against a saved copy.
function anchorLine(head, anchor) {
  const copy = h("button", { class: "btn btn-quiet", type: "button", text: "Copy chain head" });
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(anchor); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
  });
  return h("p", { class: "muted" },
    `Chain head: record ${head.records}, `, h("code", { title: anchor, text: `${head.event_id} ${head.hmac.slice(0, 12)}…` }), " ",
    copy, " Keep a copy somewhere outside this Mac to detect deletion of the newest records.");
}

function renderStats() {
  const q = events.filter((e) => e.action === "DOCUMENT_QUERY");
  const stats = [
    ["Questions", q.length, "none"],
    ["Answered", q.filter((e) => e.status === "SUCCESS").length, "ok"],
    ["Refused", events.filter(isRefused).length, "stop"],
    ["Flagged for review", events.filter(isFlagged).length, "stop"],
    ["Failed sign-ins", events.filter((e) => e.action === "LOGIN" && e.access_decision === "DENIED").length, "none"],
  ];
  $("audit-stats").replaceChildren(...stats.map(([label, n, tone]) =>
    h("div", { class: "stat", "data-tone": n ? tone : "none" }, h("dt", { text: label }), h("dd", { text: n }))));
}

function matches(e) {
  if (filter === "query" && e.action !== "DOCUMENT_QUERY") return false;
  if (filter === "access" && !["LOGIN", "LOGOUT"].includes(e.action)) return false;
  if (filter === "denied" && !isRefused(e)) return false;
  if (filter === "flagged" && !isFlagged(e)) return false;
  const q = $("audit-search").value.trim().toLowerCase();
  if (!q) return true;
  return [e.username, e.user_id, e.client_ip, e.event_id, e.request_id, ...(e.document_ids || [])]
    .some((v) => String(v || "").toLowerCase().includes(q));
}

function render() {
  const rows = events.filter(matches).flatMap((e) => (e.event_id === open ? [row(e), detail(e)] : [row(e)]));
  $("audit-rows").replaceChildren(...rows);
  $("audit-empty").hidden = rows.length > 0;
}

function toggle(id) {
  open = open === id ? null : id;
  render();
}

function row(e) {
  const t = new Date(e.timestamp);
  const tone = isRefused(e) ? "stop" : e.access_decision === "ALLOWED" ? "ok" : "none";
  const n = hidden(e);
  return h("tr", {
    class: `event${isFlagged(e) ? " flagged" : ""}`, tabindex: 0, "aria-expanded": String(e.event_id === open),
    onclick: () => toggle(e.event_id),
    onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(e.event_id); } },
  },
    h("td", { class: "nowrap" },
      h("time", { datetime: e.timestamp, text: t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) }),
      h("span", { class: "sub", text: t.toLocaleDateString([], { day: "numeric", month: "short" }) })),
    h("td", {}, e.username ? h("span", { text: e.username }) : h("span", { class: "muted", text: "system" }),
      e.role ? h("span", { class: "role-tag small", text: ROLE[e.role] || e.role }) : null),
    h("td", { class: "nowrap", text: AUDIT_ACTION[e.action] || e.action }),
    h("td", {}, h("span", { class: "outcome", "data-tone": tone }, h("span", { class: "dot", "aria-hidden": "true" }),
      outcomeLabel(e))),
    h("td", {}, (e.document_ids || []).length
      ? e.document_ids.map((d) => h("code", { class: "doc-id", text: d }))
      : h("span", { class: "muted", text: "None" })),
    h("td", { class: "num", text: n === null ? "" : String(n) }),
    h("td", { class: "nowrap" }, e.client_ip ? h("code", { text: e.client_ip }) : h("span", { class: "muted", text: "local process" })),
    h("td", { class: "nowrap" }, h("code", { class: "event-id", text: e.event_id })));
}

function detail(e) {
  const value = (v) => (v === null || v === undefined || v === "" ? "None"
    : Array.isArray(v) ? (v.length ? v.join(", ") : "None")
    : typeof v === "object" ? Object.entries(v).map(([k, x]) => `${x} in ${k}`).join(", ")
    : String(v));
  return h("tr", { class: "event-detail" }, h("td", { colspan: 8 },
    h("dl", { class: "record" }, DETAIL.flatMap(([k, label]) => [
      h("dt", { text: label }), h("dd", { class: k.includes("hmac") || k === "user_agent" ? "mono" : null, text: value(e[k]) }),
    ]))));
}
