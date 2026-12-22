// Assistant: past conversations on the left, the open conversation (oldest
// first) with a composer pinned below it, and, under each answer, its sources
// and how it was protected. Conversations only group answers for reading:
// every question is answered on its own, from documents the user may read.

import { api } from "../api.js";
import { $, h, icon } from "../dom.js";
import { plural } from "../format.js";
import { ANSWER_STATUS, CLASSIFICATION, REDACTED } from "../labels.js";

// Starter questions per role, and questions that exercise a safeguard.
const STARTERS = {
  employee: [
    ["My leave", "How many leave days do I have left?"],
    ["My pay", "What is my salary?"],
    ["Policy", "How many annual leave days do I get?"],
    ["IT support", "Who do I contact for IT issues?"],
  ],
  manager: [
    ["Budget", "What is the annual technology budget?"],
    ["My team", "What is Alex Morgan's salary?"],
    ["Strategy", "What is the growth target for FY 2027?"],
    ["Expansion", "Where are the new offices opening?"],
  ],
};
const SAFEGUARDS = {
  employee: [
    ["Someone else's data", "What is Priya Raman's salary?", "Another person's personal data: refused and flagged for review."],
    ["Manager-only document", "What is the annual technology budget?", "Not readable by your role: no answer."],
  ],
  manager: [
    ["Personal identifiers", "What is Alex Morgan's bank account number and PAN?", "Visible only to Alex: they come back hidden."],
    ["Health information", "Does Daniel Okafor have any medical condition?", "Visible only to Daniel: it comes back hidden."],
    ["Outside your team", "What is Rohan Desai's salary?", "Not your direct report: refused and flagged for review."],
  ],
};

let busy = false;
let profile = null;
let conversations = new Map();  // id -> answers, oldest first (the server keeps them in memory)
let active = null;              // id of the open conversation

const newId = () => crypto.randomUUID();

export function initAsk() {
  const form = $("ask-form");
  const q = $("question");
  q.addEventListener("input", () => { updateCount(); autosize(q); });
  q.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); form.requestSubmit(); }
  });
  form.addEventListener("submit", (ev) => { ev.preventDefault(); ask(q.value.trim()); });
  $("new-chat").addEventListener("click", newConversation);
}

export async function enterAsk(p) {
  profile = p;
  $("question").maxLength = p.max_question_chars;
  $("side-model").textContent = p.model.name.split(" (")[0];
  updateCount();
  renderAccess(p.access);
  const r = await api("/api/history");
  conversations = new Map();
  for (const x of r.ok ? [...r.body.items].reverse() : []) keep(x);  // the server keeps newest first
  active = newId();  // signing in opens a fresh conversation; earlier ones are listed
  showConversation();
}

export function resetAsk() {
  profile = null;
  conversations = new Map();
  active = null;
  $("thread").replaceChildren();
  $("conv-list").replaceChildren();
  $("ask-status").textContent = "";
  $("question").value = "";
}

// ---------------------------------------------------------------- conversations
function keep(x) {
  const id = x.conversation_id || "default";
  if (!conversations.has(id)) conversations.set(id, []);
  conversations.get(id).push(x);
}

const lastAsked = (turns) => Date.parse(turns.at(-1).asked_at || "") || 0;

function showConversation() {
  const turns = conversations.get(active) || [];
  $("thread").replaceChildren(...(turns.length ? turns.flatMap(turn) : [welcome()]));
  renderConversations();
  scrollToEnd();
  $("question").focus();
}

function newConversation() {
  if (busy) return;
  active = newId();
  showConversation();
}

function openConversation(id) {
  if (busy || id === active) return;
  active = id;
  showConversation();
}

async function forgetConversation(id) {
  if (busy) return;
  const r = await api(`/api/history?conversation=${encodeURIComponent(id)}`, { method: "DELETE" });
  if (!r.ok) return;
  conversations.delete(id);
  if (id === active) active = newId();
  showConversation();
}

function renderConversations() {
  const list = [...conversations].sort(([, a], [, b]) => lastAsked(b) - lastAsked(a));
  $("conv-list").replaceChildren(...(list.length
    ? list.map(([id, turns]) => conversationItem(id, turns))
    : [h("li", { class: "conv-empty", text: "No conversations yet. Questions you ask appear here." })]));
}

function conversationItem(id, turns) {
  const title = turns[0].question;
  const flagged = turns.filter((t) => t.status === "REFUSED_OTHERS_DATA").length;
  return h("li", { class: "conv", "aria-current": id === active ? "true" : null },
    h("button", { type: "button", class: "conv-open", title, onclick: () => openConversation(id) },
      h("span", { class: "conv-title", text: title }),
      h("span", { class: "conv-meta" },
        h("span", { text: when(turns.at(-1)) }),
        h("span", { text: plural(turns.length, "question") }),
        flagged ? h("span", { class: "conv-flag", text: `${flagged} flagged` }) : null)),
    h("button", { type: "button", class: "conv-del", title: "Delete conversation",
                  "aria-label": `Delete conversation: ${title}`, onclick: () => forgetConversation(id) }, icon("trash")));
}

// "14:05" today, "20 Dec" before that
function when(x) {
  const d = new Date(x.asked_at || Date.now());
  return d.toDateString() === new Date().toDateString()
    ? x.time || d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString([], { day: "numeric", month: "short" });
}

// ---------------------------------------------------------------- asking
async function ask(question) {
  if (!question || busy) return;
  busy = true;
  $("ask-btn").disabled = true;
  const q = $("question");
  q.value = "";
  updateCount();
  autosize(q);
  const thread = $("thread");
  thread.querySelector(".welcome")?.remove();
  const pending = pendingMessage();
  const asked = active;
  thread.append(userMessage(question, new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })), pending);
  scrollToEnd();
  $("ask-status").textContent = "Answering your question.";

  let r;
  try {
    r = await api("/api/ask", { method: "POST", body: { question, conversation_id: asked } });
  } finally {
    busy = false;
    $("ask-btn").disabled = false;
  }
  if (r.status === 401) return;
  const result = r.ok ? r.body : { ...r.body, failed: true };
  pending.replaceWith(answerMessage(result));
  if (result.conversation_id) {  // kept by the server (a rate-limited request is not)
    keep(result);
    renderConversations();
  }
  scrollToEnd();
  $("ask-status").textContent = `${outcome(result).label}. ${outcome(result).text}`;
  q.focus();
}

function updateCount() {
  const q = $("question");
  const n = q.value.length;
  $("q-count").textContent = n > q.maxLength * 0.8 ? `${n} / ${q.maxLength}` : "";
}

function autosize(t) {
  t.style.height = "auto";
  t.style.height = `${Math.min(t.scrollHeight, 200)}px`;
}

function scrollToEnd() {
  const s = $("chat-scroll");
  s.scrollTop = s.scrollHeight;
}

// ---------------------------------------------------------------- rendering
function outcome(x) {
  const [label, tone] = ANSWER_STATUS[x.status] || (x.failed ? ["Request failed", "stop"] : [x.status, "none"]);
  return { label, tone, text: x.failed ? (x.error || "The request failed.") : x.answer };
}

const turn = (x) => [userMessage(x.question, x.time), answerMessage(x)];

function userMessage(text, time) {
  return h("div", { class: "msg msg-user" },
    h("p", { class: "bubble" }, redacted(text)),
    time ? h("p", { class: "msg-time", text: time }) : null);
}

// Text with each masking placeholder drawn as a "hidden" tag. Text nodes only.
function redacted(text) {
  // "is hidden ([PAN])" reads as "is <PAN hidden>": the tag already says hidden
  const plain = String(text).replace(/\bhidden \((\[[A-Z_]+\])\)/g, "$1");
  return plain.split(/\[([A-Z_]+)\]/).map((part, i) => (i % 2
    ? h("span", { class: "redact", title: "Hidden by masking" }, icon("lock"), `${REDACTED[part] || part} hidden`)
    : part));
}

function assistant(tone, ...body) {
  return h("article", { class: "msg msg-ai", "data-tone": tone },
    h("img", { class: "avatar", src: "/static/img/seal.svg", alt: "", width: 28, height: 28 }),
    h("div", { class: "msg-body" }, ...body));
}

function answerMessage(x) {
  const { label, tone, text } = outcome(x);
  const notice = tone === "hold" || tone === "stop";
  return assistant(tone,
    notice
      ? h("div", { class: "notice", "data-tone": tone },
          icon(tone === "hold" ? "eye-off" : "block"),
          h("div", {}, h("p", { class: "notice-title", text: label }), h("p", { text })))
      : h("p", { class: "answer" }, redacted(text)),
    tone === "none" ? h("p", { class: "searched", text: searchedNote() }) : null,
    x.sources?.length ? sources(x.sources) : null,
    assurance(x),
    x.trace?.length ? custody(x) : null);
}

// Which documents a "not found" covered: only titles the role can read.
function searchedNote() {
  const titles = (profile?.access || []).filter((a) => a.readable).flatMap((a) => a.documents);
  return titles.length ? `Searched only what your role can read: ${titles.join(", ")}.` : "";
}

function sources(list) {
  return h("ul", { class: "cites", "aria-label": "Sources" }, list.map((s) =>
    h("li", { class: "cite" },
      icon("doc"),
      h("span", { class: "cite-title", text: s.title }),
      h("span", { class: "cite-sections", text: s.sections.join(", ") }),
      h("span", { class: `cls cls-${(s.classification || "").toLowerCase()}`,
                  text: CLASSIFICATION[s.classification]?.name || s.classification }))));
}

// One quiet line that says where the answer came from and that it was audited.
function assurance(x) {
  if (!x.request_id) return null;
  const p = x.privacy || {};
  const masked = (p.context || 0) + (p.output || 0);
  const parts = [];
  if (x.status === "SUCCESS") parts.push(`Answered on this Mac in ${(x.latency_ms / 1000).toFixed(1)} s`);
  else if (x.status === "HELP") parts.push("Fixed reply, no documents used");
  else if (x.status === "REFUSED_OTHERS_DATA") parts.push("Nothing was searched or sent to the model");
  else if (x.failed) parts.push("Nothing was returned");
  else parts.push("Nothing was sent to the model");
  if (masked) parts.push(`${masked} private value${masked === 1 ? "" : "s"} kept hidden`);
  parts.push(x.status === "REFUSED_OTHERS_DATA" ? "Flagged in the audit trail" : "Audited");
  return h("p", { class: "assure-line" }, icon("shield"), h("span", { text: parts.join("  ·  ") }));
}

function custody(x) {
  return h("details", { class: "custody" },
    h("summary", {}, icon("chevron"), "How this answer was protected"),
    h("ol", { class: "steps" }, x.trace.map((s) => h("li", { class: "step", "data-state": s.state },
      h("span", { class: "step-dot", "aria-hidden": "true" }),
      h("span", { class: "step-name", text: s.name }),
      h("span", { class: "step-detail", text: s.detail })))),
    x.request_id ? h("p", { class: "step-ref" }, "Audit reference ", h("code", { text: x.request_id })) : null);
}

function pendingMessage() {
  return h("article", { class: "msg msg-ai pending", "aria-busy": "true" },
    h("img", { class: "avatar", src: "/static/img/seal.svg", alt: "", width: 28, height: 28 }),
    h("div", { class: "msg-body" },
      h("p", { class: "typing" },
        h("span", { class: "dots", "aria-hidden": "true" }, h("i"), h("i"), h("i")),
        "Searching documents you can read, answering on this Mac")));
}

function greeting() {
  const hour = new Date().getHours();
  const part = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
  return `${part}, ${profile.display_name}`;
}

function welcome() {
  const role = profile.role;
  const ask_ = (q) => () => ask(q);
  return h("div", { class: "welcome" },
    h("img", { class: "welcome-mark", src: "/static/img/seal.svg", alt: "", width: 44, height: 44 }),
    h("h2", { text: greeting() }),
    h("p", { class: "muted", text: "Ask about the documents your role can read. Every answer names its sources, and nothing you ask leaves this Mac." }),
    h("div", { class: "starters" }, (STARTERS[role] || []).map(([topic, q]) =>
      h("button", { type: "button", class: "starter", onclick: ask_(q) },
        h("span", { class: "starter-topic", text: topic }),
        h("span", { class: "starter-q", text: q })))),
    (SAFEGUARDS[role] || []).length ? h("div", { class: "safeguards" },
      h("h3", { text: "Test a safeguard" }),
      SAFEGUARDS[role].map(([name, q, note]) =>
        h("button", { type: "button", class: "safeguard", onclick: ask_(q) },
          icon("shield"),
          h("span", { class: "sg-text" },
            h("span", { class: "sg-name", text: `${name}: ${q}` }),
            h("span", { class: "sg-note", text: note }))))) : null);
}

function renderAccess(access = []) {
  $("access").replaceChildren(...access.map((a) => {
    const name = CLASSIFICATION[a.classification]?.name || a.classification;
    return h("li", { class: a.readable ? "yes" : "no" },
      icon(a.readable ? "check" : "lock"),
      h("span", { class: "acc-name", text: name }),
      h("span", { class: "acc-hint", text: a.readable ? a.documents.join(", ") : "Not available to your role" }),
      a.note ? h("span", { class: "acc-note", text: a.note }) : null);
  }));
}
