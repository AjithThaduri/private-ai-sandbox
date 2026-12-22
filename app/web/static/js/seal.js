// The "sealed" indicator in the top bar: polls the public boundary summary.

import { api } from "./api.js";
import { ago, plural } from "./format.js";

const POLL_EVERY = 2; // ticks of 5 s: poll every 10 s, repaint "checked N s ago" in between

let last = null;
let timer = null;
let ticks = 0;

function paint() {
  document.querySelectorAll(".seal-pill").forEach((el) => {
    const text = el.querySelector(".seal-text");
    if (!last) { el.dataset.state = "unknown"; text.textContent = "Sandbox status unavailable"; return; }
    if (last.halted) { el.dataset.state = "broken"; text.textContent = "Service halted: sandbox check failed"; return; }
    el.dataset.state = last.sealed ? "sealed" : "broken";
    text.textContent = last.sealed
      ? `Sealed, checked ${ago(last.checked_at)}`
      : `Not sealed: ${plural(last.probes_total - last.probes_blocked, "check")} failed`;
  });
}

async function poll() {
  const r = await api("/api/boundary");
  if (r.ok) last = r.body;
  else if (r.status === 503) last = { halted: true };
  else last = null;
  paint();
}

function tick() {
  if (ticks++ % POLL_EVERY === 0) poll();
  else paint();
}

export function startSeal() {
  if (timer) return;
  tick();
  timer = setInterval(tick, 5000);
}

export const refreshSeal = poll;
