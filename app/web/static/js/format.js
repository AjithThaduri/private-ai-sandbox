// Formatting helpers for times and counts.

export function ago(iso) {
  if (!iso) return "";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s}\u00a0s ago`;  // no break between number and unit
  const m = Math.round(s / 60);
  return m < 60 ? `${m}\u00a0min ago` : new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
