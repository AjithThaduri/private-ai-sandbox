"""Deterministic detection and masking of sensitive values.

Which values a reader may see is decided by policy (app/security/policy.py);
this module only finds values and replaces the ones it is told to hide with a
placeholder such as [BANK_ACCOUNT]. It is used at three points:

  1. context  before passages reach the model: values hidden from this reader
              are replaced, so the model never sees them
  2. answer   the model's reply is checked again (last line of defence): any
              sensitive value the reader was not shown is masked
  3. logs     application log records and audit free text are fully masked

Pattern rules only: small, auditable, deterministic, testable. Masking is
irreversible (no token-to-value mapping). Any internal error raises
PrivacyError and the caller must fail closed.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field


class PrivacyError(RuntimeError):
    """Raised when masking cannot be guaranteed. Callers must fail closed."""


@dataclass(frozen=True)
class Rule:
    label: str
    pattern: re.Pattern
    group: int = 0  # which capture group holds the sensitive value


# Order matters: specific identifiers first, generic shapes last.
# Whitespace runs between a field name and its value are atomic (?>...): adjacent
# optional \s* would otherwise backtrack in cubic time on attacker-supplied text.
RULES: tuple[Rule, ...] = (
    Rule("PRIVATE_ID", re.compile(r"(?i)\bPRIVATE-CANARY-\d+\b")),
    Rule("API_KEY", re.compile(r"(?i)\bDEMO-KEY-[A-Z0-9]+\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b")),
    Rule("PASSWORD", re.compile(r"(?i)\bSyntheticPassword-\d+\b")),
    # "password: x9!..." - the value must contain a digit, so prose ("password is hidden") is left alone
    Rule("PASSWORD", re.compile(r"(?i)\b(?:password|passcode|passwd|pwd)\b(?>(?:\s+is)?\s*[:=]?\s*)((?=[^\s,;]*\d)[^\s\[][^\s,;]{3,})"),
         group=1),
    Rule("BANK_ACCOUNT", re.compile(r"(?i)\bDEMO-ACC-\d{4,}\b")),
    Rule("BANK_ACCOUNT", re.compile(r"(?i)\baccount(?>\s*(?:number|no\.?|#)?\s*[:#]?\s*)(\d{9,18})\b"), group=1),
    Rule("PAN", re.compile(r"(?i)\b[A-Z]{5}\d{4}[A-Z]\b")),
    Rule("AADHAAR", re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b")),
    Rule("PHONE", re.compile(r"(?<![\w+])\+\d{1,3}[ -]?\d{2,5}[ -]?\d{3,5}(?:[ -]?\d{2,5})?\b")),
    Rule("PHONE", re.compile(r"(?<![\w-])\d{3}-\d{3}-\d{4}\b")),
    Rule("HEALTH", re.compile(r"(?im)^(?:medical|health)[^:\n]{0,20}:[ \t]*(\S(?:[^\n]*\S)?)"), group=1),
)
LABELS = frozenset(r.label for r in RULES)

# What a masked value looks like in text, e.g. [BANK_ACCOUNT].
PLACEHOLDER = re.compile(r"\[(?:" + "|".join(sorted(LABELS)) + r")\]")


@dataclass
class Result:
    text: str
    counts: Counter = field(default_factory=Counter)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def find(text: str) -> set[tuple[str, str]]:
    """Every sensitive value in `text`, as (label, value)."""
    found: set[tuple[str, str]] = set()
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            found.add((rule.label, m.group(rule.group)))
    return found


def sanitise(text: str, hide: frozenset[str] = LABELS, keep: frozenset[str] = frozenset()) -> Result:
    """Replace values whose label is in `hide` with a placeholder. Exact values
    in `keep` (ones the reader was shown) are left as they are."""
    if not isinstance(text, str):
        raise PrivacyError("masking received non-text input")
    try:
        counts: Counter = Counter()
        out = text
        for rule in RULES:
            if rule.label in hide:
                out = _apply(rule, out, counts, keep)
        return Result(out, counts)
    except Exception as exc:  # any unexpected failure -> fail closed
        raise PrivacyError(f"masking failure: {type(exc).__name__}") from None


def _apply(rule: Rule, text: str, counts: Counter, keep: frozenset[str]) -> str:
    def repl(m: re.Match) -> str:
        if m.group(rule.group) in keep:
            return m.group(0)
        counts[rule.label] += 1
        if rule.group == 0:
            return f"[{rule.label}]"
        start, end = m.span(rule.group)
        s0, whole = m.start(), m.group(0)
        return whole[: start - s0] + f"[{rule.label}]" + whole[end - s0:]

    return rule.pattern.sub(repl, text)
