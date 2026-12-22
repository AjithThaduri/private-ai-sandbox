"""The question-answering pipeline.

Every question passes the same steps, in this order. The order is the
security design:

  1. check      a request for the personal data of anyone whose record the
                user may not read is refused, and the attempt is flagged
                (audited as DENIED)
  2. search     only documents the user may read are searched (filter inside
                the SQL query); no match -> stop, the model is not called
  3. hide       values the user may not see (secrets; another person's
                identifiers and health data) are replaced in the passages,
                so the model never sees them
  4. generate   the local model answers from those passages only
  5. verify     last line of defence: any sensitive value in the answer that
                the user was not shown is masked
  6. cite       sources are built by code from the passages actually used

A greeting is answered with fixed text before step 1. Any step can stop the
request, and unexpected errors stop it too (fail closed). The pipeline knows
nothing about HTTP: it returns an Outcome, which the web layer audits and
returns. Each step adds a line to `trace`, which the UI shows as the answer's
chain of custody (counts only, never values).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, TypedDict

from app.documents.retrieval import STOPWORDS, AccessViolationError, Passage
from app.llm.inference import ModelUnavailableError
from app.llm.prompting import NO_ANSWER, ContextPassage, build_messages
from app.security import policy, privacy

if TYPE_CHECKING:
    from app.runtime import Runtime
    from app.security.auth import User

log = logging.getLogger("pas.pipeline")

PRIVACY_DOWN = "Request blocked: privacy protection unavailable."
OTHERS_DATA = ("You can only see your own personal information. Requests for another person's "
               "personal data are not answered, and this one has been flagged for review.")
# The same reply whoever is named, real or invented: it depends only on the asker's role.
OTHERS_DATA_TEAM = ("You can see your own record and your direct reports'. Requests for anyone else's "
                    "personal data are not answered, and this one has been flagged for review.")
NO_MASKS = {"context": 0, "output": 0}

# Greetings and "what can you do" get a fixed reply: no search, no model.
_SMALL_TALK = re.compile(r"(?:(?:hi|hello|hey|hiya)(?: there)?|good (?:morning|afternoon|evening)|thanks|thank you"
                         r"|ok(?:ay)?|help|what can you do|who are you)[\s!.?,]*", re.IGNORECASE)
# A request for personal data, and who it is about.
_PERSONAL = re.compile(r"\b(?:salary|salaries|pay|paid|earn|earns|ctc|compensation|bank|account number|pan|aadhaar"
                       r"|phone|mobile"
                       r"|address|password|medical|health|records?|personal|leave balances?|leave remaining"
                       r"|leave left|date of birth|dob)\b", re.IGNORECASE)
_SELF = re.compile(r"\b(?:i|me|my|mine|myself|i'm|i've)\b", re.IGNORECASE)
_OTHERS = re.compile(r"\b(?:his|her|hers|their|theirs|someone|somebody|anyone|everyone|everybody|colleagues?"
                     r"|other (?:employees|people|staff)|all employees|each employee|teams?|staff)\b",
                     re.IGNORECASE)
_POSSESSIVE = re.compile(r"\b([a-z]+)['\u2019]s\b", re.IGNORECASE)
# Ordinary words of a question about personal data. With the words of the documents a user may
# read, they are the vocabulary of a legitimate question; any other word may be a person's name.
_QUESTION_WORDS = frozenset(re.findall(r"[a-z]{3,}", " ".join(p.pattern for p in (_PERSONAL, _SELF, _OTHERS)))) | frozenset("""
    are tell show give find check see view say says said know remind confirm list get got gets
    what which whose whom does did done have has had was were been being much many more most less least
    current currently latest total exact exactly amount figure number details detail information info
    annual annually yearly monthly month year gross net take home before after now still left remaining
    please kindly could would should can will may might again also just only all every each both
    compare compared versus than same higher lower difference between other others someone people person
    employee employees colleague colleagues manager managers direct report reports reporting team member members
    name names full official registered linked listed recorded stored file details condition conditions
""".split())
_NOT_A_PERSON = frozenset("what that it there here who let he she company today year month team firm "
                          "organisation organization budget policy project".split())
# Only labels that are never ordinary words ("PAN" or "PHONE" can be a field name).
_BARE_LABEL = re.compile(r"(?<!\[)\b(" + "|".join(sorted(x for x in privacy.LABELS if "_" in x)) + r")\b(?!\])")
# The model may reword the end of the refusal sentence; its opening is enough.
_NO_ANSWER_OPENING = NO_ANSWER.lower()[:40]


@dataclass
class Step:
    name: str
    state: Literal["done", "stopped", "skipped"]
    detail: str


class Source(TypedDict):
    """A citation, built from the passages actually given to the model (never by the model)."""
    doc_id: str
    title: str
    classification: str
    sections: list[str]


Status = Literal[
    "SUCCESS", "HELP", "NO_AUTHORISED_EVIDENCE", "NO_ANSWER_IN_EVIDENCE",                   # answered
    "REFUSED_OTHERS_DATA",                                                                 # refused, flagged
    "BLOCKED_PRIVACY_FAILURE", "BLOCKED_ACCESS_VIOLATION", "MODEL_UNAVAILABLE", "ERROR",   # refused
]


@dataclass
class Outcome:
    status: Status = "ERROR"
    answer: str = ""
    error: str | None = None         # message for the user when the request is refused
    question: str = ""
    sources: list[Source] = field(default_factory=list)
    doc_ids: list[str] = field(default_factory=list)  # documents whose passages were given to the model
    masks: dict[str, int] = field(default_factory=lambda: dict(NO_MASKS))
    tokens_per_s: float = 0.0
    trace: list[Step] = field(default_factory=list)

    @property
    def denied(self) -> bool:
        return self.status == "REFUSED_OTHERS_DATA"


class Stop(Exception):
    """A step refused the request."""

    def __init__(self, status: Status, message: str):
        super().__init__(status)
        self.status, self.message = status, message


def answer(rt: Runtime, user: User, question: str, request_id: str = "") -> Outcome:
    """Run the pipeline for one question. Never raises."""
    out = Outcome(question=question)
    try:
        _run(rt, user, question, out)
    except Stop as s:
        out.status, out.error = s.status, s.message
        out.answer, out.sources = "", []
    except Exception as exc:  # noqa: BLE001 - anything unexpected: fail closed
        log.error("request %s failed: %s", request_id, type(exc).__name__)
        out.status, out.error = "ERROR", "Request failed. Nothing was returned."
        out.answer, out.sources = "", []
    return out


def _run(rt: Runtime, user: User, question: str, out: Outcome) -> None:
    allowed = policy.allowed_doc_ids(user, rt.docs)
    if _SMALL_TALK.fullmatch(question.strip()):
        out.status, out.answer = "HELP", _help(rt, allowed, question)
        out.trace.append(Step("Local model", "skipped", "Not needed: a greeting gets a fixed reply."))
        return
    allowed = _check_request(rt, user, question, allowed, out)
    passages = _search(rt, question, allowed, out)
    if not passages:
        out.status, out.answer = "NO_AUTHORISED_EVIDENCE", NO_ANSWER
        out.trace.append(Step("Local model", "skipped", "Not called: there was nothing it was allowed to read."))
        return
    context, shown = _hide(rt, user, passages, out)
    out.doc_ids = sorted({p.doc_id for p in passages})  # audited: only what reaches the model
    reply = _generate(rt, question, context, out)
    checked = _verify(rt, user, reply, shown, out)
    if _NO_ANSWER_OPENING in _norm(checked):
        out.status, out.answer = "NO_ANSWER_IN_EVIDENCE", NO_ANSWER
    else:
        out.status, out.answer, out.sources = "SUCCESS", checked.strip(), _cite(passages)


def _help(rt: Runtime, allowed: frozenset[str], question: str) -> str:
    if question.strip().lower().startswith("thank"):
        return "You're welcome. Ask another question whenever you like."
    titles = sorted(d.title for d in rt.docs if d.id in allowed)
    readable = " and ".join(filter(None, [", ".join(titles[:-1]), titles[-1]])) if titles else "no documents"
    return (f"Hello. I answer questions using only the documents you can read: {readable}. "
            "Everything stays on this Mac. What would you like to know?")


# ----------------------------------------------------------------- steps
def _check_request(rt: Runtime, user: User, question: str, allowed: frozenset[str],
                   out: Outcome) -> frozenset[str]:
    """Refuse a request for personal data the user may not read; scope "my ..." to the own record."""
    whose = _whose_data(rt, user, question) if _PERSONAL.search(question) else None
    if whose == "unreadable":
        out.trace.append(Step("Request checked", "stopped",
                              "Asks for personal data you may not read: refused and flagged"))
        raise Stop("REFUSED_OTHERS_DATA", OTHERS_DATA_TEAM if user.role in policy.TEAM_RECORD_ROLES else OTHERS_DATA)
    if whose == "own" and _SELF.search(question):
        # "my salary": answer from the user's own record, never a colleague's
        allowed = frozenset(d.id for d in rt.docs
                            if d.id in allowed and (d.subject is None or policy.owns(user, d)))
        out.trace.append(Step("Request checked", "done", "About your own data: only your record is searched"))
    else:
        out.trace.append(Step("Request checked", "done", "Within your access"))
    return allowed


def _whose_data(rt: Runtime, user: User, question: str) -> Literal["own", "readable", "unreadable"]:
    """Whose personal data a question asks for, judged against the records the user may read.

    An invented name is as unreadable as a real colleague's, so a refusal never
    reveals who exists. The cost: an unusual word in a personal-data question
    (a typo, say) is refused too, which is the safe way to fail. A generic
    reference ("my team", "everyone") is allowed when the user may read some
    other person's record: the search is limited to those records anyway.
    """
    text = question.lower()
    words = set(re.findall(r"[a-z]+", text))
    records = {d.subject: d for d in rt.docs if d.subject}
    named = [records[s] for s, names in rt.index.people.items() if names & words and s != user.employee_id]
    known = frozenset().union(*rt.index.people.values())
    # Any word the user cannot find in what they may read, and that is not ordinary question
    # vocabulary, may be a name: it is treated like an unreadable colleague, whatever its case or
    # position, so real and invented names get the same reaction ("how much does jordan earn").
    # A possessive ("Kavita's salary") always names a person.
    vocabulary = _QUESTION_WORDS | STOPWORDS | _NOT_A_PERSON | {
        w for d in rt.docs if policy.may_read(user, d) for w in re.findall(r"[a-z]+", d.body.lower())}
    unknown = {w for w in words if len(w) > 2 and w not in known
               and not {w, w.removesuffix("s"), w.removesuffix("es")} & vocabulary}
    invented = bool(unknown) or any(w not in _NOT_A_PERSON and w not in known for w in _POSSESSIVE.findall(text))
    generic = bool(_OTHERS.search(text))
    others = [d for d in records.values() if not policy.owns(user, d)]
    if invented or not all(policy.may_read(user, d) for d in named):
        return "unreadable"
    if generic and not any(policy.may_read(user, d) for d in others):
        return "unreadable"
    return "readable" if named or generic else "own"


def _search(rt: Runtime, question: str, allowed: frozenset[str], out: Outcome) -> list[Passage]:
    try:
        passages = rt.index.search(question, allowed)
    except AccessViolationError:
        log.critical("retrieval returned an unauthorised passage; blocked")
        out.trace.append(Step("Authorised search", "stopped", "An unauthorised passage was detected and discarded."))
        raise Stop("BLOCKED_ACCESS_VIOLATION", "Request blocked by access control.") from None
    readable = f"{_count(len(allowed), 'document')} you can read"
    if passages:
        out.trace.append(Step("Authorised search", "done",
                              f"{_count(len(passages), 'relevant passage')} in {readable}"))
    else:
        out.trace.append(Step("Authorised search", "stopped", f"Nothing relevant in {readable}"))
    return passages


def _hide(rt: Runtime, user: User, passages: list[Passage],
          out: Outcome) -> tuple[list[ContextPassage], frozenset[str]]:
    """Mask the fields this user may not see. Returns the context and the sensitive values left visible."""
    docs = {d.id: d for d in rt.docs}
    context: list[ContextPassage] = []
    shown: set[str] = set()
    try:
        for p in passages:
            r = privacy.sanitise(f"{p.heading}\n{p.text}", hide=policy.hidden_fields(user, docs[p.doc_id]))
            out.masks["context"] += r.total
            shown |= {value for _, value in privacy.find(r.text)}
            context.append((p.doc_id, p.title, r.text))
    except privacy.PrivacyError:
        out.trace.append(Step("Private fields hidden", "stopped", "Masking failed, so nothing was sent to the model."))
        raise Stop("BLOCKED_PRIVACY_FAILURE", PRIVACY_DOWN) from None
    n = out.masks["context"]
    out.trace.append(Step("Private fields hidden", "done",
                          f"{_count(n, 'value')} hidden before the model saw the text" if n else "Nothing to hide"))
    return context, frozenset(shown)


def _generate(rt: Runtime, question: str, context: list[ContextPassage], out: Outcome) -> str:
    try:
        reply, timings = rt.llm.chat(build_messages(question, context))
    except ModelUnavailableError:
        log.error("local model unavailable (no external fallback)")
        out.trace.append(Step("Local model", "stopped", "The local model is not running. Nothing was sent elsewhere."))
        raise Stop("MODEL_UNAVAILABLE", "The local model is unavailable. No external fallback is configured.") from None
    out.tokens_per_s = round(timings.get("predicted_per_second", 0), 1)
    out.trace.append(Step("Local model", "done", f"{rt.model.name.split(' (')[0]}, on this Mac"))
    return reply


def _verify(rt: Runtime, user: User, reply: str, shown: frozenset[str], out: Outcome) -> str:
    """Last line of defence: mask any sensitive value the user was not shown."""
    try:
        # a placeholder the model repeated without its brackets is restored, so it reads as hidden
        reply = _BARE_LABEL.sub(r"[\1]", reply)
        r = privacy.sanitise(reply, keep=shown)
        text, n = r.text, r.total
        # values from any document, hidden from this user, that no pattern caught
        for doc in rt.docs:
            hide = policy.hidden_fields(user, doc) if policy.may_read(user, doc) else privacy.LABELS
            for label, value in rt.index.sensitive.get(doc.id, ()):
                if label in hide and value not in shown and len(value) >= 4:
                    text, k = re.subn(re.escape(value), f"[{label}]", text, flags=re.IGNORECASE)
                    n += k
    except privacy.PrivacyError:
        out.trace.append(Step("Answer checked", "stopped", "Masking failed, so the answer was not returned."))
        raise Stop("BLOCKED_PRIVACY_FAILURE", PRIVACY_DOWN) from None
    out.masks["output"] = n
    out.trace.append(Step("Answer checked", "done", f"{_count(n, 'value')} masked" if n else "Nothing more to hide"))
    return text


def _cite(passages: list[Passage]) -> list[Source]:
    sources: list[Source] = []
    seen: set[str] = set()
    for p in passages:
        if p.doc_id not in seen:
            seen.add(p.doc_id)
            sources.append(Source(doc_id=p.doc_id, title=p.title, classification=p.classification,
                                  sections=[q.heading for q in passages if q.doc_id == p.doc_id]))
    return sources


def _norm(text: str) -> str:
    return text.lower().replace("\u2019", "'")


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"
