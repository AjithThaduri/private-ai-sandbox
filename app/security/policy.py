"""Authorisation policy: deny by default, enforced in code, never by the LLM.

Roles and employee IDs come only from the server-side user store (users.json),
never from the request. An unknown or missing role maps to no permissions.

Three layers, in order:

  1. Documents   which documents a user's questions may be answered from.
                 Company documents by classification. Personal records
                 (RESTRICTED, one per employee) by relationship, not by role:
                 the employee the record is about, and that employee's
                 reporting manager. Need to know: a manager reads their own
                 record and their direct reports', never other teams'.
  2. Fields      which sensitive values inside a readable document stay hidden
                 from this reader. Secrets are hidden from everyone. Personal
                 identifiers and health information are hidden from everyone
                 except the person they belong to (a manager sees a direct
                 report's record, but not these fields).
  3. Requests    asking for personal data of anyone whose record the user may
                 not read is refused and the attempt is flagged in the audit
                 log (see pipeline).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.documents.storage import Document
    from app.security.auth import User

# Which document classifications each role may read. RESTRICTED documents are
# personal records: no role reads them by classification (see may_read).
ROLE_CLASSIFICATIONS: dict[str, frozenset[str]] = {
    "employee": frozenset({"INTERNAL"}),
    "manager": frozenset({"INTERNAL", "CONFIDENTIAL"}),
    "auditor": frozenset(),  # separation of duties: reads audit, never documents
}

# Application actions each role may perform.
ROLE_ACTIONS: dict[str, frozenset[str]] = {
    "employee": frozenset({"query_documents"}),
    "manager": frozenset({"query_documents"}),
    "auditor": frozenset({"view_audit"}),
}

# Roles that may read their own personal record.
OWN_RECORD_ROLES = frozenset({"employee", "manager"})
# Roles that may also read the records of the employees who report to them.
TEAM_RECORD_ROLES = frozenset({"manager"})

# Field labels (see app/security/privacy.py).
SECRETS = frozenset({"PASSWORD", "API_KEY", "PRIVATE_ID"})                 # hidden from everyone
PERSONAL = frozenset({"BANK_ACCOUNT", "PAN", "AADHAAR", "PHONE", "HEALTH"})  # hidden except from their owner
COMPANY_FINANCIAL = frozenset({"BANK_ACCOUNT"})                             # company account numbers


def actions(role: str | None) -> frozenset[str]:
    return ROLE_ACTIONS.get(role or "", frozenset())


def can(role: str | None, action: str) -> bool:
    return action in actions(role)


def readable_classifications(role: str | None) -> frozenset[str]:
    return ROLE_CLASSIFICATIONS.get(role or "", frozenset())


def owns(user: User, doc: Document) -> bool:
    return doc.subject is not None and doc.subject == user.employee_id


def manages(user: User, doc: Document) -> bool:
    return doc.manager is not None and doc.manager == user.employee_id


def may_read(user: User, doc: Document) -> bool:
    if doc.classification in readable_classifications(user.role):
        return True
    if user.role in OWN_RECORD_ROLES and owns(user, doc):
        return True
    return user.role in TEAM_RECORD_ROLES and manages(user, doc)


def allowed_doc_ids(user: User, docs: Iterable[Document]) -> frozenset[str]:
    return frozenset(d.id for d in docs if may_read(user, d))


def hidden_fields(user: User, doc: Document) -> frozenset[str]:
    """Labels of the values in `doc` that `user` must not see, even when they may read `doc`."""
    if doc.subject is None:
        return SECRETS | COMPANY_FINANCIAL
    return SECRETS if owns(user, doc) else SECRETS | PERSONAL
