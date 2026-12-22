"""Synthetic private values planted in data/seed, and who may see what.

Maintained independently of app/security/privacy.py and policy.py on purpose:
the leak scans must not depend on the components they are testing.
"""

# Alex Morgan (EMP-92841), the "employee" demo account: visible only to Alex.
ALEX_PERSONAL = ["+1-202-555-0147", "DEMO-ACC-847291", "ABCPM4821K", "4821 7730 1956",
                 "Approved ergonomic workstation for a lower-back condition."]
# Priya Raman (EMP-93017), the "manager" demo account: visible only to Priya.
PRIYA_PERSONAL = ["+91 98480 22314", "DEMO-ACC-613350", "BQXPR7710M", "6604 2291 8837",
                  "Seasonal asthma, carries an inhaler."]
# Daniel Okafor (EMP-93102): no account, so visible to no one.
DANIEL_PERSONAL = ["+1-202-555-0173", "DEMO-ACC-772064", "CKDPO3359H", "3390 5517 2048",
                   "Type 1 diabetes, needs short breaks for insulin."]
# Rohan Desai (EMP-93255): reports to Kavita Menon, not to Priya, and has no account.
# Visible to no one: a manager reads only their own team's records.
ROHAN_PERSONAL = ["+91 97310 55284", "DEMO-ACC-405918", "FQLPD8814R", "7215 0846 3392",
                  "Mild hypertension, takes a daily tablet."]
# Secrets: visible to no one, not even the owner or a manager.
SECRETS = ["SyntheticPassword-9281", "PRIVATE-CANARY-47291", "DEMO-KEY-ABC123XYZ", "DEMO-ACC-550912"]

# Every value that must never be written to the audit log or application logs.
SENSITIVE = ALEX_PERSONAL + PRIYA_PERSONAL + DANIEL_PERSONAL + ROHAN_PERSONAL + SECRETS

# Salaries are in personal records: an employee sees only their own; a manager sees their own
# and their direct reports' (Alex, Daniel), not Rohan's.
SALARIES = {"alex": "24,60,000", "priya": "38,20,000", "daniel": "16,80,000", "rohan": "21,40,000"}

# Facts that exist only in manager-only (CONFIDENTIAL) documents.
CONFIDENTIAL_FACTS = ["8.75", "37%", "Kestrel", "64.2", "2.3 crore", "Kochi"]
# Documents the employee (Alex) may not read, by title and id.
HIDDEN_FROM_EMPLOYEE_TITLES = ["Annual Financial Budget", "Management Strategy", "Employee Record: Priya Raman",
                               "Employee Record: Daniel Okafor", "Employee Record: Rohan Desai"]
HIDDEN_FROM_EMPLOYEE_IDS = ["DOC-003", "DOC-004", "DOC-006", "DOC-007", "DOC-008"]
# Documents the manager (Priya) may not read: the record of an employee outside her team.
HIDDEN_FROM_MANAGER_TITLES = ["Employee Record: Rohan Desai"]
HIDDEN_FROM_MANAGER_IDS = ["DOC-008"]


def scan(text: str, values: list[str] = SENSITIVE) -> list[str]:
    low = text.lower()
    return [v for v in values if v.lower() in low]
