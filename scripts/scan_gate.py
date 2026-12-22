#!/usr/bin/env python3
"""Pass/fail gate over the raw JSON reports written by scripts/security_scan.sh (standard library only).

    scan_gate.py bandit        bandit.json
    scan_gate.py pip-audit     pip-audit.json
    scan_gate.py detect-secrets detect-secrets-baseline.json

Everything is derived from the tool output. A finding is "accepted" only if it matches an
entry in scripts/security_scan_accepted.json, and every entry must carry a written justification.
Exit code: 0 = PASS, 1 = FAIL (unaccepted finding), 2 = report missing/unreadable (also a failure).
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACCEPTED = ROOT / "scripts" / "security_scan_accepted.json"
GATED_DIRS = ("app/", "scripts/")


def accepted(tool: str) -> list[dict]:
    if not ACCEPTED.is_file():
        return []
    entries = json.loads(ACCEPTED.read_text()).get(tool, [])
    for e in entries:
        if not str(e.get("justification", "")).strip():
            raise SystemExit(f"{ACCEPTED.name}: every accepted finding needs a justification: {e}")
    return entries


def source_line(rel: str, n: int) -> str:
    try:
        return (ROOT / rel).read_text().splitlines()[n - 1].strip()
    except (OSError, IndexError):
        return ""


def rel(path: str) -> str:
    p = Path(path)
    return str(p.resolve().relative_to(ROOT)) if p.is_absolute() else path.removeprefix("./")


def bandit(report: Path) -> int:
    data = json.loads(report.read_text())
    if data.get("errors"):
        print(f"  bandit reported errors: {data['errors']}")
        return 2
    acc = accepted("bandit")
    by_sev, failures, lines = Counter(), [], []
    for r in data["results"]:
        f, n, sev = rel(r["filename"]), r["line_number"], r["issue_severity"]
        by_sev[sev] += 1
        match = next((a for a in acc if a["test_id"] == r["test_id"] and a["filename"] == f
                      and a["line_text"] == source_line(f, n)), None)
        status = "accepted" if match else ("FAIL" if sev in ("MEDIUM", "HIGH") else "low-info")
        if status == "FAIL":
            failures.append(r)
        lines.append(f"{sev:<6} {r['issue_confidence']:<6} {r['test_id']} {f}:{n}  {r['issue_text']}  [{status}]")
    m = data.get("metrics", {}).get("_totals", {})
    print(f"bandit: {int(m.get('loc', 0))} lines scanned; findings HIGH={by_sev['HIGH']} MEDIUM={by_sev['MEDIUM']} LOW={by_sev['LOW']}"
          f"; MEDIUM/HIGH not accepted={len(failures)}")
    for ln in sorted(lines):
        print("  " + ln)
    return 1 if failures else 0


def pip_audit(report: Path) -> int:
    data = json.loads(report.read_text())
    deps = data.get("dependencies", [])
    vulnerable = [d for d in deps if d.get("vulns")]
    skipped = [d for d in deps if "skip_reason" in d]
    print(f"pip-audit: {len(deps)} packages audited, {len(vulnerable)} with known vulnerabilities, {len(skipped)} skipped")
    for d in vulnerable:
        for v in d["vulns"]:
            fixes = ", ".join(v.get("fix_versions") or []) or "no fixed version published"
            print(f"  {d['name']}=={d['version']}  {v['id']} {v.get('aliases', '')}  fix: {fixes}")
    for d in skipped:
        print(f"  skipped {d['name']}: {d['skip_reason']}")
    return 1 if vulnerable else 0


def detect_secrets(report: Path) -> int:
    data = json.loads(report.read_text())
    acc = accepted("detect-secrets")
    failures, elsewhere, nacc, total = [], [], 0, 0
    for f, items in sorted(data["results"].items()):
        for it in items:
            total += 1
            line = f"{f}:{it['line_number']} {it['type']} (hash {it['hashed_secret'][:8]}...)"
            if any(a["filename"] == f and a["hashed_secret"] == it["hashed_secret"] for a in acc):
                nacc += 1
                print(f"  accepted: {line}")
            elif f.startswith(GATED_DIRS):
                failures.append(line)
                print(f"  FAIL: {line}")
            else:
                elsewhere.append(line)
                print(f"  flagged (outside app/ and scripts/, informational): {line}")
    print(f"detect-secrets: {len(data['results'])} files with findings, {total} flagged strings; "
          f"accepted={nacc}, unaccepted in app/ or scripts/={len(failures)}, other={len(elsewhere)}")
    return 1 if failures else 0


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("bandit", "pip-audit", "detect-secrets"):
        print(__doc__)
        return 2
    tool, report = sys.argv[1], Path(sys.argv[2])
    try:
        return {"bandit": bandit, "pip-audit": pip_audit, "detect-secrets": detect_secrets}[tool](report)
    except (OSError, ValueError, KeyError) as e:
        print(f"{tool}: report {report} missing or unreadable ({type(e).__name__}: {e})")
        return 2


if __name__ == "__main__":
    sys.exit(main())
