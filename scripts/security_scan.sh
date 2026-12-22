#!/usr/bin/env bash
# Static / supply-chain security scan. Writes evidence to evidence/security-scans/.
#   bandit          static analysis of app/ and scripts/ (tests/ is not scanned, so assert is not an issue)
#   pip-audit       known vulnerabilities in the pinned runtime dependencies (online lookup: sends only
#                   package names and versions to the vulnerability database)
#   CycloneDX SBOM  runtime Python packages + the llama.cpp engine and the model (from local lock files)
#   detect-secrets  hard-coded secrets in the repository (excluding synthetic seed/test data and runtime state)
# Exit 1 if: bandit has an un-accepted MEDIUM/HIGH finding, pip-audit finds a known vulnerability,
# detect-secrets flags an un-accepted string in app/ or scripts/, or any tool fails to run.
# Accepted findings (with a written justification each) live in scripts/security_scan_accepted.json.
# Needs the dev tools:  make setup-dev
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT"
PY=".venv/bin/python"
BIN=".venv/bin"
OUT="evidence/security-scans"

for t in bandit pip-audit cyclonedx-py detect-secrets; do
  [ -x "$BIN/$t" ] || { echo "$t not found in .venv. Run: make setup-dev"; exit 2; }
done
mkdir -p "$OUT"
rm -f "$OUT"/bandit.json "$OUT"/bandit-summary.txt "$OUT"/pip-audit.json "$OUT"/pip-audit-summary.txt \
      "$OUT"/sbom.cdx.json "$OUT"/detect-secrets-baseline.json "$OUT"/detect-secrets-summary.txt "$OUT"/tool-versions.txt

{
  echo "scan date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "python:    $($PY --version 2>&1)"
  echo "bandit:         $($BIN/bandit --version 2>&1 | head -1)"
  echo "pip-audit:      $($BIN/pip-audit --version 2>&1)"
  echo "cyclonedx-py:   $($BIN/cyclonedx-py --version 2>&1)"
  echo "detect-secrets: $($BIN/detect-secrets --version 2>&1)"
} | tee "$OUT/tool-versions.txt"
echo

declare -a NAMES=() RESULTS=()
record() { NAMES+=("$1"); RESULTS+=("$2"); }

# ---------------------------------------------------------------- bandit
echo "== bandit (app/, scripts/) =="
set +e
"$BIN/bandit" -r app scripts -f json -o "$OUT/bandit.json" -q 2>"$OUT/.bandit.err"
set -e
set +e; "$PY" scripts/scan_gate.py bandit "$OUT/bandit.json" | tee "$OUT/bandit-summary.txt"; rc=${PIPESTATUS[0]}; set -e
[ "$rc" = 0 ] && record bandit PASS || record bandit FAIL
rm -f "$OUT/.bandit.err"

# ---------------------------------------------------------------- pip-audit
echo; echo "== pip-audit (requirements.txt) =="
set +e
"$BIN/pip-audit" -r requirements.txt -f json -o "$OUT/pip-audit.json" --progress-spinner off 2>"$OUT/.pip-audit.err"
pa_rc=$?
set -e
[ "$pa_rc" -le 1 ] || { echo "pip-audit did not complete (exit $pa_rc; needs internet):"; sed 's/^/  /' "$OUT/.pip-audit.err"; rm -f "$OUT/pip-audit.json"; }
set +e; "$PY" scripts/scan_gate.py pip-audit "$OUT/pip-audit.json" | tee "$OUT/pip-audit-summary.txt"; rc=${PIPESTATUS[0]}; set -e
[ "$rc" = 0 ] && record pip-audit PASS || record pip-audit FAIL
rm -f "$OUT/.pip-audit.err"

# ---------------------------------------------------------------- SBOM
echo; echo "== CycloneDX SBOM =="
set +e
{ "$BIN/cyclonedx-py" environment --of JSON --sv 1.6 -o "$OUT/sbom.cdx.json" "$BIN/python" \
    && "$PY" scripts/sbom_extras.py "$OUT/sbom.cdx.json" --requirements requirements.txt --resolved "$OUT/pip-audit.json" --models-dir models \
    && "$PY" - "$OUT/sbom.cdx.json" <<'PYEOF'
import json, sys
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
text = open(sys.argv[1]).read()
err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
if err:
    print("  SBOM fails CycloneDX 1.6 schema validation:", err); sys.exit(1)
bom = json.loads(text)
kinds = {}
for c in bom["components"]:
    kinds[c["type"]] = kinds.get(c["type"], 0) + 1
print(f"sbom: valid CycloneDX {bom['specVersion']}, {len(bom['components'])} components " + str(kinds))
PYEOF
}
rc=$?
set -e
[ "$rc" = 0 ] && record sbom PASS || { rm -f "$OUT/sbom.cdx.json"; record sbom FAIL; }

# ---------------------------------------------------------------- detect-secrets
echo; echo "== detect-secrets =="
# Excluded: environments, runtime state, models, evidence output, synthetic seed/test data, caches,
# and the accepted-findings list (it holds the tool's hashes of already-reviewed strings, not secrets).
EXCLUDE='(^|/)(\.venv|var\.noindex|\.verify\.noindex|\.uitest\.noindex|models|run|evidence|data/seed|tests|\.pytest_cache|__pycache__)/|(^|/)\.DS_Store$|^scripts/security_scan_accepted\.json$'
set +e
"$BIN/detect-secrets" scan --all-files --exclude-files "$EXCLUDE" . > "$OUT/detect-secrets-baseline.json" 2>"$OUT/.ds.err"
ds_rc=$?
set -e
[ "$ds_rc" = 0 ] || { echo "detect-secrets failed (exit $ds_rc)"; sed 's/^/  /' "$OUT/.ds.err"; rm -f "$OUT/detect-secrets-baseline.json"; }
set +e; "$PY" scripts/scan_gate.py detect-secrets "$OUT/detect-secrets-baseline.json" | tee "$OUT/detect-secrets-summary.txt"; rc=${PIPESTATUS[0]}; set -e
[ "$rc" = 0 ] && record detect-secrets PASS || record detect-secrets FAIL
rm -f "$OUT/.ds.err"

# ---------------------------------------------------------------- summary
echo; echo "================ SECURITY SCAN SUMMARY ================"
status=0
for i in "${!NAMES[@]}"; do
  printf '  %-15s %s\n' "${NAMES[$i]}" "${RESULTS[$i]}"
  [ "${RESULTS[$i]}" = PASS ] || status=1
done
[ "$status" = 0 ] && echo "OVERALL: PASS" || echo "OVERALL: FAIL"
echo "evidence: $OUT/  (triage: $OUT/SUMMARY.md)"
exit "$status"
