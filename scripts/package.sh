#!/usr/bin/env bash
# Build the submission archive: source, docs and evidence only.
# Excludes model weights, the virtualenv, runtime state, keys, sockets and caches,
# then checks the archive for anything that should not be in it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
NAME="private-ai-sandbox"
OUT="$(dirname "$ROOT")/${NAME}-submission.zip"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

rsync -a \
  --exclude '.venv/' --exclude 'var.noindex/' --exclude '.verify.noindex/' --exclude '.uitest.noindex/' \
  --exclude 'run/' --exclude 'models/*.gguf' --exclude 'models/.staging/' --exclude 'models/candidates/' \
  --exclude 'models/MANIFEST.json' --exclude 'models/ENGINE.lock.json' --exclude '*.pcap' --exclude '__pycache__/' --exclude '.pytest_cache/' \
  --exclude '.DS_Store' --exclude '.git/' \
  "$ROOT/" "$STAGE/$NAME/"
mkdir -p "$STAGE/$NAME/models" "$STAGE/$NAME/run"
touch "$STAGE/$NAME/models/.keep" "$STAGE/$NAME/run/.keep"

# Safety checks on the staged tree
fail=0
if find "$STAGE" -name '*.gguf' -o -name 'users.json' -o -name '*.pem' -o -name '*.key' | grep -q .; then
  echo "ABORT: weights, user store or key material found in package"; fail=1
fi
# Raw synthetic private values may appear only in the seed documents and the test fixtures
CANARIES="DEMO-ACC-847291|SyntheticPassword-9281|PRIVATE-CANARY-47291"
leaks=$(grep -rIl -E "$CANARIES" "$STAGE/$NAME" | grep -v -E "/data/seed/|/tests/|/scripts/package.sh" || true)
if [ -n "$leaks" ]; then
  echo "ABORT: raw synthetic private values found outside seed/test files:"; echo "$leaks"; fail=1
fi
# Scan evidence (make scan) ships with the package; the detect-secrets baseline must hold hashes only, never raw values
SCANS="$STAGE/$NAME/evidence/security-scans"
if [ -d "$SCANS" ]; then
  if [ -f "$SCANS/detect-secrets-baseline.json" ] && ! python3 - "$SCANS/detect-secrets-baseline.json" <<'PYEOF'
import json, sys
ok = {"type", "filename", "hashed_secret", "is_verified", "is_secret", "line_number"}
bad = {k for items in json.load(open(sys.argv[1]))["results"].values() for r in items for k in r} - ok
sys.exit(1 if bad else 0)
PYEOF
  then
    echo "ABORT: detect-secrets baseline contains fields other than hashes"; fail=1
  fi
  echo "including $(find "$SCANS" -type f | wc -l | tr -d ' ') files from evidence/security-scans/"
else
  echo "WARNING: evidence/security-scans/ not found; run 'make setup-dev && make scan' first"
fi
[ "$fail" = 0 ] || exit 1

rm -f "$OUT"
(cd "$STAGE" && zip -qr "$OUT" "$NAME")
echo "created $OUT ($(du -h "$OUT" | cut -f1)), $(unzip -l "$OUT" | tail -1 | awk '{print $2}') files"
