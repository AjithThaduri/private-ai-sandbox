#!/usr/bin/env bash
# Staging / update step: obtain a pinned model, verify it, install it.
# Runs OUTSIDE the sandbox (it needs the network) and never reads runtime data.
#
#   scripts/fetch_model.sh [granite|ministral|gemma]            download from the publisher
#   scripts/fetch_model.sh [granite|...] --from /path/file.gguf  import a file brought in offline
#
# The file is accepted only if its SHA-256 equals the value pinned below (the
# publisher's LFS hash at the pinned revision). The runtime re-checks the hash
# on every start and refuses to run on mismatch.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
CHOICE="${1:-granite}"

case "$CHOICE" in
  granite)
    NAME="IBM Granite 4.1 3B Instruct (Q4_K_M)"; REPO="ibm-granite/granite-4.1-3b-GGUF"
    REV="ab4701481089b58a082ef63cc1cee738887293ff"; FILE="granite-4.1-3b-Q4_K_M.gguf"  # pragma: allowlist secret (public hash)
    SHA="662b0626cd58f443baea23559b469df6576a81d349649c59413b36a9fb32eb29"; LICENSE="Apache-2.0" ;;  # pragma: allowlist secret (public hash)
  ministral)
    NAME="Mistral Ministral 3 3B Instruct 2512 (Q4_K_M)"; REPO="mistralai/Ministral-3-3B-Instruct-2512-GGUF"
    REV="eb599d408350ea2bb60452cb86be7c7b2fc28227"; FILE="Ministral-3-3B-Instruct-2512-Q4_K_M.gguf"  # pragma: allowlist secret (public hash)
    SHA="9ed150d4367e68df0ac8e1540f6ddc65b42d0ee26378329d1ecbca60f93fc5f8"; LICENSE="Apache-2.0" ;;  # pragma: allowlist secret (public hash)
  gemma)
    NAME="Google Gemma 4 E2B Instruct (Q4_0)"; REPO="ggml-org/gemma-4-E2B-it-GGUF"
    REV="2a8538c2e2d4687953a86c422c7c623cfd022880"; FILE="gemma-4-E2B-it-Q4_0.gguf"  # pragma: allowlist secret (public hash)
    SHA="8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52"; LICENSE="Apache-2.0" ;;  # pragma: allowlist secret (public hash)
  *) echo "unknown model '$CHOICE' (granite|ministral|gemma)"; exit 2 ;;
esac

mkdir -p "$ROOT/models/.staging"
STAGED="$ROOT/models/.staging/$FILE"

if [ "${2:-}" = "--from" ]; then
  echo "importing $3 (offline transfer)"
  cp "$3" "$STAGED"
else
  URL="https://huggingface.co/$REPO/resolve/$REV/$FILE"
  echo "downloading $REPO@${REV:0:10} / $FILE"
  curl -fL --retry 3 --progress-bar -o "$STAGED" "$URL"
fi

echo "verifying SHA-256 ..."
ACTUAL="$(shasum -a 256 "$STAGED" | cut -d' ' -f1)"
if [ "$ACTUAL" != "$SHA" ]; then
  echo "INTEGRITY FAILURE: expected $SHA, got $ACTUAL. File rejected."
  rm -f "$STAGED"; exit 1
fi
mv "$STAGED" "$ROOT/models/$FILE"
chmod 0444 "$ROOT/models/$FILE"

cat > "$ROOT/models/MANIFEST.json" <<EOF
{
  "name": "$NAME",
  "file": "$FILE",
  "sha256": "$SHA",
  "source": "huggingface.co/$REPO",
  "revision": "$REV",
  "license": "$LICENSE",
  "installed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
echo "installed models/$FILE (read-only) and models/MANIFEST.json"
