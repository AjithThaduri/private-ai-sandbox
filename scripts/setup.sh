#!/usr/bin/env bash
# Staging step (needs internet): Python environment + inference engine check.
# Runs OUTSIDE the sandbox and never touches runtime data (var.noindex/).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT"

PYTHON="${PYTHON:-python3.13}"
command -v "$PYTHON" >/dev/null || PYTHON=python3
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "Python 3.11+ required (found $($PYTHON --version 2>&1)). Set PYTHON=/path/to/python3.x"; exit 1; }
PREFIX="$("$PYTHON" -c 'import os,sys; print(os.path.realpath(sys.base_prefix))')"
HOME_REAL="$(cd "$HOME" && pwd -P)"
case "$PREFIX/" in "$HOME_REAL"/*)
  echo "Python at $PREFIX lives under your home folder, which the sandbox cannot read."
  echo "Use a system-wide install (python.org installer or Homebrew), e.g. PYTHON=/opt/homebrew/bin/python3.13"; exit 1;;
esac
echo "Python: $($PYTHON --version) ($PREFIX)"

[ -d .venv ] || "$PYTHON" -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt
echo "Python dependencies installed (pinned in requirements.txt)."

if ! command -v llama-server >/dev/null; then
  echo "llama.cpp not found. Install it with:  brew install llama.cpp"
  echo "(or build a pinned release from https://github.com/ggml-org/llama.cpp and set PAS_LLAMA_SERVER)"
  exit 1
fi
HELP="$(llama-server --help 2>&1 || true)"
for flag in --offline --no-webui --no-slots --no-cache-idle-slots --api-key-file --reasoning; do
  grep -q -- "$flag" <<<"$HELP" || { echo "llama-server lacks required flag $flag; upgrade llama.cpp"; exit 1; }
done
echo "Inference engine: $(llama-server --version 2>&1 | head -1) (all required flags supported)"
echo "Next: make fetch-model && make init"
