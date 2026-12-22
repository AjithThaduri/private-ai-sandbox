#!/usr/bin/env bash
# Run a command inside the Seatbelt profile sandbox/private-ai.sb.
# The one place the sandbox parameters are built: scripts/start.sh uses it for
# the service; the verifier and the model evaluation use it for their probes.
#
#   scripts/sandbox-run.sh <program> [args...]
#
# Honours PAS_STATE_DIR and PAS_RUN_DIR (defaults: var.noindex/ and run/). Both must be
# inside the project folder: the profile allows reading data only there.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
STATE_DIR="${PAS_STATE_DIR:-$ROOT/var.noindex}"
RUN_DIR="${PAS_RUN_DIR:-$ROOT/run}"
mkdir -p "$STATE_DIR" "$RUN_DIR" && chmod 700 "$STATE_DIR" "$RUN_DIR"
STATE_DIR="$(cd "$STATE_DIR" && pwd -P)"   # Seatbelt matches real paths
RUN_DIR="$(cd "$RUN_DIR" && pwd -P)"
for dir in "$STATE_DIR" "$RUN_DIR"; do
  case "$dir/" in
    "$ROOT"/*) ;;
    *) echo "sandbox-run: $dir is outside $ROOT; the sandbox could not read it" >&2; exit 2 ;;
  esac
done
HOME_DIR="$(cd "$HOME" && pwd -P)"

realpath_py() { "$ROOT/.venv/bin/python" -I -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"; }

# The only programs the sandbox may execute: this Python and llama.cpp.
PYTHON_PREFIX="$("$ROOT/.venv/bin/python" -I -c 'import os,sys; print(os.path.realpath(sys.base_prefix))')"
LLAMA_BIN="${PAS_LLAMA_SERVER:-$(command -v llama-server || true)}"
[ -n "$LLAMA_BIN" ] || { echo "llama-server not found (brew install llama.cpp, or set PAS_LLAMA_SERVER)" >&2; exit 1; }
LLAMA_BIN="$(realpath_py "$LLAMA_BIN")"
LLAMA_PREFIX="$(dirname "$(dirname "$LLAMA_BIN")")"
case "$PYTHON_PREFIX/" in "$HOME_DIR"/*)
  echo "Python under the home folder ($PYTHON_PREFIX) cannot be read inside the sandbox; use a system-wide Python 3.11+." >&2; exit 1;;
esac

# The sandboxed runtime may not run /sbin/route itself, so the LAN gateway used
# by the attestation probe is looked up here, outside the sandbox.
GW="$(/sbin/route -n get default 2>/dev/null | awk '/gateway:/{print $2}' || true)"

# Nothing inside should even try a proxy or a model hub.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
export HF_HUB_OFFLINE=1 LLAMA_ARG_OFFLINE=1 PAS_STATE_DIR="$STATE_DIR" PAS_RUN_DIR="$RUN_DIR" \
       PAS_LLAMA_SERVER="$LLAMA_BIN" PAS_LAN_GATEWAY="$GW"

cd "$ROOT"
exec /usr/bin/sandbox-exec -f "$ROOT/sandbox/private-ai.sb" \
  -D PROJECT_DIR="$ROOT" -D SEED_DIR="$ROOT/data/seed" \
  -D STATE_DIR="$STATE_DIR" -D RUN_DIR="$RUN_DIR" \
  -D HOME_DIR="$HOME_DIR" -D KEYCHAIN_DIR="$HOME_DIR/Library/Keychains" \
  -D PYTHON_PREFIX="$PYTHON_PREFIX" -D LLAMA_PREFIX="$LLAMA_PREFIX" \
  "$@"
