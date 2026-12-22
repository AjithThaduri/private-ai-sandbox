#!/usr/bin/env bash
# Start the protected runtime: the FastAPI app and (as its child) llama-server,
# both confined by the Seatbelt profile sandbox/private-ai.sb.
# The application re-checks this at startup and refuses to run if any egress
# or confinement probe succeeds, or if the kernel does not report it as sandboxed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
exec "$ROOT/scripts/sandbox-run.sh" "$ROOT/.venv/bin/python" -B -E -s -m app.main
