#!/usr/bin/env bash
# Optional evidence (needs sudo): capture every NON-loopback packet sent or
# received by the running app and model processes while you ask questions.
# Uses macOS tcpdump's PKTAP interface, which tags packets with the owning
# process, so the filter is per process rather than per port.
#
# Positive control first: a throw-away process outside the sandbox opens one
# TCP connection to 1.1.1.1:443 (no data sent) under the same kind of
# per-process capture. It must be seen; otherwise an empty result for the app
# could simply mean the capture method is broken.
# Expected result: control > 0 packets, app and model 0 packets.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
PORT="${PAS_PORT:-8700}"
STAMP="$(date +%Y%m%d-%H%M%S)"
NOT_LOOPBACK="not (host 127.0.0.1 or host ::1)"

APP_PID="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN | head -1 || true)"
[ -n "$APP_PID" ] || { echo "runtime not running on 127.0.0.1:$PORT (start it with: make start)"; exit 1; }
LLM_PID="$(pgrep -P "$APP_PID" -f llama-server | head -1 || true)"

count() { tcpdump -n -r "$1" 2>/dev/null | wc -l | tr -d ' '; }

sudo -v  # ask for the password once, before anything runs in the background

# 1. Positive control
CTRL_OUT="$ROOT/evidence/capture_${STAMP}_control.pcap"
( sleep 3; exec nc -z -G 5 1.1.1.1 443 ) >/dev/null 2>&1 &
CTRL_PID=$!
sudo tcpdump -n -q -i pktap,all -Q "pid=$CTRL_PID" -w "$CTRL_OUT" "$NOT_LOOPBACK" 2>/dev/null &
CTRL_DUMP=$!
wait "$CTRL_PID" 2>/dev/null || true
sleep 1
sudo kill -INT "$CTRL_DUMP" 2>/dev/null || true
wait "$CTRL_DUMP" 2>/dev/null || true
CTRL_COUNT="$(count "$CTRL_OUT")"
echo "control: process $CTRL_PID (outside the sandbox) connecting to 1.1.1.1:443 -> $CTRL_COUNT packets captured"
if [ "$CTRL_COUNT" = "0" ]; then
  echo "RESULT: INCONCLUSIVE - the capture did not see the control connection (host offline, or capture not working)"
  exit 1
fi

# 2. The app and model processes
OUT="$ROOT/evidence/capture_${STAMP}.pcap"
FILTER="pid=$APP_PID"; [ -n "$LLM_PID" ] && FILTER="$FILTER or pid=$LLM_PID"
echo
echo "app pid: $APP_PID   llama-server pid: ${LLM_PID:-not found}"
echo "capturing non-loopback traffic for: $FILTER"
echo "-> now ask questions in the browser. Press Enter here to stop."
sudo tcpdump -n -q -i pktap,all -Q "$FILTER" -w "$OUT" "$NOT_LOOPBACK" 2>/dev/null &
TCPDUMP=$!
sleep 1
read -r _
sudo kill -INT "$TCPDUMP" 2>/dev/null || true
wait "$TCPDUMP" 2>/dev/null || true

COUNT="$(count "$OUT")"
echo
echo "non-loopback packets from app/model processes during capture: $COUNT"
echo "capture files: ${CTRL_OUT#"$ROOT"/} (control), ${OUT#"$ROOT"/}"
[ "$COUNT" = "0" ] && echo "RESULT: no external traffic observed (control connection was seen by the same method)" \
                   || echo "RESULT: external traffic observed - inspect the capture"
