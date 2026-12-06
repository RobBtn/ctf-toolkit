#!/usr/bin/env bash
# Arrête le serveur CTF Toolkit lancé par start.sh.
set -euo pipefail
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/ctf-toolkit"
PIDFILE="$STATE_DIR/server.pid"

if [ ! -f "$PIDFILE" ] || ! kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "Pas en cours d'exécution."
  rm -f "$PIDFILE"
  exit 0
fi

kill "$(cat "$PIDFILE")"
rm -f "$PIDFILE"
echo "Arrêté."
