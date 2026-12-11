#!/usr/bin/env bash
# Lance le serveur CTF Toolkit en arrière-plan (ne bloque pas le terminal).
# Rejoue en cas de modif du code grâce à --reload. Idempotent : si le
# serveur tourne déjà, affiche juste l'URL et ne relance rien.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT_DIR/backend/.venv"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/ctf-toolkit"
PIDFILE="$STATE_DIR/server.pid"
LOGFILE="$STATE_DIR/server.log"
PORT="${CTF_TOOLKIT_PORT:-8000}"
URL="http://127.0.0.1:$PORT"

mkdir -p "$STATE_DIR"

if [ ! -d "$VENV" ]; then
  echo "Venv absent — lance d'abord scripts/setup.sh" >&2
  exit 1
fi

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "Déjà lancé (PID $(cat "$PIDFILE")) — $URL"
  exit 0
fi

export CTF_DIR="${CTF_DIR:-$HOME/ctf}"
export WORDLISTS="${WORDLISTS:-/usr/share/seclists}"

cd "$ROOT_DIR/backend"
setsid "$VENV/bin/uvicorn" app.main:app --host 127.0.0.1 --port "$PORT" --reload \
  > "$LOGFILE" 2>&1 < /dev/null &
disown
echo $! > "$PIDFILE"

echo "CTF Toolkit lancé en arrière-plan (PID $!) — $URL"
echo "Logs : $LOGFILE"
if grep -qi microsoft /proc/version 2>/dev/null; then
  # WSL : ouvre le navigateur Windows (localhost est partagé avec Windows)
  if command -v wslview >/dev/null 2>&1; then (wslview "$URL" >/dev/null 2>&1 &)
  elif command -v cmd.exe >/dev/null 2>&1; then (cd /mnt/c 2>/dev/null; cmd.exe /c start "" "$URL" >/dev/null 2>&1 &)
  fi
elif command -v xdg-open >/dev/null 2>&1; then
  (xdg-open "$URL" >/dev/null 2>&1 &)
fi
true
