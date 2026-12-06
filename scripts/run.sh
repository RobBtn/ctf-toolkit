#!/usr/bin/env bash
# Lance le serveur CTF Toolkit en local (http://127.0.0.1:8000).
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT_DIR/backend/.venv"

if [ ! -d "$VENV" ]; then
  echo "Venv absent — lance d'abord scripts/setup.sh" >&2
  exit 1
fi

export CTF_DIR="${CTF_DIR:-$HOME/ctf}"
export WORDLISTS="${WORDLISTS:-/usr/share/seclists}"

cd "$ROOT_DIR/backend"
exec "$VENV/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8000 --reload
