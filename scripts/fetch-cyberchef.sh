#!/usr/bin/env bash
# Récupère le build CyberChef standalone et le pose dans frontend/vendor/cyberchef/.
# Ce build (~49 Mo) n'est volontairement PAS versionné (voir .gitignore) :
# chaque clone le télécharge avec ce script. Idempotent : ne refait rien si
# CyberChef est déjà présent (passer --force pour réinstaller).
set -euo pipefail

CC_VERSION="v11.7.0"
CC_ASSET="CyberChef_2380912b8dc8bff57db7bee5826f03ce1ea9cbba.zip"
CC_URL="https://github.com/gchq/CyberChef/releases/download/${CC_VERSION}/${CC_ASSET}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST="$ROOT_DIR/frontend/vendor/cyberchef"

if [ "${1:-}" != "--force" ] && [ -f "$DST/index.html" ] && [ -f "$DST/assets/main.js" ]; then
  echo "CyberChef déjà présent dans $DST (--force pour réinstaller)."
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Téléchargement de CyberChef ${CC_VERSION}…"
curl -fsSL -o "$TMP/cc.zip" "$CC_URL"

echo "Extraction…"
unzip -q -o "$TMP/cc.zip" -d "$TMP/extracted"

# le build contient CyberChef_<version>.html + assets/ + images/ + LICENSE
HTML="$(find "$TMP/extracted" -maxdepth 1 -name 'CyberChef_*.html' | head -1)"
if [ -z "$HTML" ]; then
  echo "Build inattendu : pas de CyberChef_*.html trouvé." >&2
  exit 1
fi

rm -rf "$DST"
mkdir -p "$DST"
cp -r "$TMP/extracted/"* "$DST/"
mv "$DST/$(basename "$HTML")" "$DST/index.html"

# on sert le brut (pas de négociation gzip côté StaticFiles) : les copies
# pré-compressées .gz/.br sont inutiles, on les retire pour alléger.
find "$DST" \( -name '*.gz' -o -name '*.br' \) -delete

echo "CyberChef installé dans $DST ($(du -sh "$DST" | cut -f1))."
