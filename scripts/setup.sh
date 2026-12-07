#!/usr/bin/env bash
# Installe les outils système + dépendances Python de CTF Toolkit.
# Pensé pour Arch/CachyOS (pacman + AUR via yay/paru) ; les sections sont
# commentées pour s'adapter facilement à une autre distro.
set -euo pipefail

say() { printf '\033[1;38;2;255;31;75m[setup]\033[0m %s\n' "$1"; }

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ── 1. Paquets officiels (pacman) ───────────────────────────────────────
PACMAN_PKGS=(
  python python-pip base-devel git
  file exiftool binwalk foremost steghide zbar ffmpeg exiv2
  wireshark-cli
  john hashcat openssl
  curl ffuf gobuster nikto hydra wfuzk
  gdb radare2 binutils
  unzip p7zip unrar
  ruby
  nmap
  sox soundtouch
  # Les solve.py générés ont pour shebang #!/usr/bin/env python3 (système,
  # pas backend/.venv) -- sans ça ils échouent à l'exécution directe sur
  # une machine neuve malgré l'install ci-dessous dans le venv.
  python-pwntools python-pycryptodome python-gmpy2 python-sympy python-requests
)

say "Installation des paquets pacman…"
sudo pacman -S --needed --noconfirm "${PACMAN_PKGS[@]}" || \
  say "Certains paquets pacman ont échoué (nom différent selon le dépôt ?) — continue."

# ── 2. AUR (yay ou paru) ────────────────────────────────────────────────
AUR_HELPER=""
command -v yay >/dev/null 2>&1 && AUR_HELPER=yay
[ -z "$AUR_HELPER" ] && command -v paru >/dev/null 2>&1 && AUR_HELPER=paru

AUR_PKGS=(
  stegseek feroxbuster sqlmap nuclei whatweb checksec hashid
  seclists wordlists volatility3 ghidra one-gadget
)

if [ -n "$AUR_HELPER" ]; then
  say "Installation des paquets AUR via $AUR_HELPER…"
  "$AUR_HELPER" -S --needed --noconfirm "${AUR_PKGS[@]}" || \
    say "Certains paquets AUR ont échoué — installe-les à la main si besoin."
else
  say "Aucun helper AUR (yay/paru) trouvé : installe manuellement si besoin :"
  printf '  %s\n' "${AUR_PKGS[@]}"
fi

# ── 3. rockyou.txt (via le paquet 'wordlists', sinon téléchargement direct) ─
ROCKYOU_GZ="/usr/share/wordlists/rockyou.txt.gz"
ROCKYOU="/usr/share/wordlists/rockyou.txt"
if [ -f "$ROCKYOU_GZ" ] && [ ! -f "$ROCKYOU" ]; then
  say "Décompression de rockyou.txt…"
  sudo gunzip -k "$ROCKYOU_GZ" || true
fi

# ── 4. zsteg (gem Ruby) ──────────────────────────────────────────────────
if command -v gem >/dev/null 2>&1; then
  say "Installation de zsteg (gem --user-install)…"
  gem install --user-install zsteg || say "échec gem install zsteg"
fi

# ── 5. RsaCtfTool (pas sur PyPI : clone + pip) ──────────────────────────
RSA_DIR="$HOME/.local/share/RsaCtfTool"
if [ ! -d "$RSA_DIR" ]; then
  say "Clonage de RsaCtfTool…"
  git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool.git "$RSA_DIR" || true
  if [ -d "$RSA_DIR" ]; then
    pip install --user -r "$RSA_DIR/requirements.txt" || true
    ln -sf "$RSA_DIR/RsaCtfTool.py" "$HOME/.local/bin/RsaCtfTool.py" 2>/dev/null || true
    chmod +x "$RSA_DIR/RsaCtfTool.py"
  fi
fi

# ── 6. venv Python + dépendances du backend ─────────────────────────────
say "Création du venv Python (backend/.venv)…"
python3 -m venv "$ROOT_DIR/backend/.venv"
"$ROOT_DIR/backend/.venv/bin/pip" install --upgrade pip
"$ROOT_DIR/backend/.venv/bin/pip" install -r "$ROOT_DIR/requirements.txt"
# pwntools, pycryptodome, gmpy2, sympy : pour les solve.py générés
"$ROOT_DIR/backend/.venv/bin/pip" install pwntools pycryptodome gmpy2 sympy requests || true

say "Terminé. Pour lancer l'appli :"
echo "    $ROOT_DIR/scripts/run.sh"
say "Vérifie le dashboard \"Outils\" de l'appli pour voir ce qui manque encore."
