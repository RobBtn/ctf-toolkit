#!/usr/bin/env bash
# Installe les outils système + dépendances Python de CTF Toolkit.
# Distributions prises en charge (détection automatique) :
#   - Arch / CachyOS / Manjaro : pacman + AUR (yay ou paru)
#   - Debian / Ubuntu (y compris WSL) : apt
# Les noms de paquets sont les mêmes que dans backend/app/tool_catalog.py
# (dashboard « Outils détectés ») : garder les deux alignés.
#
# Relançable sans risque : ce qui est déjà installé est sauté. Un paquet
# introuvable n'empêche plus l'installation des autres (avant, un seul nom
# faux faisait échouer toute la transaction pacman).
set -uo pipefail

say()  { printf '\033[1;38;2;255;31;75m[setup]\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33m[setup] ⚠ %s\033[0m\n' "$1"; }

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAILED=()

if command -v pacman >/dev/null 2>&1; then
  DISTRO=arch
elif command -v apt-get >/dev/null 2>&1; then
  DISTRO=debian
else
  warn "Ni pacman ni apt trouvés : installe les outils à la main (voir le dashboard)."
  DISTRO=other
fi
say "Distribution détectée : $DISTRO"

# ── 1. Paquets système ──────────────────────────────────────────────────
if [ "$DISTRO" = arch ]; then
  PKGS=(
    python python-pip base-devel git
    file perl-image-exiftool binwalk foremost steghide zbar ffmpeg exiv2
    tesseract tesseract-data-eng poppler wireshark-cli
    sox soundtouch
    john hashcat openssl
    curl ffuf gobuster nikto hydra wfuzz sqlmap bind
    gdb radare2 binutils checksec ropgadget openbsd-netcat
    unzip 7zip unrar
    ruby nmap python-pipx
    # Les solve.py générés ont pour shebang #!/usr/bin/env python3 (système,
    # pas backend/.venv) -- sans ça ils échouent à l'exécution directe.
    python-pwntools python-pycryptodome python-gmpy2 python-sympy python-requests
  )
  AUR_PKGS=(stegseek feroxbuster nuclei whatweb hashid seclists wordlists volatility3 one-gadget)

  # On ne garde que les paquets présents dans les dépôts officiels : les
  # autres partent à l'AUR (une seule erreur annulerait tout pacman -S).
  REPO=(); NOT_REPO=()
  for p in "${PKGS[@]}"; do
    if pacman -Si "$p" >/dev/null 2>&1; then REPO+=("$p"); else NOT_REPO+=("$p"); fi
  done
  say "Installation pacman (${#REPO[@]} paquets)…"
  sudo pacman -S --needed --noconfirm "${REPO[@]}" || FAILED+=("pacman (voir ci-dessus)")

  AUR_HELPER=""
  command -v yay >/dev/null 2>&1 && AUR_HELPER=yay
  [ -z "$AUR_HELPER" ] && command -v paru >/dev/null 2>&1 && AUR_HELPER=paru
  AUR_ALL=("${NOT_REPO[@]}" "${AUR_PKGS[@]}")
  if [ -n "$AUR_HELPER" ]; then
    say "Installation AUR via $AUR_HELPER : ${AUR_ALL[*]}"
    for p in "${AUR_ALL[@]}"; do
      "$AUR_HELPER" -S --needed --noconfirm "$p" || FAILED+=("$p (AUR)")
    done
  else
    warn "Aucun helper AUR (yay/paru) : installe à la main : ${AUR_ALL[*]}"
    FAILED+=("${AUR_ALL[@]}")
  fi

elif [ "$DISTRO" = debian ]; then
  PKGS=(
    python3 python3-venv python3-pip build-essential git pipx
    file libimage-exiftool-perl binwalk foremost steghide stegseek zbar-tools
    ffmpeg exiv2 tesseract-ocr poppler-utils tshark
    sox soundstretch
    john hashcat openssl
    curl ffuf gobuster nikto hydra wfuzz sqlmap whatweb hashid dnsutils
    gdb radare2 binutils checksec python3-ropgadget netcat-openbsd
    unzip 7zip unrar
    ruby ruby-dev nmap golang-go
    python3-pwntools python3-pycryptodome python3-gmpy2 python3-sympy python3-requests
  )
  say "Mise à jour de la liste des paquets apt…"
  sudo apt-get update || warn "apt-get update a échoué -- on continue"
  # tshark pose une question (capture non-root) : on répond non, sans bloquer
  echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections 2>/dev/null || true
  AVAIL=(); for p in "${PKGS[@]}"; do
    if apt-cache show "$p" >/dev/null 2>&1; then AVAIL+=("$p"); else FAILED+=("$p (absent des dépôts apt)"); fi
  done
  say "Installation apt (${#AVAIL[@]} paquets)…"
  if ! sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "${AVAIL[@]}"; then
    warn "L'installation groupée a échoué : nouvel essai paquet par paquet"
    for p in "${AVAIL[@]}"; do
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$p" >/dev/null 2>&1 || FAILED+=("$p")
    done
  fi

  mkdir -p "$HOME/.local/bin"
  # Hors dépôts Ubuntu : volatility3 (pipx), nuclei (go), feroxbuster (binaire officiel)
  if ! command -v vol >/dev/null 2>&1 && command -v pipx >/dev/null 2>&1; then
    say "volatility3 via pipx…"; pipx install volatility3 || FAILED+=("volatility3")
  fi
  if ! command -v nuclei >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
    say "nuclei via go install (quelques minutes)…"
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || FAILED+=("nuclei")
  fi
  if ! command -v feroxbuster >/dev/null 2>&1; then
    say "feroxbuster (binaire officiel) dans ~/.local/bin…"
    curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s "$HOME/.local/bin" \
      || FAILED+=("feroxbuster")
  fi
  # SecLists (contient aussi rockyou) : ~1 Go, clone superficiel
  if [ ! -d /usr/share/seclists ]; then
    say "SecLists dans /usr/share/seclists (~1 Go)…"
    sudo git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/seclists || FAILED+=("seclists")
  fi
  if [ ! -f /usr/share/wordlists/rockyou.txt ] && [ -f /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz ]; then
    say "Extraction de rockyou.txt…"
    sudo mkdir -p /usr/share/wordlists
    sudo tar -xzf /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz -C /usr/share/wordlists || FAILED+=("rockyou")
  fi
fi

# ── 2. rockyou.txt (Arch : paquet 'wordlists') ──────────────────────────
ROCKYOU_GZ="/usr/share/wordlists/rockyou.txt.gz"
if [ -f "$ROCKYOU_GZ" ] && [ ! -f /usr/share/wordlists/rockyou.txt ]; then
  say "Décompression de rockyou.txt…"
  sudo gunzip -k "$ROCKYOU_GZ" || true
fi

# ── 3. Gems Ruby : zsteg, one_gadget ────────────────────────────────────
if command -v gem >/dev/null 2>&1; then
  for g in zsteg one_gadget; do
    if ! command -v "$g" >/dev/null 2>&1; then
      say "gem install --user-install $g…"
      gem install --user-install "$g" || FAILED+=("$g (gem)")
    fi
  done
fi

# ── 4. RsaCtfTool (pas sur PyPI : clone + venv dédié) ───────────────────
RSA_DIR="$HOME/.local/share/RsaCtfTool"
if [ ! -d "$RSA_DIR" ]; then
  say "Clonage de RsaCtfTool…"
  git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool.git "$RSA_DIR" || FAILED+=("RsaCtfTool")
fi
if [ -d "$RSA_DIR" ] && [ ! -x "$RSA_DIR/.venv/bin/python" ]; then
  python3 -m venv "$RSA_DIR/.venv" && "$RSA_DIR/.venv/bin/pip" install -q -r "$RSA_DIR/requirements.txt" \
    || FAILED+=("RsaCtfTool (dépendances)")
fi
if [ -d "$RSA_DIR" ]; then
  mkdir -p "$HOME/.local/bin"
  cat > "$HOME/.local/bin/RsaCtfTool.py" <<EOF
#!/usr/bin/env bash
exec "$RSA_DIR/.venv/bin/python" "$RSA_DIR/RsaCtfTool.py" "\$@"
EOF
  chmod +x "$HOME/.local/bin/RsaCtfTool.py"
fi

# ── CyberChef (build local, non versionné) ──────────────────────────────
say "CyberChef (frontend/vendor/cyberchef)…"
bash "$ROOT_DIR/scripts/fetch-cyberchef.sh" || FAILED+=("CyberChef")

# ── 5. venv Python + dépendances du backend ─────────────────────────────
say "venv Python (backend/.venv)…"
[ -x "$ROOT_DIR/backend/.venv/bin/python" ] || python3 -m venv "$ROOT_DIR/backend/.venv" || FAILED+=("venv backend")
if [ -x "$ROOT_DIR/backend/.venv/bin/pip" ]; then
  "$ROOT_DIR/backend/.venv/bin/pip" install -q --upgrade pip
  "$ROOT_DIR/backend/.venv/bin/pip" install -q -r "$ROOT_DIR/requirements.txt" || FAILED+=("requirements.txt")
  # pwntools, pycryptodome, gmpy2, sympy : pour les solve.py générés
  "$ROOT_DIR/backend/.venv/bin/pip" install -q pwntools pycryptodome gmpy2 sympy requests || FAILED+=("pwntools & co (venv)")
fi

echo
if [ ${#FAILED[@]} -eq 0 ]; then
  say "Terminé, tout est installé."
else
  warn "Terminé, mais ${#FAILED[@]} élément(s) n'ont pas pu être installés :"
  printf '   - %s\n' "${FAILED[@]}"
fi
say "Le dashboard de l'appli se met à jour tout seul (« Outils détectés »)."
say "Pour lancer l'appli : $ROOT_DIR/scripts/start.sh"
