#!/usr/bin/env bash
# Installe les outils système + dépendances Python de CTF Toolkit.
#
#   ./scripts/setup.sh          tout ce que le dashboard vérifie
#   ./scripts/setup.sh --full   + les gros outils optionnels (Ghidra, Caido)
#
# Distributions prises en charge (détection automatique) :
#   - Arch / CachyOS / Manjaro / EndeavourOS : pacman + AUR (yay ou paru,
#     yay est installé automatiquement s'il manque)
#   - Debian / Ubuntu / Kali / Mint (y compris WSL) : apt
#   - autre : seulement ce qui s'installe sans gestionnaire de paquets
#     (pipx, gem, binaires GitHub) -- le reste est listé à la fin
#
# La liste des outils vient de backend/app/tool_catalog.py, la MÊME que
# celle du dashboard (« Outils détectés ») : avant, setup.sh avait sa
# propre copie, et ce que le setup installait ne correspondait plus à ce
# que le dashboard vérifiait. Pour chaque outil absent des dépôts (selon
# la version d'Ubuntu par exemple), le catalogue donne une solution de
# repli (pipx, gem, binaire officiel GitHub, .deb officiel...).
#
# Relançable sans risque : ce qui est déjà installé est sauté. Un paquet
# introuvable n'empêche pas l'installation des autres, et à la fin le
# script affiche exactement ce que le dashboard verra encore en gris.
set -uo pipefail

say()  { printf '\033[1;38;2;255;31;75m[setup]\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33m[setup] ⚠ %s\033[0m\n' "$1"; }

FULL=""
for a in "$@"; do
  case "$a" in
    --full) FULL="--full" ;;
    -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) warn "option inconnue : $a" ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CATALOG="$ROOT_DIR/backend/app/tool_catalog.py"
FAILED=()

# Binaires installés hors dépôts : à voir tout de suite pendant le setup.
mkdir -p "$HOME/.local/bin"
refresh_path() {
  local d
  for d in "$HOME/.local/bin" "$HOME/go/bin" "$HOME"/.local/share/gem/ruby/*/bin; do
    [ -d "$d" ] || continue
    case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH" ;; esac
  done
  export PATH
  hash -r
}
refresh_path

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64; XARCH=x86_64 ;;
  aarch64|arm64) ARCH=arm64; XARCH=arm64 ;;
  *) ARCH="$(uname -m)"; XARCH="$ARCH" ;;
esac

IS_WSL=0
grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null && IS_WSL=1

if command -v pacman >/dev/null 2>&1; then
  DISTRO=arch
elif command -v apt-get >/dev/null 2>&1; then
  DISTRO=debian
else
  warn "Ni pacman ni apt trouvés : seuls les outils installables sans gestionnaire de paquets seront installés."
  DISTRO=other
fi
say "Distribution détectée : $DISTRO$([ $IS_WSL = 1 ] && echo ' (WSL)') · $(uname -m)"

catalog() { python3 "$CATALOG" "$@" $FULL; }

# ── 1. Paquets système ──────────────────────────────────────────────────
if [ "$DISTRO" = arch ]; then
  BASE=(
    python python-pip python-pipx base-devel git curl wget ruby nmap unzip
    # Les solve.py générés ont pour shebang #!/usr/bin/env python3 (système,
    # pas backend/.venv) -- sans ça ils échouent à l'exécution directe.
    python-pwntools python-pycryptodome python-gmpy2 python-sympy python-requests
  )
  [ -n "$FULL" ] && BASE+=(jdk-openjdk)
  say "Paquets de base (pacman)…"
  sudo pacman -S --needed --noconfirm python >/dev/null || FAILED+=("python")

  mapfile -t CAT_PKGS < <(catalog packages arch)
  mapfile -t CAT_AUR < <(catalog packages aur)
  # On ne garde que les paquets présents dans les dépôts officiels : les
  # autres partent à l'AUR (une seule erreur annulerait tout pacman -S).
  REPO=(); AUR=()
  for p in "${BASE[@]}" "${CAT_PKGS[@]}" "${CAT_AUR[@]}"; do
    if pacman -Si "$p" >/dev/null 2>&1; then REPO+=("$p"); else AUR+=("$p"); fi
  done
  AUR+=(seclists wordlists)
  say "Installation pacman (${#REPO[@]} paquets)…"
  if ! sudo pacman -S --needed --noconfirm "${REPO[@]}"; then
    warn "L'installation groupée a échoué : nouvel essai paquet par paquet"
    for p in "${REPO[@]}"; do sudo pacman -S --needed --noconfirm "$p" >/dev/null 2>&1 || FAILED+=("$p"); done
  fi

  AUR_HELPER=""
  command -v yay >/dev/null 2>&1 && AUR_HELPER=yay
  [ -z "$AUR_HELPER" ] && command -v paru >/dev/null 2>&1 && AUR_HELPER=paru
  if [ -z "$AUR_HELPER" ]; then
    say "Aucun helper AUR : installation de yay (yay-bin)…"
    tmp="$(mktemp -d)"
    if git clone --depth 1 https://aur.archlinux.org/yay-bin.git "$tmp/yay-bin" \
       && (cd "$tmp/yay-bin" && makepkg -si --noconfirm); then
      AUR_HELPER=yay
    else
      warn "Installation de yay impossible"
    fi
    rm -rf "$tmp"
  fi
  if [ -n "$AUR_HELPER" ]; then
    say "Installation AUR via $AUR_HELPER : ${AUR[*]}"
    for p in "${AUR[@]}"; do
      "$AUR_HELPER" -S --needed --noconfirm "$p" || FAILED+=("$p (AUR)")
    done
  else
    FAILED+=("AUR : ${AUR[*]}")
  fi

elif [ "$DISTRO" = debian ]; then
  BASE=(
    python3 python3-venv python3-pip python3-dev pipx build-essential git curl wget
    ruby ruby-dev nmap unzip pkg-config libgmp-dev libmpfr-dev libmpc-dev
    python3-pwntools python3-pycryptodome python3-gmpy2 python3-sympy python3-requests
  )
  [ -n "$FULL" ] && BASE+=(default-jdk)
  say "Mise à jour de la liste des paquets apt…"
  sudo apt-get update || warn "apt-get update a échoué -- on continue"
  # Paquets des sections universe/multiverse (Ubuntu) ou contrib/non-free :
  # sur une Ubuntu minimale (WSL, conteneur) elles peuvent être désactivées.
  if command -v add-apt-repository >/dev/null 2>&1 && grep -qi ubuntu /etc/os-release; then
    sudo add-apt-repository -y universe >/dev/null 2>&1 || true
    sudo add-apt-repository -y multiverse >/dev/null 2>&1 || true
    sudo apt-get update >/dev/null 2>&1 || true
  fi
  # tshark pose une question (capture non-root) : on répond non, sans bloquer
  echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections 2>/dev/null || true
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3 >/dev/null 2>&1 || true

  mapfile -t CAT_PKGS < <(catalog packages debian)
  AVAIL=(); MISSING_APT=()
  for line in "${BASE[@]}" "${CAT_PKGS[@]}"; do
    pick=""
    IFS='|' read -ra alts <<< "$line"
    for p in "${alts[@]}"; do
      if apt-cache show "$p" >/dev/null 2>&1; then pick="$p"; break; fi
    done
    if [ -n "$pick" ]; then AVAIL+=("$pick"); else MISSING_APT+=("$line"); fi
  done
  [ ${#MISSING_APT[@]} -gt 0 ] && say "Absents des dépôts apt (solution de repli plus bas) : ${MISSING_APT[*]}"
  say "Installation apt (${#AVAIL[@]} paquets)…"
  if ! sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "${AVAIL[@]}"; then
    warn "L'installation groupée a échoué : nouvel essai paquet par paquet"
    for p in "${AVAIL[@]}"; do
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$p" >/dev/null 2>&1 || FAILED+=("$p")
    done
  fi
fi
refresh_path

if ! command -v python3 >/dev/null 2>&1; then
  warn "python3 est introuvable : impossible de continuer (installe-le puis relance)."
  exit 1
fi

# ── 2. Solutions de repli pour ce qui manque encore ─────────────────────
# Dernière release GitHub : URL du fichier dont le nom correspond à la regex.
gh_asset() {
  local repo="$1" re="$2"
  re="${re//\{arch\}/$ARCH}"; re="${re//\{xarch\}/$XARCH}"
  curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
    | grep -o '"browser_download_url": *"[^"]*"' | cut -d'"' -f4 | grep -E "$re" | head -n1
}

ensure_pipx() {
  command -v pipx >/dev/null 2>&1 && return 0
  python3 -m pip install --user pipx >/dev/null 2>&1 \
    || python3 -m pip install --user --break-system-packages pipx >/dev/null 2>&1
  refresh_path
  command -v pipx >/dev/null 2>&1
}

have_any() {  # have_any bin1,bin2
  local b
  IFS=',' read -ra _bins <<< "$1"
  for b in "${_bins[@]}"; do command -v "$b" >/dev/null 2>&1 && return 0; done
  return 1
}

install_from_release() {  # bins repo regex
  local bins="$1" url tmp f main
  url="$(gh_asset "$2" "$3")"
  [ -n "$url" ] || return 1
  tmp="$(mktemp -d)"
  main="${bins%%,*}"
  if curl -fsSL "$url" -o "$tmp/dl"; then
    case "$url" in
      *.zip) unzip -qo "$tmp/dl" -d "$tmp/x" ;;
      *.tar.gz|*.tgz) mkdir -p "$tmp/x" && tar -xzf "$tmp/dl" -C "$tmp/x" ;;
      *) mkdir -p "$tmp/x" && cp "$tmp/dl" "$tmp/x/$main" ;;
    esac
    f="$(find "$tmp/x" -type f -name "$main" | head -n1)"
    [ -n "$f" ] && install -m 755 "$f" "$HOME/.local/bin/$main"
  fi
  rm -rf "$tmp"
}

install_deb_release() {  # repo regex
  command -v apt-get >/dev/null 2>&1 || return 1
  local url tmp
  url="$(gh_asset "$1" "$2")"
  [ -n "$url" ] || return 1
  tmp="$(mktemp -d)"
  curl -fsSL "$url" -o "$tmp/pkg.deb" \
    && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$tmp/pkg.deb"
  local rc=$?
  rm -rf "$tmp"
  return $rc
}

say "Recherche de solutions de repli pour les outils encore absents…"
while IFS=$'\t' read -r bins method a1 a2; do
  [ -n "$bins" ] || continue
  have_any "$bins" && continue
  say "  ${bins%%,*} via $method${a1:+ ($a1)}"
  case "$method" in
    pipx) ensure_pipx && pipx install "$a1" ;;
    gem)  command -v gem >/dev/null 2>&1 && gem install --user-install "$a1" ;;
    gh)   install_from_release "$bins" "$a1" "$a2" ;;
    deb)  install_deb_release "$a1" "$a2" ;;
    sh)   bash -c "$a1" ;;
  esac </dev/null >/dev/null 2>&1 || warn "  échec : ${bins%%,*} via $method"
  refresh_path
done < <(catalog fallbacks)

# ── 3. Wordlists : SecLists + rockyou.txt ───────────────────────────────
if [ ! -d /usr/share/seclists ]; then
  say "SecLists dans /usr/share/seclists (~1 Go, clone superficiel)…"
  sudo git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/seclists || FAILED+=("seclists")
fi
if [ ! -f /usr/share/wordlists/rockyou.txt ]; then
  sudo mkdir -p /usr/share/wordlists
  if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then
    say "Décompression de rockyou.txt…"
    sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz || FAILED+=("rockyou")
  elif [ -f /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz ]; then
    say "Extraction de rockyou.txt…"
    sudo tar -xzf /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz -C /usr/share/wordlists || FAILED+=("rockyou")
  fi
fi

# ── 4. RsaCtfTool (pas sur PyPI : clone + venv dédié) ───────────────────
RSA_DIR="$HOME/.local/share/RsaCtfTool"
if [ ! -d "$RSA_DIR" ]; then
  say "Clonage de RsaCtfTool…"
  git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool.git "$RSA_DIR" || FAILED+=("RsaCtfTool")
fi
if [ -d "$RSA_DIR" ] && [ ! -x "$RSA_DIR/.venv/bin/python" ]; then
  say "Dépendances de RsaCtfTool (quelques minutes)…"
  python3 -m venv "$RSA_DIR/.venv"
  "$RSA_DIR/.venv/bin/pip" install -q --upgrade pip
  # Selon la version du dépôt : requirements.txt + script racine, ou
  # paquet installable qui fournit la commande RsaCtfTool.
  if [ -f "$RSA_DIR/requirements.txt" ]; then
    "$RSA_DIR/.venv/bin/pip" install -q -r "$RSA_DIR/requirements.txt" || FAILED+=("RsaCtfTool (dépendances)")
  fi
  if [ -f "$RSA_DIR/pyproject.toml" ] || [ -f "$RSA_DIR/setup.py" ]; then
    "$RSA_DIR/.venv/bin/pip" install -q "$RSA_DIR" || FAILED+=("RsaCtfTool (paquet)")
  fi
fi
if [ -d "$RSA_DIR" ]; then
  if [ -x "$RSA_DIR/.venv/bin/RsaCtfTool" ]; then
    RSA_EXEC="\"$RSA_DIR/.venv/bin/RsaCtfTool\""
  else
    RSA_EXEC="\"$RSA_DIR/.venv/bin/python\" \"$RSA_DIR/RsaCtfTool.py\""
  fi
  cat > "$HOME/.local/bin/RsaCtfTool.py" <<EOF
#!/usr/bin/env bash
exec $RSA_EXEC "\$@"
EOF
  chmod +x "$HOME/.local/bin/RsaCtfTool.py"
fi

# ── 5. Python système : modules des solve.py générés ────────────────────
PY_MODS=(pwn:pwntools Crypto:pycryptodome gmpy2:gmpy2 sympy:sympy requests:requests)
PY_MISSING=()
for m in "${PY_MODS[@]}"; do
  python3 -c "import ${m%%:*}" >/dev/null 2>&1 || PY_MISSING+=("${m##*:}")
done
if [ ${#PY_MISSING[@]} -gt 0 ]; then
  # Absents des dépôts (pwntools n'est pas empaqueté par Ubuntu) : pip en
  # --user (dans ~/.local, ne touche pas aux paquets du système).
  say "Modules Python pour les solve.py (pip --user) : ${PY_MISSING[*]}"
  python3 -m pip install --user -q "${PY_MISSING[@]}" 2>/dev/null \
    || python3 -m pip install --user -q --break-system-packages "${PY_MISSING[@]}" \
    || FAILED+=("python3 système : ${PY_MISSING[*]}")
fi

# ── 6. CyberChef (build local, non versionné) ────────────────────────
say "CyberChef (frontend/vendor/cyberchef)…"
bash "$ROOT_DIR/scripts/fetch-cyberchef.sh" || FAILED+=("CyberChef")

# ── 7. venv Python + dépendances du backend ─────────────────────────────
say "venv Python (backend/.venv)…"
[ -x "$ROOT_DIR/backend/.venv/bin/python" ] || python3 -m venv "$ROOT_DIR/backend/.venv" || FAILED+=("venv backend")
if [ -x "$ROOT_DIR/backend/.venv/bin/pip" ]; then
  "$ROOT_DIR/backend/.venv/bin/pip" install -q --upgrade pip
  "$ROOT_DIR/backend/.venv/bin/pip" install -q -r "$ROOT_DIR/requirements.txt" || FAILED+=("requirements.txt")
  # pwntools, pycryptodome, gmpy2, sympy : pour les solve.py générés
  "$ROOT_DIR/backend/.venv/bin/pip" install -q pwntools pycryptodome gmpy2 sympy requests || FAILED+=("pwntools & co (venv)")
fi

# ── 8. Bilan : exactement ce que le dashboard affichera ─────────────────
refresh_path
echo
REPORT="$(catalog report)"
if [ -z "$REPORT" ] && [ ${#FAILED[@]} -eq 0 ]; then
  say "Terminé : tous les outils du dashboard sont installés."
else
  if [ -n "$REPORT" ]; then
    warn "Outils encore absents (gris dans le dashboard) et comment les installer :"
    printf '%s\n' "$REPORT" | sed 's/^/   /'
  fi
  if [ ${#FAILED[@]} -gt 0 ]; then
    warn "Autres échecs pendant l'installation :"
    printf '   - %s\n' "${FAILED[@]}"
  fi
fi
[ -z "$FULL" ] && say "Ghidra et Caido (optionnels, gros) : relance avec --full pour les installer."
say "Le dashboard de l'appli se met à jour tout seul (« Outils détectés »)."
say "Pour lancer l'appli : $ROOT_DIR/scripts/start.sh"
[ $IS_WSL = 1 ] && say "WSL : ouvre http://localhost:${CTF_TOOLKIT_PORT:-8000} dans le navigateur Windows."
exit 0
