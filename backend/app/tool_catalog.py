"""Catalogue des outils externes : binaire -> paquet selon la distribution.

Une seule source de vérité pour le dashboard (« Outils détectés »), la
commande d'installation proposée pour ce qui manque, et scripts/setup.sh
(qui garde ses propres listes, mais les mêmes noms : à garder alignés).

Distributions prises en charge : Arch/CachyOS (pacman + AUR) et
Debian/Ubuntu (apt, y compris sous WSL). Quand un outil n'existe dans
aucun dépôt (zsteg, one_gadget, volatility3, nuclei...), `extra` donne la
commande d'installation hors dépôt.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

# bins : un des binaires suffit (ex: 7z ou 7zz). group : section du dashboard.
# pacman / aur / apt : nom du paquet (None = absent de ce gestionnaire). Une
#   liste = alternatives essayées dans l'ordre (ex: 7zip n'existe qu'à partir
#   d'Ubuntu 24.04, avant c'est p7zip-full).
# fallback : ce que setup.sh essaie, dans l'ordre, si l'outil manque ENCORE
#   après les paquets (paquet absent des dépôts de cette version d'Ubuntu,
#   distribution non reconnue...). Chaque entrée est un tuple :
#     ("pipx", paquet)              pipx install
#     ("gem", gem)                  gem install --user-install
#     ("gh", dépôt, regex)          binaire de la dernière release GitHub
#                                   (archive .tar.gz/.zip ou binaire nu)
#                                   -> ~/.local/bin ; {arch} = amd64/arm64,
#                                   {xarch} = x86_64/aarch64
#     ("deb", dépôt, regex)         .deb de la dernière release GitHub (apt)
#     ("sh", commande)              commande shell telle quelle
# optional : gros outil graphique, installé seulement avec
#   `setup.sh --full` et jamais compté comme « manquant » dans le dashboard.
# extra : texte d'aide affiché quand rien d'automatique n'existe.
TOOLS: list[dict] = [
    # ── commun / stégano / forensics ──
    {"bins": ["file"], "group": "Stégano / forensics", "pacman": "file", "apt": "file"},
    {"bins": ["exiftool"], "group": "Stégano / forensics", "pacman": "perl-image-exiftool", "apt": "libimage-exiftool-perl"},
    {"bins": ["binwalk"], "group": "Stégano / forensics", "pacman": "binwalk", "apt": "binwalk"},
    {"bins": ["foremost"], "group": "Stégano / forensics", "aur": "foremost", "apt": "foremost"},
    {"bins": ["strings"], "group": "Stégano / forensics", "pacman": "binutils", "apt": "binutils"},
    {"bins": ["steghide"], "group": "Stégano / forensics", "aur": "steghide", "apt": "steghide"},
    {"bins": ["stegseek"], "group": "Stégano / forensics", "aur": "stegseek", "apt": "stegseek",
     "fallback": [("deb", "RickdeJager/stegseek", r"stegseek_.*\.deb$")]},
    {"bins": ["zsteg"], "group": "Stégano / forensics", "fallback": [("gem", "zsteg")],
     "extra": "gem install --user-install zsteg"},
    {"bins": ["zbarimg"], "group": "Stégano / forensics", "pacman": "zbar", "apt": "zbar-tools"},
    {"bins": ["exiv2"], "group": "Stégano / forensics", "pacman": "exiv2", "apt": "exiv2"},
    {"bins": ["tesseract"], "group": "Stégano / forensics", "pacman": "tesseract", "apt": "tesseract-ocr"},
    {"bins": ["pdftotext", "pdfinfo", "pdfimages"], "group": "Stégano / forensics", "pacman": "poppler", "apt": "poppler-utils"},
    {"bins": ["tshark"], "group": "Stégano / forensics", "pacman": "wireshark-cli", "apt": "tshark"},
    {"bins": ["vol"], "group": "Stégano / forensics", "aur": "volatility3",
     "fallback": [("pipx", "volatility3")], "extra": "pipx install volatility3"},
    # ── audio ──
    {"bins": ["ffmpeg"], "group": "Audio", "pacman": "ffmpeg", "apt": "ffmpeg"},
    {"bins": ["sox"], "group": "Audio", "pacman": "sox", "apt": "sox"},
    {"bins": ["soundstretch"], "group": "Audio", "pacman": "soundtouch", "apt": "soundstretch"},
    # ── crypto ──
    {"bins": ["hashid"], "group": "Crypto", "aur": "hashid", "apt": "hashid",
     "fallback": [("pipx", "hashid")]},
    {"bins": ["john"], "group": "Crypto", "pacman": "john", "apt": "john"},
    {"bins": ["hashcat"], "group": "Crypto", "pacman": "hashcat", "apt": "hashcat"},
    {"bins": ["openssl"], "group": "Crypto", "pacman": "openssl", "apt": "openssl"},
    {"bins": ["RsaCtfTool.py", "rsactftool", "RsaCtfTool"], "group": "Crypto",
     "extra": "git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool ~/.local/share/RsaCtfTool (fait par setup.sh)"},
    # ── web ──
    {"bins": ["curl"], "group": "Web", "pacman": "curl", "apt": "curl"},
    {"bins": ["ffuf"], "group": "Web", "pacman": "ffuf", "apt": "ffuf",
     "fallback": [("gh", "ffuf/ffuf", r"_linux_{arch}\.tar\.gz$")]},
    {"bins": ["gobuster"], "group": "Web", "pacman": "gobuster", "apt": "gobuster",
     "fallback": [("gh", "OJ/gobuster", r"_Linux_{xarch}\.tar\.gz$")]},
    {"bins": ["feroxbuster"], "group": "Web", "aur": "feroxbuster", "apt": "feroxbuster",
     "fallback": [("sh", "curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s \"$HOME/.local/bin\"")],
     "extra": "curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s ~/.local/bin"},
    {"bins": ["sqlmap"], "group": "Web", "pacman": "sqlmap", "apt": "sqlmap",
     "fallback": [("pipx", "sqlmap")]},
    # Le Go d'Ubuntu est souvent trop vieux pour `go install nuclei@latest` :
    # on prend directement le binaire officiel.
    {"bins": ["nuclei"], "group": "Web", "aur": "nuclei",
     "fallback": [("gh", "projectdiscovery/nuclei", r"_linux_{arch}\.zip$")],
     "extra": "binaire : https://github.com/projectdiscovery/nuclei/releases"},
    {"bins": ["whatweb"], "group": "Web", "aur": "whatweb", "apt": "whatweb"},
    {"bins": ["nikto"], "group": "Web", "pacman": "nikto", "apt": "nikto"},
    {"bins": ["hydra"], "group": "Web", "pacman": "hydra", "apt": "hydra"},
    {"bins": ["wfuzz"], "group": "Web", "pacman": "wfuzz", "apt": "wfuzz",
     "fallback": [("pipx", "wfuzz")]},
    {"bins": ["dig"], "group": "Web", "pacman": "bind", "apt": ["dnsutils", "bind9-dnsutils"]},
    {"bins": ["caido"], "group": "Web", "aur": "caido-desktop", "optional": True,
     "extra": "https://caido.io/download (optionnel)"},
    # ── pwn / reverse ──
    {"bins": ["gdb"], "group": "Pwn / reverse", "pacman": "gdb", "apt": "gdb"},
    {"bins": ["checksec"], "group": "Pwn / reverse", "pacman": "checksec", "apt": "checksec"},
    {"bins": ["objdump"], "group": "Pwn / reverse", "pacman": "binutils", "apt": "binutils"},
    {"bins": ["nm"], "group": "Pwn / reverse", "pacman": "binutils", "apt": "binutils"},
    {"bins": ["radare2", "r2"], "group": "Pwn / reverse", "pacman": "radare2", "apt": "radare2",
     "fallback": [("deb", "radareorg/radare2", r"radare2_[0-9.]+_{arch}\.deb$")]},
    {"bins": ["ghidra", "ghidraRun"], "group": "Pwn / reverse", "pacman": "ghidra", "aur": "ghidra",
     "optional": True, "extra": "https://ghidra-sre.org (optionnel)"},
    {"bins": ["ROPgadget"], "group": "Pwn / reverse", "pacman": "ropgadget", "apt": "python3-ropgadget",
     "fallback": [("pipx", "ropgadget")]},
    {"bins": ["one_gadget"], "group": "Pwn / reverse", "fallback": [("gem", "one_gadget")],
     "extra": "gem install --user-install one_gadget"},
    {"bins": ["nc"], "group": "Pwn / reverse", "pacman": "openbsd-netcat", "apt": "netcat-openbsd"},
    # ── archives ──
    {"bins": ["unzip"], "group": "Archives", "pacman": "unzip", "apt": "unzip"},
    {"bins": ["7z", "7zz"], "group": "Archives", "pacman": "7zip", "apt": ["7zip", "p7zip-full"]},
    {"bins": ["unrar"], "group": "Archives", "pacman": "unrar", "apt": ["unrar", "unrar-free"]},
]


def _first(v) -> str | None:
    """Nom de paquet principal (le premier, si une liste d'alternatives)."""
    if isinstance(v, (list, tuple)):
        return v[0] if v else None
    return v


def detect_distro() -> str:
    """'arch', 'debian', 'windows', 'macos' ou 'other' -- lu dans
    /etc/os-release (ID, ID_LIKE). Le toolkit tourne sous Linux (WSL sous
    Windows) : 'windows' / 'macos' servent à le dire clairement."""
    import sys
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    try:
        txt = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return "other"
    fields = {}
    for line in txt.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip().strip('"')
    ids = (fields.get("id", "") + " " + fields.get("id_like", "")).split()
    if any(i in ("arch", "cachyos", "manjaro", "endeavouros") for i in ids):
        return "arch"
    if any(i in ("debian", "ubuntu", "kali", "linuxmint", "pop", "raspbian") for i in ids):
        return "debian"
    return "other"


def tool_name(t: dict) -> str:
    return t["bins"][0]


def is_installed(t: dict) -> bool:
    return any(shutil.which(b) for b in t["bins"])


_APT_NAMES: tuple[float, frozenset[str]] | None = None


def _apt_has(pkg: str) -> bool:
    """Le paquet existe-t-il dans les dépôts apt configurés ? (feroxbuster
    n'existe pas sur Ubuntu, 7zip seulement à partir de la 24.04...) Sans
    ce tri, la commande « en une fois » du dashboard contenait un paquet
    introuvable et apt refusait TOUT. Une seule lecture (`apt-cache
    pkgnames`, ~1 s) gardée 10 min."""
    global _APT_NAMES
    if not shutil.which("apt-cache"):
        return True
    now = time.monotonic()
    if _APT_NAMES is None or now - _APT_NAMES[0] > 600:
        try:
            r = subprocess.run(["apt-cache", "pkgnames"], capture_output=True, text=True, timeout=15)
            names = frozenset(r.stdout.split())
        except Exception:  # noqa: BLE001
            names = frozenset()
        _APT_NAMES = (now, names)
    names = _APT_NAMES[1]
    return pkg in names if names else True


def _apt_pkg(t: dict) -> str | None:
    """Premier paquet apt disponible parmi les alternatives de l'outil."""
    v = t.get("apt")
    alts = v if isinstance(v, (list, tuple)) else ([v] if v else [])
    return next((p for p in alts if _apt_has(p)), None)


def install_hint(t: dict, distro: str) -> str:
    """Commande à lancer pour installer cet outil sur cette distribution."""
    pac, aur = _first(t.get("pacman")), _first(t.get("aur"))
    apt = _apt_pkg(t) if distro == "debian" else _first(t.get("apt"))
    if distro == "arch":
        if pac:
            return f"sudo pacman -S --needed {pac}"
        if aur:
            return f"yay -S --needed {aur}"
    elif distro == "debian" and apt:
        return f"sudo apt install {apt}"
    for fb in t.get("fallback", []):
        if fb[0] == "pipx":
            return f"pipx install {fb[1]}"
        if fb[0] == "gem":
            return f"gem install --user-install {fb[1]}"
    if t.get("extra"):
        return t["extra"]
    if distro in ("windows", "macos"):
        return "à installer dans WSL / Linux (voir setup.sh)"
    return apt or pac or aur or ""


def status() -> dict:
    distro = detect_distro()
    rows = []
    for t in TOOLS:
        ok = is_installed(t)
        rows.append({
            "name": tool_name(t), "group": t["group"], "ok": ok,
            "optional": bool(t.get("optional")),
            "install": "" if ok else install_hint(t, distro),
        })
    # les outils optionnels (Ghidra, Caido) ne comptent pas comme manquants
    missing = [r for r in rows if not r["ok"] and not r["optional"]]
    # une seule commande pour tous les paquets manquants du gestionnaire principal
    pkgs = []
    for t in TOOLS:
        if is_installed(t) or t.get("optional"):
            continue
        if distro == "arch" and t.get("pacman"):
            pkgs.append(_first(t["pacman"]))
        elif distro == "debian" and _apt_pkg(t):
            pkgs.append(_apt_pkg(t))
    pkgs = sorted(set(pkgs))
    bulk = ""
    if pkgs and distro == "arch":
        bulk = "sudo pacman -S --needed " + " ".join(pkgs)
    elif pkgs and distro == "debian":
        bulk = "sudo apt install " + " ".join(pkgs)
    return {"distro": distro, "tools": rows, "missing_count": len(missing), "bulk_install": bulk}


# Dossiers de binaires installés hors dépôt (pipx, go install, gem) : pas
# toujours sur le PATH du serveur, surtout lancé en arrière-plan.
EXTRA_BIN_DIRS = [Path.home() / ".local" / "bin", Path.home() / "go" / "bin"]


def extend_path() -> None:
    """Ajoute au PATH du process les dossiers de binaires hors dépôt.

    Relu à chaque appel (et pas seulement au démarrage) : un `gem install
    --user-install` lancé PENDANT que l'appli tourne crée un dossier
    ~/.local/share/gem/ruby/<version>/bin qui n'existait pas au lancement ;
    avant, zsteg/one_gadget restaient « manquants » jusqu'au redémarrage."""
    dirs = list(EXTRA_BIN_DIRS) + sorted(Path.home().glob(".local/share/gem/ruby/*/bin"))
    for d in dirs:
        parts = os.environ.get("PATH", "").split(os.pathsep)
        if d.is_dir() and str(d) not in parts:
            os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + str(d)


# ── Utilisé par scripts/setup.sh (une seule liste pour le setup et le
# dashboard : avant, les deux avaient leur copie et elles divergeaient) ──

def _cli(argv: list[str]) -> int:
    extend_path()
    cmd = argv[0] if argv else ""
    full = "--full" in argv
    wanted = [t for t in TOOLS if full or not t.get("optional")]
    if cmd == "packages":
        # un paquet par ligne ; « a|b » = alternatives, la 1re disponible gagne
        key = {"arch": "pacman", "aur": "aur", "debian": "apt"}[argv[1]]
        seen = set()
        for t in wanted:
            if argv[1] == "aur" and t.get("pacman"):
                continue  # déjà demandé à pacman
            v = t.get(key)
            if not v:
                continue
            line = "|".join(v) if isinstance(v, (list, tuple)) else v
            if line not in seen:
                seen.add(line)
                print(line)
        return 0
    if cmd == "fallbacks":
        # outils ENCORE manquants : « bin1,bin2<TAB>méthode<TAB>arg...»
        for t in wanted:
            if is_installed(t):
                continue
            for fb in t.get("fallback", []):
                print("\t".join([",".join(t["bins"]), *fb]))
        return 0
    if cmd == "report":
        distro = detect_distro()
        missing = [t for t in wanted if not is_installed(t)]
        for t in missing:
            print(f"{tool_name(t):14} {install_hint(t, distro)}")
        return len(missing)
    print("usage: tool_catalog.py packages arch|aur|debian | fallbacks | report [--full]")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(_cli(sys.argv[1:]))
