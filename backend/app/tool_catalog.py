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
from pathlib import Path

# bins : un des binaires suffit (ex: 7z ou 7zz). group : section du dashboard.
# pacman / aur / apt : nom du paquet (None = absent de ce gestionnaire).
# extra : installation hors dépôt, si aucun paquet n'existe.
TOOLS: list[dict] = [
    # ── commun / stégano / forensics ──
    {"bins": ["file"], "group": "Stégano / forensics", "pacman": "file", "apt": "file"},
    {"bins": ["exiftool"], "group": "Stégano / forensics", "pacman": "perl-image-exiftool", "apt": "libimage-exiftool-perl"},
    {"bins": ["binwalk"], "group": "Stégano / forensics", "pacman": "binwalk", "apt": "binwalk"},
    {"bins": ["foremost"], "group": "Stégano / forensics", "aur": "foremost", "apt": "foremost"},
    {"bins": ["strings"], "group": "Stégano / forensics", "pacman": "binutils", "apt": "binutils"},
    {"bins": ["steghide"], "group": "Stégano / forensics", "aur": "steghide", "apt": "steghide"},
    {"bins": ["stegseek"], "group": "Stégano / forensics", "aur": "stegseek", "apt": "stegseek"},
    {"bins": ["zsteg"], "group": "Stégano / forensics", "extra": "gem install --user-install zsteg"},
    {"bins": ["zbarimg"], "group": "Stégano / forensics", "pacman": "zbar", "apt": "zbar-tools"},
    {"bins": ["exiv2"], "group": "Stégano / forensics", "pacman": "exiv2", "apt": "exiv2"},
    {"bins": ["tesseract"], "group": "Stégano / forensics", "pacman": "tesseract", "apt": "tesseract-ocr"},
    {"bins": ["pdftotext", "pdfinfo", "pdfimages"], "group": "Stégano / forensics", "pacman": "poppler", "apt": "poppler-utils"},
    {"bins": ["tshark"], "group": "Stégano / forensics", "pacman": "wireshark-cli", "apt": "tshark"},
    {"bins": ["vol"], "group": "Stégano / forensics", "aur": "volatility3", "extra": "pipx install volatility3"},
    # ── audio ──
    {"bins": ["ffmpeg"], "group": "Audio", "pacman": "ffmpeg", "apt": "ffmpeg"},
    {"bins": ["sox"], "group": "Audio", "pacman": "sox", "apt": "sox"},
    {"bins": ["soundstretch"], "group": "Audio", "pacman": "soundtouch", "apt": "soundstretch"},
    # ── crypto ──
    {"bins": ["hashid"], "group": "Crypto", "aur": "hashid", "apt": "hashid"},
    {"bins": ["john"], "group": "Crypto", "pacman": "john", "apt": "john"},
    {"bins": ["hashcat"], "group": "Crypto", "pacman": "hashcat", "apt": "hashcat"},
    {"bins": ["openssl"], "group": "Crypto", "pacman": "openssl", "apt": "openssl"},
    {"bins": ["RsaCtfTool.py", "rsactftool"], "group": "Crypto",
     "extra": "git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool ~/.local/share/RsaCtfTool (fait par setup.sh)"},
    # ── web ──
    {"bins": ["curl"], "group": "Web", "pacman": "curl", "apt": "curl"},
    {"bins": ["ffuf"], "group": "Web", "pacman": "ffuf", "apt": "ffuf"},
    {"bins": ["gobuster"], "group": "Web", "pacman": "gobuster", "apt": "gobuster"},
    {"bins": ["feroxbuster"], "group": "Web", "aur": "feroxbuster",
     "extra": "curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s ~/.local/bin"},
    {"bins": ["sqlmap"], "group": "Web", "pacman": "sqlmap", "apt": "sqlmap"},
    {"bins": ["nuclei"], "group": "Web", "aur": "nuclei",
     "extra": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
    {"bins": ["whatweb"], "group": "Web", "aur": "whatweb", "apt": "whatweb"},
    {"bins": ["nikto"], "group": "Web", "pacman": "nikto", "apt": "nikto"},
    {"bins": ["hydra"], "group": "Web", "pacman": "hydra", "apt": "hydra"},
    {"bins": ["wfuzz"], "group": "Web", "pacman": "wfuzz", "apt": "wfuzz"},
    {"bins": ["dig"], "group": "Web", "pacman": "bind", "apt": "dnsutils"},
    {"bins": ["caido"], "group": "Web", "aur": "caido-desktop", "extra": "https://caido.io/download (optionnel)"},
    # ── pwn / reverse ──
    {"bins": ["gdb"], "group": "Pwn / reverse", "pacman": "gdb", "apt": "gdb"},
    {"bins": ["checksec"], "group": "Pwn / reverse", "pacman": "checksec", "apt": "checksec"},
    {"bins": ["objdump"], "group": "Pwn / reverse", "pacman": "binutils", "apt": "binutils"},
    {"bins": ["nm"], "group": "Pwn / reverse", "pacman": "binutils", "apt": "binutils"},
    {"bins": ["radare2", "r2"], "group": "Pwn / reverse", "pacman": "radare2", "apt": "radare2"},
    {"bins": ["ghidra", "ghidraRun"], "group": "Pwn / reverse", "pacman": "ghidra", "extra": "https://ghidra-sre.org (optionnel)"},
    {"bins": ["ROPgadget"], "group": "Pwn / reverse", "pacman": "ropgadget", "apt": "python3-ropgadget"},
    {"bins": ["one_gadget"], "group": "Pwn / reverse", "extra": "gem install --user-install one_gadget"},
    {"bins": ["nc"], "group": "Pwn / reverse", "pacman": "openbsd-netcat", "apt": "netcat-openbsd"},
    # ── archives ──
    {"bins": ["unzip"], "group": "Archives", "pacman": "unzip", "apt": "unzip"},
    {"bins": ["7z", "7zz"], "group": "Archives", "pacman": "7zip", "apt": "7zip"},
    {"bins": ["unrar"], "group": "Archives", "pacman": "unrar", "apt": "unrar"},
]


def detect_distro() -> str:
    """'arch', 'debian' ou 'other' -- lu dans /etc/os-release (ID, ID_LIKE)."""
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
    if any(i in ("debian", "ubuntu") for i in ids):
        return "debian"
    return "other"


def tool_name(t: dict) -> str:
    return t["bins"][0]


def is_installed(t: dict) -> bool:
    return any(shutil.which(b) for b in t["bins"])


def install_hint(t: dict, distro: str) -> str:
    """Commande à lancer pour installer cet outil sur cette distribution."""
    if distro == "arch":
        if t.get("pacman"):
            return f"sudo pacman -S --needed {t['pacman']}"
        if t.get("aur"):
            return f"yay -S --needed {t['aur']}"
    elif distro == "debian" and t.get("apt"):
        return f"sudo apt install {t['apt']}"
    if t.get("extra"):
        return t["extra"]
    return t.get("apt") or t.get("pacman") or t.get("aur") or ""


def status() -> dict:
    distro = detect_distro()
    rows = []
    for t in TOOLS:
        ok = is_installed(t)
        rows.append({
            "name": tool_name(t), "group": t["group"], "ok": ok,
            "install": "" if ok else install_hint(t, distro),
        })
    missing = [r for r in rows if not r["ok"]]
    # une seule commande pour tous les paquets manquants du gestionnaire principal
    pkgs = []
    for t in TOOLS:
        if is_installed(t):
            continue
        if distro == "arch" and t.get("pacman"):
            pkgs.append(t["pacman"])
        elif distro == "debian" and t.get("apt"):
            pkgs.append(t["apt"])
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
    parts = os.environ.get("PATH", "").split(os.pathsep)
    for d in EXTRA_BIN_DIRS:
        if d.is_dir() and str(d) not in parts:
            os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + str(d)
