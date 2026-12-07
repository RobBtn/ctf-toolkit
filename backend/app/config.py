"""Configuration centrale : chemins, détection des outils locaux.

Reprend les mêmes conventions que la commande shell `ctf` de l'utilisateur
(fonction fish dans ~/.config/fish/config.fish) : CTF_DIR, arborescence
<ctf>/<catégorie>/<challenge>/{files,loot,scans,notes.md,solve.py}.
L'appli web lit/écrit dans CE MÊME dossier, elle ne le remplace pas.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

# ── Emplacements ────────────────────────────────────────────────────────
CTF_DIR = Path(os.environ.get("CTF_DIR", str(Path.home() / "ctf"))).expanduser()
WORDLISTS_DIR = Path(os.environ.get("WORDLISTS", "/usr/share/seclists")).expanduser()

# `gem install --user-install` (zsteg, one_gadget...) installe dans
# ~/.local/share/gem/ruby/<version>/bin -- un dossier que `gem` lui-même
# prévient ne JAMAIS être sur le PATH par défaut ("gem executables will
# not run"), même juste après une installation réussie. Sans ça, ces
# outils restent invisibles pour shutil.which()/subprocess alors qu'ils
# sont bien installés -- testé en conditions réelles : `gem install
# --user-install zsteg` réussit mais le binaire reste introuvable tant
# que ce dossier n'est pas ajouté au PATH du process.
for _gem_bin in Path.home().glob(".local/share/gem/ruby/*/bin"):
    if _gem_bin.is_dir() and str(_gem_bin) not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = str(_gem_bin) + os.pathsep + os.environ.get("PATH", "")

# État partagé entre l'appli web et le shell (challenge actuellement
# sélectionné) -- lu par `ctfw` pour se replacer dans le bon dossier.
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state"))).expanduser() / "ctf-toolkit"
CURRENT_WORKSPACE_FILE = STATE_DIR / "current.json"


def _detect_downloads_dir() -> Path:
    env = os.environ.get("CTF_DOWNLOADS")
    if env:
        return Path(env).expanduser()
    r = shutil.which("xdg-user-dir")
    if r:
        try:
            out = subprocess.run(["xdg-user-dir", "DOWNLOAD"], capture_output=True, text=True, timeout=3)
            p = Path(out.stdout.strip())
            if out.returncode == 0 and p.is_dir():
                return p
        except Exception:
            pass
    for name in ("Téléchargements", "Downloads"):
        p = Path.home() / name
        if p.is_dir():
            return p
    return Path.home() / "Downloads"


DOWNLOADS_DIR = _detect_downloads_dir()

ROCKYOU_CANDIDATES = [
    "/usr/share/wordlists/rockyou.txt",
    str(WORDLISTS_DIR / "Passwords" / "Leaked-Databases" / "rockyou.txt"),
    str(Path.home() / "wordlists" / "rockyou.txt"),
]

KNOWN_CATEGORIES = [
    "pwn", "rev", "web", "crypto", "forensics",
    "stegano", "misc", "osint", "hardware", "blockchain", "prog",
]

# Dossiers systématiquement créés pour un nouveau challenge
CHALLENGE_SUBDIRS = ("files", "loot", "scans")

# ── Détection d'outils locaux (lancés par les boutons "ouvrir ailleurs") ─
_TERMINALS = ("kitty", "alacritty", "foot", "wezterm", "konsole", "gnome-terminal", "xterm")
_EDITORS = ("code", "cursor", "codium", "code-insiders", "subl", "gedit", "kate")
_IMAGE_VIEWERS = ("qview", "feh", "eog", "gwenview")


def find_rockyou() -> str | None:
    for c in ROCKYOU_CANDIDATES:
        if Path(c).exists():
            return c
    return None


def detect_terminal() -> str | None:
    env_term = os.environ.get("TERMINAL")
    candidates = ([env_term] if env_term else []) + list(_TERMINALS)
    for t in candidates:
        if t and shutil.which(t):
            return t
    return None


def kitty_remote_socket() -> str | None:
    """Trouve le socket de contrôle à distance d'une kitty déjà ouverte --
    si trouvé, un nouveau terminal peut s'ouvrir comme une fenêtre EN PLUS
    de cette même session (mêmes réglages, même ligne de boot) plutôt que
    comme un process kitty complètement détaché, qu'on ne reconnaît pas
    comme « son » terminal habituel."""
    env_socket = os.environ.get("KITTY_LISTEN_ON")
    if env_socket:
        return env_socket
    base = f"/run/user/{os.getuid()}"
    try:
        names = sorted(n for n in os.listdir(base) if n.startswith("kitty-") and n.endswith(".sock"))
    except OSError:
        names = []
    for name in names:
        socket = f"unix:{base}/{name}"
        probe = subprocess.run(["kitty", "@", "--to", socket, "ls"],
                                capture_output=True, timeout=3)
        if probe.returncode == 0:
            return socket
    return None


def detect_editor() -> str | None:
    env_editor = os.environ.get("EDITOR")
    candidates = ([env_editor] if env_editor else []) + list(_EDITORS)
    for e in candidates:
        if e and shutil.which(e):
            return e
    return None


def detect_image_viewer() -> str | None:
    for v in _IMAGE_VIEWERS:
        if shutil.which(v):
            return v
    return None


# Catalogue des outils externes utilisés par l'appli : nom -> binaire requis.
# Sert à afficher sur le dashboard ce qui est installé / manquant, et pour
# que setup.sh sache quoi installer.
EXTERNAL_TOOLS: dict[str, str] = {
    # commun / forensics / stego
    "file": "file", "exiftool": "exiftool", "binwalk": "binwalk",
    "foremost": "foremost", "strings": "binutils",
    "steghide": "steghide", "stegseek": "stegseek", "zsteg": "zsteg",
    "zbarimg": "zbar", "ffmpeg": "ffmpeg", "exiv2": "exiv2",
    "tshark": "wireshark-cli", "vol": "volatility3",
    # crypto
    "hashid": "hashid", "john": "john", "hashcat": "hashcat",
    "openssl": "openssl",
    # web
    "curl": "curl", "ffuf": "ffuf", "gobuster": "gobuster",
    "feroxbuster": "feroxbuster", "sqlmap": "sqlmap", "nuclei": "nuclei",
    "whatweb": "whatweb", "nikto": "nikto", "hydra": "hydra", "wfuzz": "wfuzz",
    # pwn / rev
    "gdb": "gdb", "checksec": "checksec", "objdump": "binutils",
    "radare2": "radare2", "ghidra": "ghidra", "ROPgadget": "ropgadget",
    "one_gadget": "one_gadget", "nc": "openbsd-netcat",
    # archives
    "unzip": "unzip", "7z": "p7zip", "unrar": "unrar",
    # web (Caido)
    "caido": "caido-desktop",
}
