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


def is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text(errors="replace").lower()
    except OSError:
        return False


IS_WSL = is_wsl()


def detect_terminal() -> str | None:
    env_term = os.environ.get("TERMINAL")
    candidates = ([env_term] if env_term else []) + list(_TERMINALS)
    for t in candidates:
        if t and shutil.which(t):
            return t
    # WSL sans terminal Linux graphique : Windows Terminal (wt.exe), ouvert
    # côté Windows sur la même distribution WSL.
    if IS_WSL and shutil.which("wt.exe"):
        return "wt.exe"
    return None


def wsl_terminal_argv(cwd: str, command: list[str] | None = None) -> list[str]:
    """Windows Terminal -> wsl.exe dans la distribution courante, dans `cwd`,
    en lançant éventuellement `command`."""
    argv = ["wt.exe", "wsl.exe"]
    distro = os.environ.get("WSL_DISTRO_NAME")
    if distro:
        argv += ["-d", distro]
    argv += ["--cd", cwd]
    if command:
        # wt.exe découpe sa ligne de commande sur « ; » (séparateur de ses
        # propres sous-commandes) : il faut l'échapper en « \; ».
        argv += ["--", *(c.replace(";", "\\;") for c in command)]
    return argv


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


# Catalogue des outils externes : voir tool_catalog.py (nom -> paquet selon
# la distribution). EXTERNAL_TOOLS reste exposé pour compatibilité.
from .tool_catalog import TOOLS as _TOOLS, _first, extend_path as _extend_path  # noqa: E402

_extend_path()
EXTERNAL_TOOLS: dict[str, str] = {
    t["bins"][0]: (_first(t.get("pacman")) or _first(t.get("aur")) or _first(t.get("apt")) or "") for t in _TOOLS
}
