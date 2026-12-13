"""Ouvrir solve.py « pour de vrai » dans l'IDE.

Ce que fait le bouton solve.py :
1. crée solve.py s'il manque, et remplace ses marqueurs encore vierges
   (HOST / 1337 / http://CIBLE) par la cible connue -- sans toucher au
   reste du code de l'utilisateur ;
2. prépare le dossier du challenge comme un projet : .vscode/settings.json
   (interpréteur = venv de l'appli, avec pwntools & co), launch.json
   (F5 = lancer en local, ou contre le serveur), sans jamais écraser
   des fichiers existants ;
3. ouvre le DOSSIER du challenge dans l'IDE, curseur sur solve.py --
   les chemins ./files/... et le terminal intégré tombent au bon endroit ;
4. un éditeur en mode texte (vim, nvim, nano, helix...) s'ouvre dans un
   terminal, sinon il resterait invisible (pas de tty en arrière-plan).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from .config import detect_terminal, wsl_terminal_argv

BACKEND_DIR = Path(__file__).resolve().parents[1]

# (binaire, famille) dans l'ordre de préférence
GUI_IDES = [
    ("code", "vscode"), ("codium", "vscode"), ("cursor", "vscode"), ("code-oss", "vscode"),
    ("code-insiders", "vscode"), ("windsurf", "vscode"), ("zed", "zed"), ("zeditor", "zed"),
    ("pycharm", "jetbrains"), ("pycharm-community", "jetbrains"), ("pycharm-professional", "jetbrains"),
    ("subl", "subl"), ("kate", "kate"), ("gnome-text-editor", "plain"), ("gedit", "plain"),
]
TERMINAL_EDITORS = {"vim", "nvim", "vi", "nano", "micro", "hx", "helix", "kak", "emacs", "nvim-qt"}
GUI_FAMILY = dict(GUI_IDES)


def venv_python() -> str:
    for p in (BACKEND_DIR / ".venv" / "bin" / "python", BACKEND_DIR / ".venv" / "Scripts" / "python.exe"):
        if p.exists():
            return str(p)
    return sys.executable


def _which(name: str) -> str | None:
    return shutil.which(name) if name else None


def pick_editor() -> tuple[str, str, str] | None:
    """-> (chemin du binaire, nom, famille). CTFTK_EDITOR force un choix,
    puis $VISUAL/$EDITOR s'ils sont graphiques, puis les IDE connus, puis
    l'éditeur texte de $VISUAL/$EDITOR (ouvert dans un terminal)."""
    forced = os.environ.get("CTFTK_EDITOR", "").strip()
    env = [os.environ.get("VISUAL", "").strip(), os.environ.get("EDITOR", "").strip()]
    if forced:
        name = Path(forced.split()[0]).name
        path = _which(forced.split()[0])
        if path:
            return path, name, GUI_FAMILY.get(name, "term" if name in TERMINAL_EDITORS else "plain")
    for e in env:
        name = Path(e.split()[0]).name if e else ""
        if name in GUI_FAMILY and _which(name):
            return _which(name), name, GUI_FAMILY[name]
    for name, fam in GUI_IDES:
        path = _which(name)
        if path:
            return path, name, fam
    for e in env + ["nvim", "vim", "nano"]:
        name = Path(e.split()[0]).name if e else ""
        if name and _which(name):
            return _which(name), name, "term"
    return None


def _term_wrap(cmd: list[str], cwd: Path) -> list[str] | None:
    term = detect_terminal()
    if not term:
        return None
    t = Path(term).name
    if t == "wt.exe":  # WSL : Windows Terminal sur la même distribution
        return wsl_terminal_argv(str(cwd), cmd)
    return {
        "kitty": ["kitty", "--directory", str(cwd)] + cmd,
        "alacritty": ["alacritty", "--working-directory", str(cwd), "-e"] + cmd,
        "foot": ["foot", "--working-directory", str(cwd)] + cmd,
        "wezterm": ["wezterm", "start", "--cwd", str(cwd), "--"] + cmd,
        "konsole": ["konsole", "--workdir", str(cwd), "-e"] + cmd,
        "gnome-terminal": ["gnome-terminal", f"--working-directory={cwd}", "--"] + cmd,
        "xterm": ["xterm", "-e"] + cmd,
    }.get(t, [term, "-e"] + cmd)


def editor_command(project: Path, target: Path, line: int) -> tuple[list[str], str] | None:
    picked = pick_editor()
    if not picked:
        return None
    path, name, fam = picked
    t, d = str(target), str(project)
    if fam == "vscode":
        return [path, d, "--goto", f"{t}:{line}"], name
    if fam == "zed":
        return [path, d, f"{t}:{line}"], name
    if fam == "jetbrains":
        return [path, d, "--line", str(line), t], name
    if fam == "subl":
        return [path, d, f"{t}:{line}"], name
    if fam == "kate":
        return [path, "-l", str(line), t], name
    if fam == "term":
        ed = [path, f"+{line}", t] if name in ("vim", "nvim", "vi", "nano", "micro", "emacs") else [path, t]
        wrapped = _term_wrap(ed, project)
        return (wrapped, f"{name} (dans {Path(wrapped[0]).name})") if wrapped else None
    return [path, t], name


def _cursor_line(text: str) -> int:
    """Ligne où poser le curseur : la ligne « à toi de jouer » ou, à défaut,
    la dernière ligne non vide."""
    lines = text.splitlines()
    for i, l in enumerate(lines, 1):
        if "TODO" in l or "à toi de jouer" in l:
            return i
    for i in range(len(lines), 0, -1):
        if lines[i - 1].strip():
            return i
    return 1


def fill_placeholders(solve: Path, host: str | None, port: int | None) -> list[str]:
    """Remplace seulement les marqueurs vierges par la cible connue."""
    if not solve.exists() or not host:
        return []
    text = solve.read_text(encoding="utf-8", errors="replace")
    new = text
    changed = []
    if port:
        new2 = re.sub(r"remote\(\s*'HOST'\s*,\s*1337\s*\)", f"remote({host!r}, {int(port)})", new)
        if new2 != new:
            changed.append(f"remote → {host}:{port}")
            new = new2
        new2 = re.sub(r"^HOST, PORT = 'HOST', 1337$", f"HOST, PORT = {host!r}, {int(port)}", new, flags=re.M)
        if new2 != new:
            changed.append(f"HOST/PORT → {host}:{port}")
            new = new2
    url = host if host.startswith(("http://", "https://")) else (f"http://{host}:{port}" if port else f"http://{host}")
    new2 = new.replace("URL = 'http://CIBLE'", f"URL = {url!r}")
    if new2 != new:
        changed.append(f"URL → {url}")
        new = new2
    if new != text:
        solve.write_text(new, encoding="utf-8")
    return changed


def prepare_project(project: Path, script: str) -> list[str]:
    """.vscode/settings.json et launch.json, uniquement s'ils manquent."""
    created = []
    vs = project / ".vscode"
    vs.mkdir(exist_ok=True)
    settings = vs / "settings.json"
    if not settings.exists():
        settings.write_text(json.dumps({
            "python.defaultInterpreterPath": venv_python(),
            "python.analysis.extraPaths": [str(BACKEND_DIR)],
            "python.terminal.executeInFileDir": True,
            "python.terminal.activateEnvironment": True,
            "files.exclude": {"**/__pycache__": True},
        }, indent=2), encoding="utf-8")
        created.append(".vscode/settings.json")
    launch = vs / "launch.json"
    if not launch.exists():
        base = {"type": "debugpy", "request": "launch", "console": "integratedTerminal",
                "cwd": "${workspaceFolder}", "python": venv_python(), "justMyCode": True}
        launch.write_text(json.dumps({"version": "0.2.0", "configurations": [
            {**base, "name": "Script ouvert (local)", "program": "${file}"},
            {**base, "name": "Script ouvert REMOTE (serveur)", "program": "${file}", "args": ["REMOTE"]},
            {**base, "name": "Script ouvert DEBUG", "program": "${file}", "args": ["DEBUG"]},
        ]}, indent=2), encoding="utf-8")
        created.append(".vscode/launch.json")
    return created


def run_hint(project: Path, script: str) -> str:
    return f'cd "{project}" && "{venv_python()}" {script}'
