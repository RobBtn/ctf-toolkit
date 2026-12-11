from __future__ import annotations

import shlex
from pathlib import Path

from fastapi import APIRouter

from .. import tool_catalog
from ..config import EXTERNAL_TOOLS, detect_editor, detect_terminal, find_rockyou, wsl_terminal_argv
from ..process_utils import launch_detached, tool_available

router = APIRouter(prefix="/api/tools", tags=["tools"])

SETUP_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "setup.sh"


@router.get("/status")
def status():
    # Pas de cache : chaque appel relit le PATH, donc un outil installé
    # pendant que l'appli tourne apparaît au rafraîchissement suivant.
    tool_catalog.extend_path()
    cat = tool_catalog.status()
    tools = {name: tool_available(name) for name in EXTERNAL_TOOLS}
    return {
        **cat,
        "tools_ok": tools,  # ancien format {binaire: bool}
        "terminal": detect_terminal(),
        "editor": detect_editor(),
        "rockyou": find_rockyou(),
        "setup_script": str(SETUP_SCRIPT),
    }


# Comment passer une commande à exécuter selon l'émulateur de terminal.
_TERM_EXEC = {
    "kitty": ["kitty", "--hold"],
    "alacritty": ["alacritty", "-e"],
    "foot": ["foot", "--hold"],
    "wezterm": ["wezterm", "start", "--"],
    "konsole": ["konsole", "--hold", "-e"],
    "gnome-terminal": ["gnome-terminal", "--"],
    "xterm": ["xterm", "-hold", "-e"],
}


@router.post("/install")
def install_missing():
    """Ouvre un terminal qui lance scripts/setup.sh : sudo y demande le mot
    de passe directement (l'appli ne le voit jamais). Sans terminal
    graphique (ex: WSL sans WSLg), renvoie la commande à lancer soi-même."""
    cmd = f"bash {shlex.quote(str(SETUP_SCRIPT))}"
    term = detect_terminal()
    if not term or (term not in _TERM_EXEC and term != "wt.exe"):
        return {"ok": False, "command": cmd,
                "reason": "aucun terminal graphique détecté : lance la commande toi-même"}
    script = f"{cmd}; echo; echo '[setup terminé] tu peux fermer cette fenêtre'; read -r _"
    if term == "wt.exe":
        argv = wsl_terminal_argv(str(SETUP_SCRIPT.parent.parent), ["bash", "-c", script])
    else:
        argv = _TERM_EXEC[term] + ["bash", "-c", script]
    ok = launch_detached(argv, cwd=str(SETUP_SCRIPT.parent.parent))
    return {"ok": ok, "terminal": term, "command": cmd,
            "reason": "" if ok else f"impossible de lancer {term}"}
