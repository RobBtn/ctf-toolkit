"""Exécution sûre de commandes externes.

Règles :
- jamais shell=True : toujours une liste d'arguments (pas d'injection shell) ;
- toujours un timeout ;
- les fichiers de challenge (dossier files/) sont passés en ARGUMENT aux
  outils (binwalk, exiftool, steghide...), jamais exécutés/importés comme du
  code -- cf. la consigne de sécurité du skill /ctf ;
- sortie tronquée pour rester raisonnable à afficher dans le navigateur.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from dataclasses import dataclass, field

MAX_OUTPUT = 200_000  # caractères


@dataclass
class CmdResult:
    cmd: list[str]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    ok: bool = True
    error: str | None = None
    truncated: bool = False
    tool_missing: str | None = None


def tool_available(binary: str) -> bool:
    return shutil.which(binary) is not None


def _truncate(s: str) -> tuple[str, bool]:
    if len(s) > MAX_OUTPUT:
        return s[:MAX_OUTPUT] + "\n…[tronqué]…", True
    return s, False


def run_cmd(cmd: list[str], cwd: str | None = None, timeout: int = 60,
            env: dict | None = None) -> CmdResult:
    """Lance une commande (liste d'arguments) et capture sa sortie."""
    binary = cmd[0]
    if not tool_available(binary):
        return CmdResult(cmd=cmd, returncode=None, ok=False,
                          error=f"outil absent: {binary}",
                          tool_missing=binary)
    full_env = {**os.environ, **(env or {})}
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, timeout=timeout, env=full_env,
            capture_output=True, text=True, errors="replace",
        )
        out, trunc1 = _truncate(proc.stdout or "")
        err, trunc2 = _truncate(proc.stderr or "")
        return CmdResult(cmd=cmd, returncode=proc.returncode, stdout=out,
                          stderr=err, ok=proc.returncode == 0,
                          truncated=trunc1 or trunc2)
    except subprocess.TimeoutExpired:
        return CmdResult(cmd=cmd, returncode=None, ok=False,
                          error=f"timeout après {timeout}s")
    except Exception as e:  # noqa: BLE001
        return CmdResult(cmd=cmd, returncode=None, ok=False, error=str(e))


def run_cmd_full(cmd: list[str], timeout: int = 30) -> CmdResult:
    """Comme run_cmd mais SANS tronquer la sortie -- réservé à un usage
    interne qui doit parcourir tout le résultat (ex: chercher une chaîne
    dans le dump `strings` complet d'une grosse libc), jamais renvoyé tel
    quel au navigateur."""
    binary = cmd[0]
    if not tool_available(binary):
        return CmdResult(cmd=cmd, returncode=None, ok=False,
                          error=f"outil absent: {binary}", tool_missing=binary)
    try:
        proc = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True, errors="replace")
        return CmdResult(cmd=cmd, returncode=proc.returncode, stdout=proc.stdout or "",
                          stderr=proc.stderr or "", ok=proc.returncode == 0)
    except subprocess.TimeoutExpired:
        return CmdResult(cmd=cmd, returncode=None, ok=False, error=f"timeout après {timeout}s")
    except Exception as e:  # noqa: BLE001
        return CmdResult(cmd=cmd, returncode=None, ok=False, error=str(e))


async def run_cmd_async(cmd: list[str], cwd: str | None = None,
                         timeout: int = 60) -> CmdResult:
    """Variante asyncio (pour ne pas bloquer le serveur FastAPI)."""
    binary = cmd[0]
    if not tool_available(binary):
        return CmdResult(cmd=cmd, returncode=None, ok=False,
                          error=f"outil absent: {binary}", tool_missing=binary)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=cwd,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return CmdResult(cmd=cmd, returncode=None, ok=False,
                              error=f"timeout après {timeout}s")
        out, trunc1 = _truncate(out_b.decode(errors="replace"))
        err, trunc2 = _truncate(err_b.decode(errors="replace"))
        return CmdResult(cmd=cmd, returncode=proc.returncode, stdout=out,
                          stderr=err, ok=proc.returncode == 0,
                          truncated=trunc1 or trunc2)
    except Exception as e:  # noqa: BLE001
        return CmdResult(cmd=cmd, returncode=None, ok=False, error=str(e))


def launch_detached(cmd: list[str], cwd: str | None = None) -> bool:
    """Lance une appli locale (terminal, éditeur...) sans attendre ni bloquer.

    Utilisé uniquement pour des actions locales explicitement demandées par
    l'utilisateur via l'UI (ouvrir un terminal / un éditeur sur sa propre
    machine) -- jamais sur une entrée distante.
    """
    binary = cmd[0]
    if not tool_available(binary):
        return False
    try:
        subprocess.Popen(
            cmd, cwd=cwd, start_new_session=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        return True
    except Exception:  # noqa: BLE001
        return False
