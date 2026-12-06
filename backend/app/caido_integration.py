"""Intégration Caido par PROXY HTTP(S) — la façon dont Caido est conçu pour
être utilisé par n'importe quel outil externe (comme Burp) : on pointe le
client HTTP vers l'adresse d'écoute de Caido, et toute requête qui passe par
là apparaît automatiquement dans son historique. Pas besoin de connaître son
schéma GraphQL interne, juste son adresse d'écoute (lue directement dans sa
base de config locale, donc toujours à jour même si l'utilisateur la change).
"""
from __future__ import annotations

import sqlite3
import tempfile
import time
from pathlib import Path

from .process_utils import launch_detached, tool_available

CAIDO_CONFIG_DB = Path.home() / ".local" / "share" / "caido" / "config.db"
DEFAULT_ADDRESS = "127.0.0.1:8080"

_ca_cert_path: Path | None = None


def get_caido_address() -> str:
    """Lit l'adresse d'écoute configurée dans Caido (UI + proxy + API sur le
    même port). Repli sur le défaut si la base n'existe pas encore."""
    if not CAIDO_CONFIG_DB.exists():
        return DEFAULT_ADDRESS
    try:
        conn = sqlite3.connect(str(CAIDO_CONFIG_DB), timeout=1)
        row = conn.execute("SELECT value FROM config_entries WHERE key='address'").fetchone()
        conn.close()
        return row[0] if row else DEFAULT_ADDRESS
    except Exception:
        return DEFAULT_ADDRESS


def get_caido_proxy_url() -> str:
    return f"http://{get_caido_address()}"


def get_caido_ca_cert_path() -> str | None:
    """Écrit (une fois) le certificat CA de Caido dans un fichier temporaire
    et renvoie son chemin, pour que httpx puisse vérifier le MITM TLS de
    Caido sur les cibles HTTPS plutôt que de désactiver la vérification."""
    global _ca_cert_path
    if _ca_cert_path and _ca_cert_path.exists():
        return str(_ca_cert_path)
    if not CAIDO_CONFIG_DB.exists():
        return None
    try:
        conn = sqlite3.connect(str(CAIDO_CONFIG_DB), timeout=1)
        row = conn.execute("SELECT value FROM config_entries WHERE key='ca_cert'").fetchone()
        conn.close()
        if not row:
            return None
        f = tempfile.NamedTemporaryFile(mode="w", suffix="_caido_ca.pem", delete=False)
        f.write(row[0])
        f.close()
        _ca_cert_path = Path(f.name)
        return str(_ca_cert_path)
    except Exception:
        return None


def is_running() -> bool:
    import subprocess
    try:
        out = subprocess.run(["pgrep", "-x", "caido"], capture_output=True, timeout=3)
        return out.returncode == 0
    except Exception:
        return False


def launch() -> bool:
    """Lance Caido (application locale) si elle n'est pas déjà ouverte."""
    if is_running():
        return True
    if not tool_available("caido"):
        return False
    return launch_detached(["caido"])


async def wait_reachable(timeout_seconds: float = 15.0, interval: float = 1.0) -> bool:
    import httpx
    deadline = time.monotonic() + timeout_seconds
    url = f"http://{get_caido_address()}/"
    while time.monotonic() < deadline:
        try:
            async with httpx.AsyncClient(timeout=2) as client:
                await client.get(url)
            return True
        except Exception:
            pass
        import asyncio
        await asyncio.sleep(interval)
    return False
