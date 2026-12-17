from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import challenges_core
from .routers import challenges, cracking, crypto, crypto_extra, forensics, network, osint, pwn, rev, ssh_term, stego, tools, web_attack, web_extra, webprog

app = FastAPI(title="CTF Toolkit", description=(
    "Outil local tout-en-un pour les CTF : stego, forensics, crypto, web, "
    "pwn/prog — pensé pour s'articuler avec l'arborescence ~/ctf existante."
))

# CORS : uniquement l'appli elle-même (et un éventuel serveur de dev local).
# Avant, allow_origins contenait "*" : n'importe quel site ouvert dans le
# navigateur (y compris la cible d'un challenge web !) pouvait lire les
# réponses de l'API et envoyer du JSON à /api/pwn/eval, qui exécute du
# Python -- autrement dit une exécution de code sur la machine du joueur.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
    allow_methods=["*"],
    allow_headers=["*"],
)

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"} | {
    h.strip().lower() for h in os.environ.get("CTF_TOOLKIT_ALLOWED_HOSTS", "").split(",") if h.strip()
}


def _hostname(value: str) -> str:
    """'127.0.0.1:8000' -> '127.0.0.1' ; '[::1]:8000' -> '[::1]'."""
    value = value.strip().lower()
    if value.startswith("["):
        return value.split("]", 1)[0] + "]"
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


class LocalOnlyGuard:
    """Garde-fou (HTTP et WebSocket) : l'API pilote des outils locaux et
    peut exécuter du code (mode script Prog, terminal, éditeur...), elle ne
    doit répondre qu'à l'appli elle-même.

    - Host doit être local : bloque le DNS rebinding (un domaine malveillant
      qui se fait résoudre en 127.0.0.1).
    - Origin, quand le navigateur l'envoie, doit être local : bloque les
      requêtes « cross-site » qu'aucune règle CORS n'arrête (POST simple,
      WebSocket -- le navigateur n'applique jamais CORS aux WebSockets).
    - Exception : /api/web/proxy accepte Origin "null", c'est l'origine
      opaque de la page cible affichée en sandbox (ses formulaires et ses
      ressources repassent par le proxy). Rien d'autre n'est accessible
      depuis cette origine.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        reason = None
        host = headers.get("host", "")
        if host and _hostname(host) not in _LOCAL_HOSTS:
            reason = f"hôte non autorisé : {host}"
        origin = headers.get("origin")
        if origin and not reason:
            if origin == "null":
                if not scope.get("path", "").startswith("/api/web/proxy"):
                    reason = "origine opaque (page sandboxée) refusée"
            else:
                parsed = urlsplit(origin)
                if _hostname(parsed.netloc) not in _LOCAL_HOSTS:
                    reason = f"origine non autorisée : {origin}"
        if reason is None:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008, "reason": reason[:120]})
            return
        resp = JSONResponse({"detail": reason}, status_code=403)
        await resp(scope, receive, send)


app.add_middleware(LocalOnlyGuard)

for r in (challenges.router, stego.router, forensics.router, crypto.router,
          web_attack.router, pwn.router, tools.router, rev.router, osint.router,
          network.router, cracking.router, ssh_term.router, webprog.router,
          crypto_extra.router, web_extra.router):
    app.include_router(r)


_JOURNAL_PATH_RE = re.compile(
    r"^/api/(ctfs|stego|forensics|rev|osint)/([^/]+)/([^/]+)/([^/]+)(?:/(.+))?$"
)


@app.middleware("http")
async def journal_middleware(request: Request, call_next):
    """Journalise automatiquement, dans journal.md du challenge concerné,
    toute action qui modifie ou lance quelque chose (tout sauf GET) sur une
    route /api/<module>/<ctf>/<cat>/<chall>/... — mémoire de ce qui a déjà
    été tenté, utile en revenant sur un challenge plus tard."""
    response = await call_next(request)
    if request.method != "GET" and response.status_code < 400:
        m = _JOURNAL_PATH_RE.match(request.url.path)
        if m:
            module, ctf, cat, chall, action = m.groups()
            ctf, cat, chall = unquote(ctf), unquote(cat), unquote(chall)
            action = unquote(action) if action else request.method
            relpath = request.query_params.get("relpath")
            detail = f"relpath={relpath}" if relpath else ""
            try:
                challenges_core.log_action(ctf, cat, chall, module, action, detail)
            except Exception:
                pass  # le journal est un bonus, jamais bloquant
    return response


@app.middleware("http")
async def no_stale_frontend(request: Request, call_next):
    """Les fichiers de l'interface (HTML, JS, CSS) sont revalidés à chaque
    chargement : sans ça, le navigateur garde l'ancienne version en cache
    après une mise à jour et un simple rechargement ne suffit pas. Un
    fichier inchangé coûte juste une réponse 304."""
    response = await call_next(request)
    if not request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-cache")
    return response


FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
