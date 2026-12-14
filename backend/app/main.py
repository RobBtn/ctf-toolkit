from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from . import challenges_core
from .routers import challenges, cracking, crypto, forensics, hashcat, jobs, network, osint, pwn, rev, ssh_term, stego, tools, web_attack, webprog

app = FastAPI(title="CTF Toolkit", description=(
    "Outil local tout-en-un pour les CTF : stego, forensics, crypto, web, "
    "pwn/prog — pensé pour s'articuler avec l'arborescence ~/ctf existante."
))

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (challenges.router, stego.router, forensics.router, crypto.router,
          web_attack.router, pwn.router, tools.router, rev.router, osint.router,
          network.router, cracking.router, ssh_term.router, webprog.router,
          hashcat.router, jobs.router):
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
