from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .routers import challenges, crypto, forensics, osint, pwn, rev, stego, tools, web_attack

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
          web_attack.router, pwn.router, tools.router, rev.router, osint.router):
    app.include_router(r)


FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
