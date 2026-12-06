from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import APIRouter, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .. import challenges_core as core
from ..config import KNOWN_CATEGORIES, detect_editor, detect_terminal
from ..process_utils import launch_detached

router = APIRouter(prefix="/api/ctfs", tags=["challenges"])


@router.get("/categories")
def known_categories():
    return KNOWN_CATEGORIES


@router.get("")
def ctfs():
    return core.list_ctfs()


@router.get("/{ctf}")
def categories(ctf: str):
    return core.list_categories(ctf)


@router.get("/{ctf}/{cat}")
def challenges(ctf: str, cat: str):
    return core.list_challenges(ctf, cat)


@router.post("/{ctf}/{cat}/{chall}")
async def create_challenge(ctf: str, cat: str, chall: str, files: list[UploadFile] | None = None):
    d = core.challenge_dir(ctf, cat, chall)
    files_dir = d / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []
    for uf in files or []:
        if not uf.filename:
            continue
        dest = files_dir / Path(uf.filename).name
        with dest.open("wb") as out:
            shutil.copyfileobj(uf.file, out)
        saved.append(dest)
    info = core.create_challenge(ctf, cat, chall, saved)
    return info


@router.get("/{ctf}/{cat}/{chall}")
def challenge_detail(ctf: str, cat: str, chall: str):
    try:
        return core.get_challenge_detail(ctf, cat, chall)
    except FileNotFoundError:
        raise HTTPException(404, "challenge introuvable")


class NotesBody(BaseModel):
    content: str


@router.put("/{ctf}/{cat}/{chall}/notes")
def update_notes(ctf: str, cat: str, chall: str, body: NotesBody):
    core.update_notes(ctf, cat, chall, body.content)
    return {"ok": True}


class FlagBody(BaseModel):
    flag: str


@router.post("/{ctf}/{cat}/{chall}/flag")
def set_flag(ctf: str, cat: str, chall: str, body: FlagBody):
    core.set_flag(ctf, cat, chall, body.flag)
    return {"ok": True}


@router.get("/{ctf}/{cat}/{chall}/file/{subdir}/{relpath:path}")
def get_file(ctf: str, cat: str, chall: str, subdir: str, relpath: str):
    try:
        p = core.resolve_in_challenge(ctf, cat, chall, subdir, relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not p.exists() or not p.is_file():
        raise HTTPException(404, "fichier introuvable")
    return FileResponse(p)


@router.post("/{ctf}/{cat}/{chall}/upload/{subdir}")
async def upload_to_subdir(ctf: str, cat: str, chall: str, subdir: str, files: list[UploadFile]):
    if subdir not in ("files", "loot", "scans"):
        raise HTTPException(400, "sous-dossier invalide")
    d = core.challenge_dir(ctf, cat, chall) / subdir
    d.mkdir(parents=True, exist_ok=True)
    saved = []
    for uf in files:
        if not uf.filename:
            continue
        dest = d / Path(uf.filename).name
        with dest.open("wb") as out:
            shutil.copyfileobj(uf.file, out)
        saved.append(dest.name)
    return {"saved": saved}


@router.post("/{ctf}/{cat}/{chall}/open-terminal")
def open_terminal(ctf: str, cat: str, chall: str):
    term = detect_terminal()
    if not term:
        raise HTTPException(409, "aucun émulateur de terminal détecté")
    d = core.challenge_dir(ctf, cat, chall)
    # options -d/--working-directory varient selon le terminal ; on lance
    # simplement avec cwd=d, ce qui marche pour tous les terminaux usuels.
    ok = launch_detached([term], cwd=str(d))
    return {"ok": ok, "terminal": term, "dir": str(d)}


@router.post("/{ctf}/{cat}/{chall}/open-editor")
def open_editor(ctf: str, cat: str, chall: str, path: str = "solve.py"):
    editor = detect_editor()
    if not editor:
        raise HTTPException(409, "aucun éditeur détecté (variable $EDITOR ?)")
    d = core.challenge_dir(ctf, cat, chall)
    target = (d / path).resolve()
    if d.resolve() not in target.parents and target != d.resolve():
        raise HTTPException(400, "chemin hors challenge")
    if not target.exists():
        target.touch()
    ok = launch_detached([editor, str(target)], cwd=str(d))
    return {"ok": ok, "editor": editor, "path": str(target)}
