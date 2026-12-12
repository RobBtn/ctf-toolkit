from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import APIRouter, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

import subprocess

from .. import challenges_core as core
from .. import ide
from .. import config as core_config
from ..config import detect_terminal, kitty_remote_socket, wsl_terminal_argv
from ..process_utils import launch_detached

router = APIRouter(prefix="/api/ctfs", tags=["challenges"])


@router.get("/categories")
def known_categories():
    return core.recent_categories()


@router.get("/downloads/recent")
def recent_downloads(limit: int = 40):
    return {"dir": str(core_config.DOWNLOADS_DIR), "files": core.list_recent_downloads(limit)}


@router.get("/suggestions")
def suggestions():
    """Pour le mini-assistant au démarrage (comme `ctf` dans le terminal) :
    dernier CTF utilisé + catégories par usage récent."""
    return {"last_ctf": core.last_used_ctf(), "categories": core.recent_categories()}


@router.get("/current")
def current_workspace():
    return core.get_current_workspace()


class CurrentWorkspaceBody(BaseModel):
    ctf: str
    cat: str
    chall: str


@router.post("/current")
def set_current_workspace(body: CurrentWorkspaceBody):
    try:
        return core.set_current_workspace(body.ctf, body.cat, body.chall)
    except ValueError as e:
        raise HTTPException(400, str(e))


class ImportDownloadsBody(BaseModel):
    filenames: list[str]


@router.post("/{ctf}/{cat}/{chall}/import-from-downloads")
def import_from_downloads(ctf: str, cat: str, chall: str, body: ImportDownloadsBody):
    """Comme la création avec upload, mais les fichiers viennent directement
    de ~/Téléchargements (pas besoin de les re-uploader dans le navigateur)."""
    d = core.challenge_dir(ctf, cat, chall)
    files_dir = d / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []
    for name in body.filenames:
        src = (core_config.DOWNLOADS_DIR / Path(name).name).resolve()
        if core_config.DOWNLOADS_DIR.resolve() not in src.parents:
            continue
        if not src.is_file():
            continue
        dest = _unique_dest(files_dir, src.name, src)
        shutil.copy2(src, dest)
        saved.append(dest)
    info = core.create_challenge(ctf, cat, chall, saved)
    core.set_current_workspace(ctf, cat, chall)
    info["added"] = [p.name for p in saved]  # noms finaux (après dédoublonnage)
    return info


@router.get("/_index")
def all_challenges(limit: int = 200):
    """Tous les challenges, tous CTF confondus, les plus récents d'abord --
    pour le sélecteur rapide du bandeau (changer de challenge en un clic,
    sans repasser par les 3 écrans CTF -> catégorie -> challenge)."""
    out = []
    for ctf in core.list_ctfs():
        for cat in core.list_categories(ctf):
            for ch in core.list_challenges_summary(ctf, cat):
                out.append({"ctf": ctf, "cat": cat, "chall": ch["name"], "mtime": ch["mtime"],
                            "solved": ch["solved"], "flag": ch["flag"]})
    out.sort(key=lambda e: e["mtime"], reverse=True)
    return out[:limit]


def _unique_dest(directory: Path, name: str, src: Path | None = None) -> Path:
    """Chemin libre dans `directory` : « image.png » existe déjà (et ce n'est
    pas le même fichier) -> « image-2.png ». Avant, importer une 2e image du
    même nom écrasait la première sans prévenir."""
    dest = directory / Path(name).name
    if not dest.exists():
        return dest
    if src is not None:
        try:
            if src.stat().st_size == dest.stat().st_size and src.read_bytes() == dest.read_bytes():
                return dest  # même contenu : on réécrit, pas de doublon
        except OSError:
            pass
    stem, suffix = dest.stem, dest.suffix
    i = 2
    while (directory / f"{stem}-{i}{suffix}").exists():
        i += 1
    return directory / f"{stem}-{i}{suffix}"


@router.get("")
def ctfs():
    return core.list_ctfs()


@router.get("/{ctf}")
def categories(ctf: str):
    return core.list_categories(ctf)


@router.get("/{ctf}/{cat}")
def challenges(ctf: str, cat: str):
    return core.list_challenges(ctf, cat)


@router.get("/{ctf}/{cat}/_summary")
def challenges_summary(ctf: str, cat: str):
    """Comme ci-dessus mais avec flag/dernière activité par challenge --
    utilisé par l'écran "reprendre un challenge" pour qu'on reconnaisse
    lequel est lequel sans avoir à cliquer dans chacun."""
    return core.list_challenges_summary(ctf, cat)


@router.post("/{ctf}/{cat}/{chall}")
async def create_challenge(ctf: str, cat: str, chall: str, files: list[UploadFile] | None = None):
    d = core.challenge_dir(ctf, cat, chall)
    files_dir = d / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []
    for uf in files or []:
        if not uf.filename:
            continue
        tmp = files_dir / f".upload-{Path(uf.filename).name}.part"
        with tmp.open("wb") as out:
            shutil.copyfileobj(uf.file, out)
        dest = _unique_dest(files_dir, uf.filename, tmp)
        tmp.replace(dest)
        saved.append(dest)
    info = core.create_challenge(ctf, cat, chall, saved)
    core.set_current_workspace(ctf, cat, chall)
    info["added"] = [p.name for p in saved]  # noms finaux (après dédoublonnage)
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
    if term == "kitty":
        # Si une kitty tourne déjà, on ouvre une fenêtre EN PLUS de cette
        # même session (contrôle à distance) plutôt qu'un process kitty
        # tout neuf et déconnecté -- sinon ce qui s'ouvre n'a pas l'air
        # d'être "le" terminal habituel, juste une copie vierge en plus.
        socket = kitty_remote_socket()
        if socket:
            r = subprocess.run(
                ["kitty", "@", "--to", socket, "launch", "--type=os-window", "--cwd", str(d)],
                capture_output=True, timeout=5,
            )
            if r.returncode == 0:
                return {"ok": True, "terminal": term, "dir": str(d), "via": "remote-control"}
    # options -d/--working-directory varient selon le terminal ; on lance
    # simplement avec cwd=d, ce qui marche pour tous les terminaux usuels.
    if term == "wt.exe":
        ok = launch_detached(wsl_terminal_argv(str(d)), cwd=str(d))
        return {"ok": ok, "terminal": "Windows Terminal", "dir": str(d), "via": "wsl"}
    ok = launch_detached([term], cwd=str(d))
    return {"ok": ok, "terminal": term, "dir": str(d), "via": "process-détaché"}


@router.post("/{ctf}/{cat}/{chall}/open-editor")
def open_editor(ctf: str, cat: str, chall: str, path: str = "solve.py",
                host: str | None = None, port: int | None = None):
    """Ouvre le dossier du challenge dans l'IDE, curseur sur le script.
    Crée solve.py s'il manque, renseigne la cible (host/port) dans ses
    marqueurs encore vierges, prépare .vscode (interpréteur = venv de
    l'appli) sans rien écraser. Sans éditeur détecté : renvoie le chemin
    et la commande pour le lancer à la main (ok=False)."""
    d = core.challenge_dir(ctf, cat, chall)
    if not d.exists():
        raise HTTPException(404, "challenge introuvable")
    target = (d / path).resolve()
    if d.resolve() not in target.parents:
        raise HTTPException(400, "chemin hors challenge")
    created = False
    if path == "solve.py":
        target, created = core.ensure_solve(ctf, cat, chall)
    elif not target.exists():
        target.touch()
    filled = ide.fill_placeholders(target, (host or "").strip() or None, port)
    prepared = ide.prepare_project(d, target.name)
    line = ide._cursor_line(target.read_text(encoding="utf-8", errors="replace"))
    info = {"path": str(target), "dir": str(d), "created": created, "filled": filled,
            "prepared": prepared, "run": ide.run_hint(d, target.name), "python": ide.venv_python()}
    cmd = ide.editor_command(d, target, line)
    if not cmd:
        return {**info, "ok": False, "editor": None,
                "error": "aucun éditeur trouvé (installe VS Code / VSCodium, ou définis CTFTK_EDITOR)"}
    ok = launch_detached(cmd[0], cwd=str(d))
    return {**info, "ok": ok, "editor": cmd[1], "line": line}
