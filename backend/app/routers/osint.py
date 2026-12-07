"""OSINT : coordonnées GPS EXIF -> lien carte, liens de recherche d'image
inversée (Google Lens / Yandex / TinEye — ouverts dans le navigateur, ces
moteurs n'ont pas d'API gratuite utilisable sans clé), hachage de fichier,
recherche de motif flag dans tous les fichiers d'un challenge.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import quote

from fastapi import APIRouter, HTTPException

from .. import challenges_core as core
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/osint", tags=["osint"])

FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,160}\}")


def _looks_like_flag(m: str) -> bool:
    """Le motif générique matche aussi du code/CSS embarqué dans un fichier
    (ex: style{color:red;background:blue}) -- un point-virgule n'apparaît
    essentiellement jamais dans un vrai flag, donc ça filtre ce faux positif
    sans restreindre les préfixes de flag légitimes (même filtre que
    web_tools._looks_like_flag, dupliqué ici pour la même raison)."""
    return ";" not in m


def _resolve(ctf, cat, chall, relpath):
    try:
        return core.resolve_in_challenge(ctf, cat, chall, "files", relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/gps")
def gps(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("exiftool"):
        raise HTTPException(409, "exiftool non installé")
    r = run_cmd(["exiftool", "-gpslatitude", "-gpslongitude", "-n", str(src)], timeout=15)
    lat = lon = None
    for line in r.stdout.splitlines():
        if "Latitude" in line:
            lat = line.split(":", 1)[1].strip()
        elif "Longitude" in line:
            lon = line.split(":", 1)[1].strip()
    if not lat or not lon:
        return {"found": False, "raw": r.stdout}
    maps_url = f"https://www.google.com/maps?q={lat},{lon}"
    return {"found": True, "lat": lat, "lon": lon, "maps_url": maps_url}


@router.post("/{ctf}/{cat}/{chall}/reverse-image-links")
def reverse_image_links(ctf: str, cat: str, chall: str, relpath: str):
    """L'image doit être accessible par URL pour ces moteurs : on expose un
    lien de téléchargement direct via l'API locale, à coller si le moteur
    le demande, sinon ouvre la page d'upload manuel."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    local_url = f"/api/ctfs/{quote(ctf)}/{quote(cat)}/{quote(chall)}/file/files/{quote(relpath)}"
    return {
        "local_file_url": local_url,
        "google_lens": "https://lens.google.com/uploadbyurl?url=" + quote(local_url, safe=""),
        "yandex": "https://yandex.com/images/search?rpt=imageview&url=" + quote(local_url, safe=""),
        "tineye": "https://tineye.com/search?url=" + quote(local_url, safe=""),
        "note": "local_file_url n'est accessible que depuis cette machine : si le moteur "
                "ne peut pas le récupérer, télécharge l'image puis utilise 'upload manuel'.",
    }


@router.post("/{ctf}/{cat}/{chall}/hashes")
def hashes(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    data = src.read_bytes()
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


@router.post("/dns-lookup")
def dns_lookup(domain: str):
    """DNS complet d'un domaine (A/AAAA/MX/TXT/NS/CNAME) -- utile en OSINT :
    un TXT ou un sous-domaine oublié cache parfois un indice ou le flag
    directement. whois n'est pas installé ici, dig si."""
    domain = domain.strip()
    if not domain or any(c in domain for c in " ;|&$`\n"):
        raise HTTPException(400, "domaine invalide")
    if not tool_available("dig"):
        raise HTTPException(409, "dig non installé")
    records: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"):
        r = run_cmd(["dig", "+short", rtype, domain], timeout=10)
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        if lines:
            records[rtype] = lines
    return {"domain": domain, "records": records}


@router.post("/{ctf}/{cat}/{chall}/grep-flags")
def grep_flags(ctf: str, cat: str, chall: str, pattern: str | None = None):
    """Cherche un motif flag (ou le motif fourni) dans tous les fichiers
    du challenge (files/loot/scans), via `strings` pour rester sûr sur du
    binaire."""
    d = core.challenge_dir(ctf, cat, chall)
    custom_re = re.compile(pattern) if pattern else FLAG_RE
    hits: list[dict] = []
    for sub in ("files", "loot", "scans"):
        subdir = d / sub
        if not subdir.exists():
            continue
        for f in subdir.rglob("*"):
            if not f.is_file():
                continue
            r = run_cmd(["strings", "-n", "4", str(f)], timeout=15)
            if not r.ok:
                continue
            found = custom_re.findall(r.stdout)
            if not pattern:
                found = [m for m in found if _looks_like_flag(m)]
            if found:
                hits.append({"file": str(f.relative_to(d)), "matches": list(dict.fromkeys(found))[:20]})
    return {"hits": hits}
