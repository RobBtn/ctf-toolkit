"""Catégorie « Réseau » : analyse de capture (pcap/pcapng) en Python pur.
Résumé, conversations, flux TCP réassemblés et identifiants en clair."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .. import challenges_core as core
from .. import pcap_tools

router = APIRouter(prefix="/api/network", tags=["network"])


def _read(ctf, cat, chall, relpath) -> bytes:
    try:
        src = core.resolve_in_challenge(ctf, cat, chall, "files", relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not src.exists() or not src.is_file():
        raise HTTPException(404, "fichier introuvable")
    return src.read_bytes()


@router.post("/{ctf}/{cat}/{chall}/summary")
def summary(ctf: str, cat: str, chall: str, relpath: str):
    try:
        return pcap_tools.analyze(_read(ctf, cat, chall, relpath))
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/streams")
def streams(ctf: str, cat: str, chall: str, relpath: str):
    try:
        return {"flux": pcap_tools.tcp_streams(_read(ctf, cat, chall, relpath))}
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/stream")
def stream(ctf: str, cat: str, chall: str, relpath: str, index: int = 0):
    try:
        return pcap_tools.follow_stream(_read(ctf, cat, chall, relpath), index)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/creds")
def creds(ctf: str, cat: str, chall: str, relpath: str):
    try:
        return pcap_tools.extract_creds(_read(ctf, cat, chall, relpath))
    except ValueError as e:
        raise HTTPException(400, str(e))
