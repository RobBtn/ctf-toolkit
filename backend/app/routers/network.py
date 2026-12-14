"""Catégorie « Réseau » : analyse de capture (pcap/pcapng) en Python pur.
Résumé, conversations, flux TCP réassemblés et identifiants en clair."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .. import challenges_core as core
from .. import pcap_tools
from .. import proto_tools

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


@router.post("/{ctf}/{cat}/{chall}/hashes")
def hashes(ctf: str, cat: str, chall: str, relpath: str):
    """Hashs d'authentification NTLM (NetNTLMv1/v2) extraits de la capture,
    prêts à être cassés par hashcat (-m 5500 / -m 5600)."""
    try:
        rows = pcap_tools.extract_ntlm(_read(ctf, cat, chall, relpath))
    except ValueError as e:
        raise HTTPException(400, str(e))
    ok = [h for h in rows if h["complete"]]
    if not rows:
        verdict = ("Aucun message NTLMSSP dans cette capture. "
                   "Pour un challenge d'authentification NTLM/SMB, vérifie que "
                   "la capture contient bien un Session Setup (port 445).")
    elif ok:
        verdict = (f"{len(ok)} hash NTLM crackable(s). Clique « Cracker » : le hash "
                   "part dans l'onglet Cracking (hashcat). Le flag se reconstruit "
                   "ensuite en RM{utilisateur:motdepasse}.")
    else:
        verdict = (f"{len(rows)} réponse(s) NTLM trouvée(s) mais sans le défi serveur "
                   "(message CHALLENGE absent de la capture) : non crackable tel quel.")
    return {"verdict": verdict, "hashes": rows}


@router.post("/{ctf}/{cat}/{chall}/protocols")
def protocols(ctf: str, cat: str, chall: str, relpath: str, which: str | None = None):
    """Décodage des protocoles CTF classiques. `which` (ex. « dns » ou
    « dns,ospf ») limite l'analyse à un ou plusieurs protocoles ; absent, tout
    est décodé. Protocoles : dns, http, mail, irc, snmp, tls, ospf, kerberos."""
    sel = [w.strip().lower() for w in which.split(",") if w.strip()] if which else None
    try:
        return proto_tools.analyze_protocols(_read(ctf, cat, chall, relpath), which=sel)
    except ValueError as e:
        raise HTTPException(400, str(e))
