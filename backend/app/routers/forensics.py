from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .. import challenges_core as core
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/forensics", tags=["forensics"])


def _resolve(ctf, cat, chall, relpath):
    try:
        return core.resolve_in_challenge(ctf, cat, chall, "files", relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/binwalk")
def binwalk(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    r = run_cmd(["binwalk", str(src)], timeout=30)
    return {"ok": r.ok, "stdout": r.stdout}


@router.post("/{ctf}/{cat}/{chall}/carve")
def carve(ctf: str, cat: str, chall: str, relpath: str, tool: str = "foremost"):
    src = _resolve(ctf, cat, chall, relpath)
    loot = core.challenge_dir(ctf, cat, chall) / "loot" / f"{src.stem}_carved"
    if tool not in ("foremost", "scalpel"):
        raise HTTPException(400, "tool doit être foremost ou scalpel")
    loot.mkdir(parents=True, exist_ok=True)
    if tool == "foremost":
        r = run_cmd(["foremost", "-i", str(src), "-o", str(loot)], timeout=120)
    else:
        r = run_cmd(["scalpel", str(src), "-o", str(loot)], timeout=120)
    found = sorted(p.name for p in loot.rglob("*") if p.is_file())
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr, "found": found, "dir": str(loot)}


@router.post("/{ctf}/{cat}/{chall}/pcap-stats")
def pcap_stats(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("tshark"):
        raise HTTPException(409, "tshark non installé")
    protos = run_cmd(["tshark", "-r", str(src), "-q", "-z", "io,phs"], timeout=30)
    convs = run_cmd(["tshark", "-r", str(src), "-q", "-z", "conv,tcp"], timeout=30)
    http_objs = run_cmd(["tshark", "-r", str(src), "-q", "-z", "http,tree"], timeout=30)
    creds = run_cmd(["tshark", "-r", str(src), "-Y",
                      "http.request.method==POST || ftp.request.command==\"USER\" || ftp.request.command==\"PASS\"",
                      "-T", "fields", "-e", "frame.number", "-e", "http.file_data", "-e", "ftp.request.arg"],
                     timeout=30)
    return {
        "protocol_hierarchy": protos.stdout,
        "tcp_conversations": convs.stdout,
        "http_tree": http_objs.stdout,
        "possible_creds": creds.stdout,
    }


@router.post("/{ctf}/{cat}/{chall}/extract-http-objects")
def extract_http_objects(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("tshark"):
        raise HTTPException(409, "tshark non installé")
    loot = core.challenge_dir(ctf, cat, chall) / "loot" / f"{src.stem}_http_objects"
    loot.mkdir(parents=True, exist_ok=True)
    r = run_cmd(["tshark", "-r", str(src), "--export-objects", f"http,{loot}"], timeout=60)
    found = sorted(p.name for p in loot.rglob("*") if p.is_file())
    return {"ok": r.ok, "found": found, "dir": str(loot)}


@router.post("/{ctf}/{cat}/{chall}/volatility")
def volatility(ctf: str, cat: str, chall: str, relpath: str, plugin: str = "windows.info"):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("vol"):
        raise HTTPException(409, "volatility3 (vol) non installé")
    r = run_cmd(["vol", "-f", str(src), plugin], timeout=180)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr}
