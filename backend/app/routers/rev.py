"""Reverse engineering + aides pwn statiques : checksec, désassemblage,
recherche de gadgets ROP, liste de fonctions (radare2), motif cyclique
De Bruijn pour trouver un offset de débordement sans quitter le navigateur.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import binary_tools
from .. import challenges_core as core
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/rev", tags=["rev"])


def _resolve(ctf, cat, chall, relpath):
    try:
        return core.resolve_in_challenge(ctf, cat, chall, "files", relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))


def _find_symbol_address(path, symbol: str) -> int | None:
    """Adresse (ou offset si PIE) d'un symbole via nm — ne fonctionne que si
    le binaire n'est pas stripped."""
    if not tool_available("nm"):
        return None
    r = run_cmd(["nm", str(path)], timeout=20)
    if not r.ok:
        return None
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-1] == symbol:
            try:
                return int(parts[0], 16)
            except ValueError:
                continue
    return None


# Gadgets ROP classiques utiles pour construire une chaîne d'appel (System V
# x86-64 : rdi, rsi, rdx, rcx, r8, r9) à la main ou pour un ret2libc.
USEFUL_GADGET_PATTERNS = [
    ("pop rdi ; ret", r"^pop rdi ; ret$"),
    ("pop rsi ; ret", r"^pop rsi ; ret$"),
    ("pop rsi ; pop r15 ; ret", r"^pop rsi ; pop r15 ; ret$"),
    ("pop rdx ; ret", r"^pop rdx ; ret$"),
    ("pop rdx ; pop r12 ; ret", r"^pop rdx ; pop r12 ; ret$"),
    ("pop rax ; ret", r"^pop rax ; ret$"),
    ("pop rcx ; ret", r"^pop rcx ; ret$"),
    ("syscall", r"^syscall$"),
    ("leave ; ret", r"^leave ; ret$"),
    ("ret", r"^ret$"),
]


@router.post("/{ctf}/{cat}/{chall}/checksec")
def checksec(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if tool_available("checksec"):
        r = run_cmd(["checksec", "--no-banner", "--no-warnings", "file", str(src)], timeout=15)
        return {"tool": "checksec", "stdout": r.stdout}
    r = run_cmd(["file", "-b", str(src)], timeout=10)
    return {"tool": "file", "stdout": r.stdout, "hint": "installe checksec (AUR) pour NX/PIE/canary/RELRO"}


@router.post("/{ctf}/{cat}/{chall}/strings")
def strings(ctf: str, cat: str, chall: str, relpath: str, min_len: int = 8):
    src = _resolve(ctf, cat, chall, relpath)
    r = run_cmd(["strings", "-n", str(min_len), str(src)], timeout=30)
    lines = r.stdout.splitlines()
    import re
    flags = re.findall(r"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}", r.stdout)
    return {"count": len(lines), "lines": lines[:2000], "flag_candidates": list(dict.fromkeys(flags))}


@router.post("/{ctf}/{cat}/{chall}/disasm")
def disasm(ctf: str, cat: str, chall: str, relpath: str, target: str = "main", intel: bool = True):
    """objdump -d, filtré autour d'une fonction (par défaut main)."""
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("objdump"):
        raise HTTPException(409, "objdump non installé")
    cmd = ["objdump", "-d"]
    if intel:
        cmd += ["-M", "intel"]
    cmd.append(str(src))
    r = run_cmd(cmd, timeout=30)
    if not r.ok:
        return {"stdout": "", "stderr": r.stderr}
    lines = r.stdout.splitlines()
    if target:
        out, capture = [], False
        for line in lines:
            if f"<{target}>:" in line:
                capture = True
            elif capture and line.strip() == "":
                if out:
                    break
            if capture:
                out.append(line)
        if out:
            return {"stdout": "\n".join(out[:400]), "symbol": target}
    return {"stdout": "\n".join(lines[:400]), "symbol": None}


@router.post("/{ctf}/{cat}/{chall}/functions")
def functions(ctf: str, cat: str, chall: str, relpath: str):
    """Liste des fonctions détectées par radare2 (aaa puis aflj)."""
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("r2") and not tool_available("radare2"):
        raise HTTPException(409, "radare2 non installé")
    binary = "radare2" if tool_available("radare2") else "r2"
    r = run_cmd([binary, "-q", "-e", "scr.color=0", "-c", "aaa; aflj", str(src)], timeout=60)
    if not r.ok:
        return {"stdout": r.stdout, "stderr": r.stderr, "functions": []}
    import json
    try:
        funcs = json.loads(r.stdout)
        funcs = [{"name": f.get("name"), "offset": hex(f.get("offset", 0)), "size": f.get("size")} for f in funcs]
    except Exception:
        funcs = []
    return {"functions": funcs}


@router.post("/{ctf}/{cat}/{chall}/ropgadget")
def ropgadget(ctf: str, cat: str, chall: str, relpath: str, grep: str | None = None):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("ROPgadget"):
        raise HTTPException(409, "ROPgadget non installé")
    cmd = ["ROPgadget", "--binary", str(src)]
    r = run_cmd(cmd, timeout=60)
    out = r.stdout
    if grep:
        out = "\n".join(l for l in out.splitlines() if grep.lower() in l.lower())
    return {"stdout": out[:60_000]}


@router.post("/{ctf}/{cat}/{chall}/one-gadget")
def one_gadget(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("one_gadget"):
        raise HTTPException(409, "one_gadget non installé (gem install one_gadget)")
    r = run_cmd(["one_gadget", str(src)], timeout=60)
    return {"stdout": r.stdout}


# ── Motif cyclique (offset de débordement) — pur Python, sans pwntools ──
class CyclicBody(BaseModel):
    length: int = 200


@router.post("/cyclic")
def cyclic(body: CyclicBody):
    if body.length < 1 or body.length > 1_000_000:
        raise HTTPException(400, "longueur invalide")
    pattern = binary_tools.cyclic(body.length)
    return {"pattern": pattern, "hex": pattern.encode().hex()}


@router.post("/{ctf}/{cat}/{chall}/useful-gadgets")
def useful_gadgets(ctf: str, cat: str, chall: str, relpath: str):
    """Repère dans la sortie ROPgadget les gadgets classiques (pop reg ; ret,
    syscall...) nécessaires pour monter une chaîne ret2libc/ret2syscall à la
    main — plus rapide que de grep soi-même des milliers de lignes."""
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("ROPgadget"):
        raise HTTPException(409, "ROPgadget non installé")
    r = run_cmd(["ROPgadget", "--binary", str(src)], timeout=60)
    if not r.ok:
        raise HTTPException(400, r.stderr or "ROPgadget a échoué")
    found: dict[str, str] = {}
    for line in r.stdout.splitlines():
        if " : " not in line:
            continue
        addr, instr = line.split(" : ", 1)
        instr = instr.strip()
        for label, pattern in USEFUL_GADGET_PATTERNS:
            if label not in found and re.match(pattern, instr):
                found[label] = addr.strip()
    missing = [label for label, _ in USEFUL_GADGET_PATTERNS if label not in found]
    return {"found": found, "missing": missing}


class Ret2winBody(BaseModel):
    offset: int
    win_symbol: str = "win"
    pie: bool = False


@router.post("/{ctf}/{cat}/{chall}/ropchain-ret2win")
def ropchain_ret2win(ctf: str, cat: str, chall: str, relpath: str, body: Ret2winBody):
    """Génère un solve.py de chaîne ret2win : trouve l'adresse du symbole
    cible (ex: `win`) via nm, construit le payload `b"A"*offset + p64(addr)`,
    et l'enregistre dans loot/ (ne touche jamais au solve.py existant)."""
    src = _resolve(ctf, cat, chall, relpath)
    addr = _find_symbol_address(src, body.win_symbol)
    if addr is None:
        raise HTTPException(
            404,
            f"symbole '{body.win_symbol}' introuvable (binaire stripped ?) — "
            "cherche l'adresse à la main avec objdump/radare2 (onglet fonctions) "
            "et construis le payload toi-même : b'A'*offset + p64(adresse)",
        )
    pie_note = (
        "\n# PIE actif : WIN est un OFFSET depuis la base du binaire, pas une "
        "adresse absolue -- il faut d'abord fuiter/connaître la base (ex: via "
        "une adresse de retour divulguée) et l'ajouter à exe.address.\n"
        if body.pie else ""
    )
    win_expr = f"{hex(addr)} + exe.address" if body.pie else hex(addr)
    snippet = f'''#!/usr/bin/env python3
# Chaine ret2win generee par CTF Toolkit -- offset={body.offset}, cible={body.win_symbol}@{hex(addr)}
from pwn import *

exe = ELF('./files/{src.name}')
context.binary = exe
OFFSET = {body.offset}
{pie_note}WIN = {win_expr}

payload = b"A" * OFFSET + p64(WIN)

io = exe.process()
io.sendline(payload)
io.interactive()
'''
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    loot.mkdir(exist_ok=True)
    out_path = loot / f"ropchain_ret2win_{body.win_symbol}.py"
    out_path.write_text(snippet)
    return {"win_address": hex(addr), "snippet": snippet, "saved_to": f"loot/{out_path.name}"}


class CyclicFindBody(BaseModel):
    value: str  # 4+ caractères ASCII, ou hex (ex: 61616161), ou little-endian hex d'une adresse


@router.post("/cyclic-find")
def cyclic_find(body: CyclicFindBody):
    v = body.value.strip()
    candidate = v
    # valeur hexadécimale (ex: 0x6161616a ou 6161616a) -> on la lit en little-endian
    import re
    if re.fullmatch(r"(0x)?[0-9a-fA-F]{8}", v):
        hexval = v[2:] if v.lower().startswith("0x") else v
        try:
            raw = bytes.fromhex(hexval)[::-1]  # little-endian
            candidate = raw.decode("latin1")
        except Exception:
            pass
    offset = binary_tools.cyclic_find(candidate)
    return {"offset": offset, "interpreted_as": candidate}
