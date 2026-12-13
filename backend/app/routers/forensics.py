from __future__ import annotations

import re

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
    # scalpel n'existe plus ni dans les dépôts officiels ni sur AUR sous ce
    # nom -- un seul outil de carving (foremost, bien maintenu) plutôt
    # qu'un bouton qui échouera toujours faute de pouvoir l'installer.
    if tool != "foremost":
        raise HTTPException(400, "tool doit être foremost")
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("foremost"):
        raise HTTPException(409, "foremost non installé -- `sudo pacman -S foremost` (ou relance scripts/setup.sh)")
    loot = core.challenge_dir(ctf, cat, chall) / "loot" / f"{src.stem}_carved"
    loot.mkdir(parents=True, exist_ok=True)
    r = run_cmd(["foremost", "-i", str(src), "-o", str(loot)], timeout=120)
    # foremost range par type dans des sous-dossiers (jpg/, zip/...) -- ne
    # garder que p.name perdait ce sous-dossier et pointait vers un chemin
    # qui n'existe pas (ex: "00000010.jpg" au lieu de "jpg/00000010.jpg").
    found = sorted(str(p.relative_to(loot)) for p in loot.rglob("*") if p.is_file())
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr, "error": r.error, "found": found, "dir": str(loot)}


@router.post("/{ctf}/{cat}/{chall}/pcap-stats")
def pcap_stats(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("tshark"):
        raise HTTPException(409, "tshark non installé")
    protos = run_cmd(["tshark", "-r", str(src), "-q", "-z", "io,phs"], timeout=30)
    convs = run_cmd(["tshark", "-r", str(src), "-q", "-z", "conv,tcp"], timeout=30)
    http_objs = run_cmd(["tshark", "-r", str(src), "-q", "-z", "http,tree"], timeout=30)
    creds_raw = run_cmd(["tshark", "-r", str(src), "-Y",
                          "http.request.method==POST || ftp.request.command==\"USER\" || ftp.request.command==\"PASS\"",
                          "-T", "fields", "-e", "frame.number", "-e", "http.file_data", "-e", "ftp.request.arg"],
                         timeout=30)
    creds = _decode_possible_creds(creds_raw.stdout)
    return {
        "verdict": (f"{len(creds)} identifiant(s)/formulaire(s) trouvé(s) -- voir possible_creds."
                    if creds else "Aucun POST HTTP ni commande FTP USER/PASS dans ce pcap."),
        "possible_creds": creds,
        "protocol_hierarchy": protos.stdout,
        "tcp_conversations": convs.stdout,
        "http_tree": http_objs.stdout,
    }


def _decode_possible_creds(raw: str) -> list[dict]:
    """tshark renvoie http.file_data en HEX brut (type bytes), pas en texte
    -- affiché tel quel ça ressemble à du bruit illisible et masque
    complètement le but de ce champ (voir le POST de login en clair).
    ftp.request.arg est déjà du texte. On décode et on fusionne les deux
    colonnes en une seule valeur lisible par ligne."""
    out = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        frame = parts[0] if parts else "?"
        http_hex = parts[1] if len(parts) > 1 else ""
        ftp_arg = parts[2] if len(parts) > 2 else ""
        value = ftp_arg
        if http_hex:
            try:
                value = bytes.fromhex(http_hex).decode("utf-8", errors="replace")
            except ValueError:
                value = http_hex  # pas un hex valide, on renvoie brut plutôt que planter
        if value:
            out.append({"frame": frame, "value": value})
    return out


@router.post("/{ctf}/{cat}/{chall}/extract-http-objects")
def extract_http_objects(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("tshark"):
        raise HTTPException(409, "tshark non installé")
    loot = core.challenge_dir(ctf, cat, chall) / "loot" / f"{src.stem}_http_objects"
    loot.mkdir(parents=True, exist_ok=True)
    r = run_cmd(["tshark", "-r", str(src), "--export-objects", f"http,{loot}"], timeout=60)
    found = sorted(str(p.relative_to(loot)) for p in loot.rglob("*") if p.is_file())
    # scanne direct les fichiers extraits pour un flag -- sans ça l'utilisateur
    # doit ouvrir chaque fichier à la main pour savoir lequel contient quoi.
    flag_re = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}")
    flags_by_file = {}
    for p in loot.rglob("*"):
        if p.is_file():
            try:
                matches = flag_re.findall(p.read_bytes()[:200_000])
            except OSError:
                continue
            if matches:
                flags_by_file[p.name] = [m.decode("latin1") for m in matches]
    verdict = (f"Flag trouvé dans {', '.join(flags_by_file)} : "
               f"{list(flags_by_file.values())[0][0]}") if flags_by_file else \
              (f"{len(found)} fichier(s) extrait(s), aucun flag détecté automatiquement "
               "-- ouvre-les à la main (loot/)." if found else "Aucun objet HTTP trouvé dans ce pcap.")
    return {"verdict": verdict, "found": found, "flags_by_file": flags_by_file, "dir": str(loot)}


@router.post("/{ctf}/{cat}/{chall}/volatility")
def volatility(ctf: str, cat: str, chall: str, relpath: str, plugin: str = "windows.info"):
    src = _resolve(ctf, cat, chall, relpath)
    if not tool_available("vol"):
        raise HTTPException(409, "volatility3 (vol) non installé")
    r = run_cmd(["vol", "-f", str(src), plugin], timeout=180)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr,
            "error": r.error, "tool_missing": r.tool_missing}


# ── outils Python purs (aucun binaire externe) ─────────────────────────────
_FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}")


@router.post("/{ctf}/{cat}/{chall}/strings")
def strings_extract(ctf: str, cat: str, chall: str, relpath: str, min_len: int = 4):
    """Chaînes imprimables (ASCII et UTF-16LE/wide), avec les flags en tête.
    Remplace `strings` : marche partout, voit aussi le texte Windows wide."""
    src = _resolve(ctf, cat, chall, relpath)
    data = src.read_bytes()
    n = max(1, min(min_len, 50))
    ascii_s = [m.decode("latin1") for m in re.findall(rb"[\x20-\x7e]{%d,}" % n, data)]
    wide_s = [m.decode("utf-16le", "ignore") for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % n, data)]
    flags = sorted({m.decode("latin1") for m in _FLAG_RE.findall(data)})
    return {
        "taille": len(data),
        "flags": flags,
        "nb_ascii": len(ascii_s),
        "ascii": ascii_s[:1500],
        "utf16le_wide": wide_s[:400],
        "note": "Pas de flag ? essaie un autre encodage (base64 dans les chaînes), ou hexdump/entropie pour une zone cachée.",
    }


@router.post("/{ctf}/{cat}/{chall}/hexdump")
def hexdump(ctf: str, cat: str, chall: str, relpath: str, offset: int = 0, length: int = 512):
    """Vue hexadécimale + ASCII d'une tranche d'octets (offset, longueur)."""
    src = _resolve(ctf, cat, chall, relpath)
    total = src.stat().st_size
    length = max(1, min(length, 8192))
    with src.open("rb") as f:
        f.seek(max(0, offset))
        data = f.read(length)
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset + i:08x}  {hexpart:<47}  |{asc}|")
    return {"taille_totale": total, "offset": offset, "lus": len(data), "dump": "\n".join(lines)}


@router.post("/{ctf}/{cat}/{chall}/entropy")
def entropy(ctf: str, cat: str, chall: str, relpath: str, block: int = 256):
    """Entropie de Shannon globale et par bloc : repère une zone chiffrée ou
    compressée (donc cachée) dans un fichier par ailleurs peu dense."""
    import math
    from collections import Counter
    src = _resolve(ctf, cat, chall, relpath)
    data = src.read_bytes()
    block = max(16, min(block, 65536))

    def h(b: bytes) -> float:
        if not b:
            return 0.0
        c = Counter(b)
        ln = len(b)
        return -sum((v / ln) * math.log2(v / ln) for v in c.values())

    blocks = [round(h(data[i:i + block]), 2) for i in range(0, len(data), block)]
    high = [i * block for i, e in enumerate(blocks) if e > 7.5]
    return {
        "entropie_globale": round(h(data), 3),
        "taille": len(data),
        "taille_bloc": block,
        "nb_blocs": len(blocks),
        "blocs_haute_entropie_offsets": high[:60],
        "interpretation": ("~8.0 = chiffré ou compressé ; texte ~4-5 ; une zone soudain "
                           "à ~8 dans un fichier sinon bas = données cachées (chiffrées/zippées) : "
                           "regarde cet offset avec hexdump, puis binwalk/carve."),
    }
