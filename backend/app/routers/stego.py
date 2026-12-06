from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import challenges_core as core
from .. import stego_tools
from ..config import find_rockyou
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/stego", tags=["stego"])


def _resolve(ctf, cat, chall, relpath):
    try:
        return core.resolve_in_challenge(ctf, cat, chall, "files", relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/identify")
def identify(ctf: str, cat: str, chall: str, relpath: str):
    """Analyse automatique à l'ouverture d'un média : type, exif, binwalk,
    strings, QR éventuel. C'est l'équivalent « un clic = tout le diagnostic
    de base », dans l'esprit d'aperisolve mais pour tout type de fichier."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)
    report: dict = {}

    report["file"] = run_cmd(["file", "-b", str(src)], timeout=15).stdout.strip()
    mime = run_cmd(["file", "-b", "--mime-type", str(src)], timeout=15).stdout.strip()
    report["mime"] = mime

    if tool_available("exiftool"):
        r = run_cmd(["exiftool", str(src)], timeout=20)
        report["exif"] = r.stdout
        (scans / f"{src.name}.exif.txt").write_text(r.stdout)

    if tool_available("binwalk"):
        r = run_cmd(["binwalk", str(src)], timeout=30)
        report["binwalk"] = r.stdout
        (scans / f"{src.name}.binwalk.txt").write_text(r.stdout)
        # signatures repérées, structurées -- pour proposer la découpe en un
        # clic quand plusieurs fichiers sont concaténés dans le même blob.
        import re
        sigs = []
        for line in r.stdout.splitlines():
            m = re.match(r"^(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+)$", line.strip())
            if m:
                sigs.append({"offset": int(m.group(1)), "offset_hex": m.group(2), "description": m.group(3)})
        report["binwalk_signatures"] = sigs

    r = run_cmd(["strings", "-n", "8", str(src)], timeout=20)
    report["strings_head"] = "\n".join(r.stdout.splitlines()[:40])

    # drapeau probable dans les strings
    import re
    flags = re.findall(r"[A-Za-z0-9_]{2,15}\{[^{}\n]{2,120}\}", r.stdout)
    report["flag_candidates"] = list(dict.fromkeys(flags))[:20]

    if mime.startswith("image/"):
        if tool_available("zbarimg"):
            qr = run_cmd(["zbarimg", "-q", str(src)], timeout=15)
            report["qr"] = qr.stdout.strip()
        if src.suffix.lower() == ".png" and tool_available("zsteg"):
            z = run_cmd(["zsteg", str(src)], timeout=30)
            report["zsteg_quick"] = "\n".join(z.stdout.splitlines()[:40])
    elif mime.startswith("audio/") and tool_available("ffmpeg"):
        spec = scans / f"{src.name}.spectro.png"
        run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(src), "-lavfi",
                 "showspectrumpic=s=1200x600", str(spec)], timeout=30)
        report["spectrogram"] = f"scans/{spec.name}" if spec.exists() else None

    # Dit explicitement si quelque chose d'exploitable est apparu -- sinon
    # évite de laisser l'utilisateur deviner tout seul parmi des pistes qui
    # ne mèneront nulle part (ex: strings sur un flux compressé n'est que
    # du bruit la plupart du temps, ce n'est pas une "piste" à creuser).
    has_lead = bool(report.get("flag_candidates")) or bool(report.get("qr")) \
        or len(report.get("binwalk_signatures", [])) > 1 \
        or bool((report.get("zsteg_quick") or "").strip())
    verdict = (
        "Piste trouvée -- regarde flag_candidates / qr / binwalk_signatures / zsteg_quick ci-dessous."
        if has_lead else
        "Rien d'évident ici : pas de flag en clair, pas de fichier imbriqué, pas de QR "
        "(et les lignes de strings_head ci-dessous sont probablement du bruit -- normal sur "
        "un flux compressé, ce n'est pas une piste à creuser). Essaie les actions ci-dessous "
        "selon le type de fichier. Si ça ne donne toujours rien, c'est sans doute une technique "
        "sur mesure (ex: calcul sur les valeurs des pixels) : ouvre Terminal ou solve.py "
        "(boutons en haut de page) pour écrire un script dessus."
    )
    return {"verdict": verdict, **report}


class CarveOffsetBody(BaseModel):
    subdir: str = "files"
    start: int
    end: int | None = None
    save_as: str | None = None


@router.post("/{ctf}/{cat}/{chall}/carve-offset")
def carve_offset(ctf: str, cat: str, chall: str, relpath: str, body: CarveOffsetBody):
    """Découpe des octets [start:end] dans un nouveau fichier -- pour le cas
    où `binwalk`/l'identification signale plusieurs signatures concaténées
    dans un même fichier (ex: deux PNG bout à bout) mais n'en extrait
    qu'une partie automatiquement."""
    try:
        src = core.resolve_in_challenge(ctf, cat, chall, body.subdir, relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    name = body.save_as or f"{src.stem}_carved_{body.start}-{body.end or 'end'}{src.suffix}"
    dest = core.challenge_dir(ctf, cat, chall) / "loot" / name
    n = stego_tools.carve_offset(src, dest, body.start, body.end)
    return {"saved": f"loot/{dest.name}", "bytes": n}


class DiffBody(BaseModel):
    a_subdir: str = "files"
    a_relpath: str
    b_subdir: str = "files"
    b_relpath: str
    save_as: str = "diff.png"


@router.post("/{ctf}/{cat}/{chall}/diff")
def diff(ctf: str, cat: str, chall: str, body: DiffBody):
    """Différence pixel à pixel entre deux images (même taille) -- le cas
    classique de deux visuels presque identiques où un message est caché
    dans une poignée de pixels. Compare depuis n'importe quel sous-dossier
    (files/scans/loot), utile juste après un binwalk-extract ou un
    carve-offset pour comparer directement l'original et ce qui vient
    d'être découpé."""
    try:
        a = core.resolve_in_challenge(ctf, cat, chall, body.a_subdir, body.a_relpath)
        b = core.resolve_in_challenge(ctf, cat, chall, body.b_subdir, body.b_relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not a.exists() or not b.exists():
        raise HTTPException(404, "fichier introuvable")
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    dest = loot / body.save_as
    result = stego_tools.diff_images(a, b, dest)
    if result is None:
        raise HTTPException(400, "images illisibles ou de tailles différentes")
    result["diff_file"] = f"loot/{result['diff_file']}"
    if result["zoom_file"]:
        result["zoom_file"] = f"loot/{result['zoom_file']}"
    return result


@router.post("/{ctf}/{cat}/{chall}/binwalk-extract")
def binwalk_extract(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    loot_root = core.challenge_dir(ctf, cat, chall) / "loot"
    out_dir = loot_root / f"{src.name}_extracted"
    out_dir.mkdir(parents=True, exist_ok=True)
    r = run_cmd(["binwalk", "-e", "-C", str(out_dir), str(src)], timeout=120)
    # chemins relatifs à loot/ (donc directement réutilisables comme relpath,
    # subdir="loot", par ex. pour /diff ou /carve-offset) -- exclut la copie
    # du fichier source que binwalk place elle-même dans le dossier.
    extracted = sorted(
        str(p.relative_to(loot_root)) for p in out_dir.rglob("*")
        if p.is_file() and p.name != src.name
    )
    return {"stdout": r.stdout, "stderr": r.stderr, "ok": r.ok, "extracted": extracted, "dir": str(out_dir)}


class SteghideBody(BaseModel):
    passphrase: str = ""


@router.post("/{ctf}/{cat}/{chall}/steghide-extract")
def steghide_extract(ctf: str, cat: str, chall: str, relpath: str, body: SteghideBody):
    src = _resolve(ctf, cat, chall, relpath)
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    loot.mkdir(exist_ok=True)
    r = run_cmd(["steghide", "extract", "-sf", str(src), "-p", body.passphrase,
                 "-xf", str(loot / f"{src.stem}_hidden"), "-f"], timeout=30)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr}


@router.post("/{ctf}/{cat}/{chall}/stegseek")
def stegseek(ctf: str, cat: str, chall: str, relpath: str, wordlist: str | None = None):
    src = _resolve(ctf, cat, chall, relpath)
    wl = wordlist or find_rockyou()
    if not wl:
        raise HTTPException(409, "aucune wordlist trouvée (rockyou.txt absent)")
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    loot.mkdir(exist_ok=True)
    r = run_cmd(["stegseek", str(src), wl, "-xf", str(loot / f"{src.stem}_stegseek")],
                timeout=180)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr, "wordlist": wl}


@router.post("/{ctf}/{cat}/{chall}/zsteg")
def zsteg(ctf: str, cat: str, chall: str, relpath: str, all_: bool = False):
    src = _resolve(ctf, cat, chall, relpath)
    cmd = ["zsteg"]
    if all_:
        cmd.append("-a")
    cmd.append(str(src))
    r = run_cmd(cmd, timeout=60)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr}


@router.post("/{ctf}/{cat}/{chall}/bitplanes")
def bitplanes(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    out_dir = core.challenge_dir(ctf, cat, chall) / "scans" / "bitplanes"
    try:
        files = stego_tools.generate_bitplanes(src, out_dir)
    except Exception as e:
        raise HTTPException(400, f"image illisible: {e}")
    return {"files": [f"scans/bitplanes/{f}" for f in files]}


@router.post("/{ctf}/{cat}/{chall}/channels")
def channels(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    out_dir = core.challenge_dir(ctf, cat, chall) / "scans" / "channels"
    try:
        files = stego_tools.split_channels(src, out_dir)
    except Exception as e:
        raise HTTPException(400, f"image illisible: {e}")
    return {"files": [f"scans/channels/{f}" for f in files]}


class ColorBody(BaseModel):
    brightness: float = 1.0
    contrast: float = 1.0
    invert: bool = False
    grayscale: bool = False
    channel: str | None = None
    save_as: str = "color_edit.png"


@router.post("/{ctf}/{cat}/{chall}/colors")
def colors(ctf: str, cat: str, chall: str, relpath: str, body: ColorBody):
    src = _resolve(ctf, cat, chall, relpath)
    dest = core.challenge_dir(ctf, cat, chall) / "loot" / body.save_as
    try:
        stego_tools.adjust_and_save(src, dest, body.brightness, body.contrast,
                                     body.invert, body.grayscale, body.channel)
    except Exception as e:
        raise HTTPException(400, f"image illisible: {e}")
    return {"saved": f"loot/{dest.name}"}


@router.post("/{ctf}/{cat}/{chall}/audio-channels")
def audio_channels(ctf: str, cat: str, chall: str, relpath: str):
    """Split stéréo + inversions + recombinaisons. Convertit d'abord en WAV
    PCM 16 bits via ffmpeg si besoin (mp3, flac, etc.)."""
    src = _resolve(ctf, cat, chall, relpath)
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)
    wav_src = src
    if src.suffix.lower() != ".wav":
        wav_src = scans / f"{src.stem}_pcm16.wav"
        r = run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(src), "-ac", "2",
                     "-sample_fmt", "s16", str(wav_src)], timeout=60)
        if not r.ok:
            raise HTTPException(400, f"conversion ffmpeg échouée: {r.stderr[:500]}")
    else:
        # s'assurer que c'est bien du PCM 16 bits stéréo
        r = run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(src), "-ac", "2",
                     "-sample_fmt", "s16", str(scans / f"{src.stem}_pcm16.wav")], timeout=60)
        if r.ok:
            wav_src = scans / f"{src.stem}_pcm16.wav"
    out_dir = scans / "audio_channels"
    files = stego_tools.wav_channel_tricks(wav_src, out_dir)
    if not files:
        raise HTTPException(400, "fichier non stéréo 16-bit ou illisible")
    return {"files": [f"scans/audio_channels/{f}" for f in files]}


@router.post("/{ctf}/{cat}/{chall}/spectrogram")
def spectrogram(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)
    dest = scans / f"{src.name}.spectro.png"
    r = run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(src), "-lavfi",
                 "showspectrumpic=s=1600x800:legend=1", str(dest)], timeout=60)
    if not r.ok or not dest.exists():
        raise HTTPException(400, f"échec ffmpeg: {r.stderr[:500]}")
    return {"file": f"scans/{dest.name}"}


@router.post("/{ctf}/{cat}/{chall}/lsb-quick")
def lsb_quick(ctf: str, cat: str, chall: str, relpath: str):
    src = _resolve(ctf, cat, chall, relpath)
    try:
        raw = stego_tools.lsb_extract_raw(src)
    except Exception as e:
        raise HTTPException(400, f"image illisible: {e}")
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:4000])
    return {"preview_ascii": printable, "hex_head": raw[:64].hex()}
