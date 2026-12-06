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


@router.post("/{ctf}/{cat}/{chall}/fix-png-dimensions")
def fix_png_dimensions(ctf: str, cat: str, chall: str, relpath: str):
    """Un clic = tout le principe (détection de l'écart hauteur déclarée vs
    données réelles, correction de l'IHDR + CRC, extraction de la zone
    révélée, OCR dessus pour lire un flag en clair directement) -- la
    technique classique de PNG à hauteur tronquée (corkami/Ange Albertini)
    popularisée dans beaucoup de challenges stego."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    if src.suffix.lower() != ".png":
        raise HTTPException(400, "cette technique concerne les PNG (en-tête IHDR) -- pas ce type de fichier")

    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    fixed_path = loot / f"{src.stem}_fixed.png"
    try:
        result = stego_tools.fix_png_dimensions(src, fixed_path)
    except ValueError as e:
        raise HTTPException(400, str(e))

    if not result["mismatch"]:
        return result

    import re
    crop_path = loot / f"{src.stem}_revealed.png"
    stego_tools.crop_bottom_strip(fixed_path, crop_path, result["revealed_rows"])
    result["fixed_png"] = f"loot/{fixed_path.name}"
    result["revealed_crop"] = f"loot/{crop_path.name}"

    ocr_text = ""
    flags: list[str] = []
    if tool_available("tesseract"):
        mask_path = loot / f"{src.stem}_revealed_mask.png"
        stego_tools.ocr_preprocess(crop_path, mask_path)
        # texte sur fond "pluie numérique" coloré : le masque vert isolé lit
        # souvent mieux qu'un OCR brut, mais on tente les deux et on garde
        # celui où un flag ressort, sinon celui qui a lu le plus de texte.
        attempts = []
        for p in (mask_path, crop_path):
            r = run_cmd(["tesseract", str(p), "stdout"], timeout=20)
            attempts.append(r.stdout.strip())
        for text in attempts:
            found = re.findall(r"[A-Za-z0-9_]{2,15}\{[^{}\n]{2,120}\}", text)
            if found:
                ocr_text, flags = text, found
                break
        if not flags:
            ocr_text = max(attempts, key=len)
        result["ocr_mask"] = f"loot/{mask_path.name}"
    result["ocr_text"] = ocr_text
    result["flag_candidates"] = list(dict.fromkeys(flags))

    if flags:
        result["verdict"] += f" OCR a lu un flag probable : {flags[0]}"
    else:
        result["verdict"] += (" L'OCR n'a rien reconnu comme un flag de façon fiable (fond "
                               "d'image chargé) -- regarde directement revealed_crop, l'image "
                               "contient très probablement le flag en clair.")
    return result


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


@router.post("/{ctf}/{cat}/{chall}/wav-lsb-extract")
def wav_lsb_extract(ctf: str, cat: str, chall: str, relpath: str):
    """Pendant audio du LSB rapide (image) : extrait le bit de poids faible
    de chaque échantillon PCM d'un WAV -- technique classique de stego
    audio, distincte du split de voies (audio-channels)."""
    src = _resolve(ctf, cat, chall, relpath)
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)
    wav_src = src
    if src.suffix.lower() != ".wav":
        wav_src = scans / f"{src.stem}_pcm16.wav"
        r = run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(src), "-sample_fmt", "s16", str(wav_src)], timeout=60)
        if not r.ok:
            raise HTTPException(400, f"conversion ffmpeg échouée: {r.stderr[:500]}")
    try:
        raw = stego_tools.wav_lsb_extract(wav_src)
    except Exception as e:
        raise HTTPException(400, f"wav illisible: {e}")
    import re
    flags = re.findall(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}", raw)
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:4000])
    verdict = (f"Flag trouvé : {flags[0].decode('latin1')}" if flags else
               "Pas de flag en clair dans les premiers bits LSB -- regarde preview_ascii/hex_head "
               "à l'œil (le message peut être encodé autrement que du texte brut : base64, image "
               "cachée, etc.), ou ce n'est simplement pas la bonne technique sur ce fichier.")
    return {"verdict": verdict, "flag_candidates": [f.decode("latin1") for f in flags],
            "preview_ascii": printable, "hex_head": raw[:64].hex()}


@router.post("/{ctf}/{cat}/{chall}/png-chunks")
def png_chunks(ctf: str, cat: str, chall: str, relpath: str):
    """Liste tous les chunks du PNG, y compris les chunks non standards
    (exiftool peut en passer à côté) -- décompresse zTXt/iTXt, et scanne
    chaque chunk texte/inconnu à la recherche d'un flag en clair."""
    src = _resolve(ctf, cat, chall, relpath)
    try:
        chunks = stego_tools.list_png_chunks(src)
    except ValueError as e:
        raise HTTPException(400, str(e))
    import re
    flags = []
    for c in chunks:
        if c.get("text"):
            flags += re.findall(r"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}", c["text"])
    flags = list(dict.fromkeys(flags))
    non_standard = [c["type"] for c in chunks if not c["standard"]]
    verdict = (f"Flag trouvé dans un chunk : {flags[0]}" if flags else
               (f"Chunk(s) non standard trouvé(s) : {', '.join(non_standard)} -- regarde leur "
                "champ 'text' ci-dessous." if non_standard else
                "Que des chunks PNG standards, rien d'anormal dans la structure elle-même -- "
                "essaie Réparer dimensions PNG ou les autres pistes image."))
    return {"verdict": verdict, "flag_candidates": flags, "chunks": chunks}


@router.post("/{ctf}/{cat}/{chall}/pdf-scan")
def pdf_scan(ctf: str, cat: str, chall: str, relpath: str):
    """Un clic = recon PDF complète : texte, métadonnées, images extraites,
    objets/flux décompressés à la recherche d'un flag caché, données
    ajoutées après %%EOF. Ne nécessite pas qpdf (parsing fait main)."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)
    report: dict = {}

    if tool_available("pdftotext"):
        r = run_cmd(["pdftotext", str(src), "-"], timeout=30)
        report["text"] = r.stdout[:5000]
    if tool_available("pdfinfo"):
        report["info"] = run_cmd(["pdfinfo", str(src)], timeout=15).stdout
    if tool_available("exiftool"):
        report["exif"] = run_cmd(["exiftool", str(src)], timeout=20).stdout
    if tool_available("pdfimages"):
        img_dir = core.challenge_dir(ctf, cat, chall) / "loot" / f"{src.stem}_images"
        img_dir.mkdir(parents=True, exist_ok=True)
        run_cmd(["pdfimages", "-all", str(src), str(img_dir / "img")], timeout=30)
        report["extracted_images"] = sorted(p.name for p in img_dir.glob("*") if p.is_file())

    try:
        scan = stego_tools.pdf_scan_objects(src)
    except Exception as e:
        raise HTTPException(400, f"PDF illisible : {e}")
    report.update(scan)

    import re
    text_flags = re.findall(r"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}", report.get("text") or "")
    all_flags = list(dict.fromkeys(text_flags + scan["flag_candidates"]))
    report["flag_candidates"] = all_flags
    verdict = (
        f"Flag trouvé : {all_flags[0]}" if all_flags else
        (f"{scan['trailing_after_eof']['bytes']} octets après le dernier %%EOF -- un fichier "
         "est probablement caché à la fin (binwalk-extract ou carve-offset dessus)."
         if scan.get("trailing_after_eof") else
         "Rien d'évident dans le texte/objets/flux/métadonnées -- regarde les images extraites "
         "une par une (souvent la vraie piste stego sur un PDF), ou essaie une technique sur mesure.")
    )
    return {"verdict": verdict, **report}


@router.post("/{ctf}/{cat}/{chall}/whitespace-decode")
def whitespace_decode(ctf: str, cat: str, chall: str, relpath: str):
    """Décode une stéganographie par espaces/tabulations en fin de ligne
    (technique "snow") dans un fichier texte."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    try:
        text = src.read_text(errors="replace")
    except Exception as e:
        raise HTTPException(400, f"fichier illisible : {e}")
    result = stego_tools.whitespace_decode(text)
    import re
    flags = re.findall(r"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}", result["decoded_text"])
    verdict = (
        f"Flag trouvé : {flags[0]}" if flags else
        (f"{result['lines_with_trailing_whitespace']} ligne(s) avec espaces/tabulations en fin "
         "de ligne, décodées mais rien de lisible -- ce n'est peut-être pas cette technique, ou "
         "la convention espace/tab est inversée." if result["lines_with_trailing_whitespace"] else
         "Aucune ligne n'a d'espace/tabulation en fin de ligne -- ce n'est pas une stégano par "
         "espaces blancs sur ce fichier.")
    )
    return {"verdict": verdict, "flag_candidates": flags, **result}


@router.post("/{ctf}/{cat}/{chall}/jpeg-sof-info")
def jpeg_sof_info(ctf: str, cat: str, chall: str, relpath: str):
    """Lit les dimensions déclarées dans le marqueur SOF du JPEG --
    équivalent JPEG du trafiquage d'IHDR PNG. Contrairement au PNG, la
    hauteur réelle ne peut pas être recalculée simplement (entropie
    Huffman/DCT, pas une taille décompressée fixe) : ce diagnostic sert à
    repérer l'anomalie (hauteur très petite pour une taille de fichier
    improbable) pour orienter vers un réencodage manuel de la hauteur."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    try:
        info = stego_tools.jpeg_find_sof_dimensions(src)
    except ValueError as e:
        raise HTTPException(400, str(e))
    expected_min_bytes = info["width"] * info["height"] * 3 // 20  # JPEG compresse beaucoup, seuil large
    suspicious = info["file_size"] > expected_min_bytes * 8
    verdict = (
        "Taille de fichier anormalement grande pour les dimensions déclarées -- la hauteur du "
        "marqueur SOF a probablement été réduite pour cacher le bas de l'image. Réencode la "
        "hauteur à la main dans un éditeur hex (offset sof_offset+5, 2 octets big-endian), ou "
        "recompresse avec une hauteur plus grande via ImageMagick/jpegtran."
        if suspicious else
        "Taille de fichier cohérente avec les dimensions déclarées -- probablement pas ce "
        "trafiquage sur ce fichier."
    )
    return {"verdict": verdict, "suspicious": suspicious, **info}
