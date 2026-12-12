from __future__ import annotations

import re
import tempfile
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import challenges_core as core
from .. import stego_lab, stego_tools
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
        (scans / f"{src.name}.exif.txt").write_text(r.stdout, encoding="utf-8")

    if tool_available("binwalk"):
        r = run_cmd(["binwalk", str(src)], timeout=30)
        report["binwalk"] = r.stdout
        (scans / f"{src.name}.binwalk.txt").write_text(r.stdout, encoding="utf-8")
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

    png_dim_fix = None
    boundary = None
    if mime.startswith("image/"):
        if tool_available("zbarimg"):
            qr = run_cmd(["zbarimg", "-q", str(src)], timeout=15)
            report["qr"] = qr.stdout.strip()
        if src.suffix.lower() == ".png" and tool_available("zsteg"):
            z = run_cmd(["zsteg", str(src)], timeout=30)
            report["zsteg_quick"] = "\n".join(z.stdout.splitlines()[:40])

        # Hauteur PNG trafiquée (corkami) : lancé tout de suite, pas besoin
        # de cliquer un bouton à part -- si un écart est trouvé, le PNG
        # réparé et la zone révélée sont déjà prêts dans loot/.
        if src.suffix.lower() == ".png":
            try:
                png_dim_fix = _fix_png_dimensions_full(ctf, cat, chall, src)
            except ValueError:
                png_dim_fix = None
            if png_dim_fix:
                report["png_dimension_fix"] = png_dim_fix
                if png_dim_fix.get("flag_candidates"):
                    report["flag_candidates"] = list(dict.fromkeys(
                        report["flag_candidates"] + png_dim_fix["flag_candidates"]))[:20]

        # Anomalie de dimensions JPEG (SOF) -- juste signalée, pas de
        # réparation automatique possible pour ce format (cf. docstring de
        # jpeg_find_sof_dimensions).
        if src.suffix.lower() in (".jpg", ".jpeg"):
            try:
                report["jpeg_sof"] = stego_tools.jpeg_find_sof_dimensions(src)
            except ValueError:
                pass

        # Données cachées avant/après la fin réelle du fichier -- PAS que les
        # signatures de formats connus de binwalk : même un simple flag en
        # texte brut collé après la fin ressort ici.
        if src.suffix.lower() in (".png", ".jpg", ".jpeg"):
            boundary = stego_tools.detect_hidden_boundary_data(src)
            if boundary.get("checked"):
                report["boundary_data"] = boundary
                if boundary.get("flag_candidates"):
                    report["flag_candidates"] = list(dict.fromkeys(
                        report["flag_candidates"] + boundary["flag_candidates"]))[:20]
                # entrée au même format que binwalk_signatures : réutilise le
                # même bouton "Découper depuis ici" déjà en place, sans rien
                # ajouter de neuf côté interface.
                if boundary.get("trailing_bytes"):
                    report.setdefault("binwalk_signatures", []).append({
                        "offset": boundary["real_end_offset"],
                        "offset_hex": hex(boundary["real_end_offset"]),
                        "description": f"données cachées après la fin du {boundary['format'].upper()} ({boundary['trailing_bytes']} octets)",
                    })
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
        or bool((report.get("zsteg_quick") or "").strip()) \
        or bool(png_dim_fix and png_dim_fix.get("mismatch")) \
        or bool(boundary and boundary.get("trailing_bytes"))

    extra_notes = []
    if png_dim_fix and png_dim_fix.get("mismatch"):
        extra_notes.append(
            f"Hauteur PNG trafiquée : l'image fait en réalité {png_dim_fix['actual']['height']} px de haut "
            f"au lieu des {png_dim_fix['declared']['height']} déclarés -- déjà réparée automatiquement "
            f"(png_dimension_fix.fixed_png / revealed_crop dans loot/)."
        )
    if boundary and boundary.get("trailing_bytes"):
        extra_notes.append(
            f"{boundary['trailing_bytes']} octet(s) cachés après la fin réelle du fichier -- ajoutés à "
            "binwalk_signatures ci-dessous, clique \"Découper depuis ici\" pour les extraire en un clic."
        )
    if boundary and boundary.get("leading_bytes"):
        extra_notes.append(
            f"{boundary['leading_bytes']} octet(s) cachés AVANT le début du fichier -- découpe de 0 à cet "
            "offset dans la carte \"Découper un fichier concaténé\" pour les récupérer."
        )

    if extra_notes:
        verdict = " ".join(extra_notes)
    elif has_lead:
        verdict = "Piste trouvée -- regarde flag_candidates / qr / binwalk_signatures / zsteg_quick ci-dessous."
    else:
        verdict = (
            "Rien d'évident ici : pas de flag en clair, pas de fichier imbriqué, pas de QR "
            "(et les lignes de strings_head ci-dessous sont probablement du bruit -- normal sur "
            "un flux compressé, ce n'est pas une piste à creuser). Essaie les actions ci-dessous "
            "selon le type de fichier. Si ça ne donne toujours rien, c'est sans doute une technique "
            "sur mesure (ex: calcul sur les valeurs des pixels) : ouvre Terminal ou solve.py "
            "(boutons en haut de page) pour écrire un script dessus."
        )
    return {"verdict": verdict, **report}


@router.post("/{ctf}/{cat}/{chall}/fix-png-dimensions")
def fix_png_dimensions_route(ctf: str, cat: str, chall: str, relpath: str):
    """Un clic = tout le principe (détection de l'écart hauteur déclarée vs
    données réelles, correction de l'IHDR + CRC, extraction de la zone
    révélée, OCR dessus pour lire un flag en clair directement) -- la
    technique classique de PNG à hauteur tronquée (corkami/Ange Albertini)
    popularisée dans beaucoup de challenges stego. Lancé aussi automatiquement
    par Identifier -- ce bouton sert surtout à le relancer après coup."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    if src.suffix.lower() != ".png":
        raise HTTPException(400, "cette technique concerne les PNG (en-tête IHDR) -- pas ce type de fichier")
    try:
        return _fix_png_dimensions_full(ctf, cat, chall, src)
    except ValueError as e:
        raise HTTPException(400, str(e))


def _fix_png_dimensions_full(ctf: str, cat: str, chall: str, src: Path) -> dict:
    """Détection + réparation + OCR complètes (partagé entre l'endpoint dédié
    et l'exécution automatique depuis Identifier)."""
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    fixed_path = loot / f"{src.stem}_fixed.png"
    result = stego_tools.fix_png_dimensions(src, fixed_path)

    if not result["mismatch"]:
        return result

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
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr,
            "error": r.error, "tool_missing": r.tool_missing}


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
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr,
            "error": r.error, "tool_missing": r.tool_missing}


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
        raise HTTPException(400, f"échec ffmpeg: {r.error or r.stderr[:500]}")
    return {"file": f"scans/{dest.name}"}


AUDIO_RESHAPE_MODES = {
    "speed": "vitesse façon bande -- change aussi la hauteur",
    "tempo": "vitesse seule -- hauteur conservée",
    "pitch": "hauteur seule -- vitesse conservée",
    "reverse": "lu à l'envers -- un message caché est parfois enregistré à rebours",
    "bpm": "cale le tempo sur un BPM cible (détecte le BPM d'origine tout seul)",
}


def _ensure_wav_pcm16(src: Path, scans: Path) -> Path:
    """soundstretch ne lit que du WAV -- convertit via ffmpeg si besoin,
    comme pour audio-channels/wav-lsb-extract."""
    if src.suffix.lower() == ".wav":
        return src
    wav_src = scans / f"{src.stem}_pcm16.wav"
    r = run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(src), "-sample_fmt", "s16", str(wav_src)], timeout=60)
    if not r.ok or not wav_src.exists():
        raise HTTPException(400, f"conversion ffmpeg échouée: {r.stderr[:500]}")
    return wav_src


@router.post("/{ctf}/{cat}/{chall}/audio-reshape")
def audio_reshape(ctf: str, cat: str, chall: str, relpath: str, mode: str, value: float = 0.0, subdir: str = "files"):
    """Ralentir/accélérer, changer la hauteur, caler sur un BPM cible, ou
    inverser le sens de lecture d'un son sans passer par Audacity --
    techniques courantes en CTF stego pour rendre intelligible un message
    caché par un changement de vitesse/hauteur, ou enregistré à l'envers.
    speed/tempo : facteur (0.5 = deux fois plus lent, 2 = deux fois plus
    vite) ; pitch : décalage en demi-tons (positif = plus aigu, négatif =
    plus grave) ; bpm : BPM cible, le BPM d'origine est détecté tout seul ;
    reverse : value ignorée. speed/tempo/pitch/bpm passent par SoundTouch
    (soundstretch), de meilleure qualité que sox pour ça -- reverse reste
    sur sox, qui n'a pas d'équivalent. subdir permet d'enchaîner les
    filtres (ex: appliquer "inverser" sur un résultat déjà produit dans
    scans/, pas seulement sur le fichier d'origine dans files/)."""
    if mode not in AUDIO_RESHAPE_MODES:
        raise HTTPException(400, f"mode invalide, utilise: {', '.join(AUDIO_RESHAPE_MODES)}")
    try:
        src = core.resolve_in_challenge(ctf, cat, chall, subdir, relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)

    if mode == "reverse":
        if not tool_available("sox"):
            raise HTTPException(400, "sox n'est pas installé -- lance scripts/setup.sh")
        dest = scans / f"{src.stem}.reversed.wav"
        r = run_cmd(["sox", "-G", str(src), str(dest), "reverse"], timeout=60)
        if not r.ok or not dest.exists():
            raise HTTPException(400, f"échec sox: {r.stderr[:500]}")
        return {"file": f"scans/{dest.name}", "mode": mode, "value": value}

    if not tool_available("soundstretch"):
        raise HTTPException(400, "soundstretch n'est pas installé (paquet soundtouch) -- lance scripts/setup.sh")
    wav_src = _ensure_wav_pcm16(src, scans)

    if mode == "bpm":
        if not (40 <= value <= 300):
            raise HTTPException(400, "BPM cible entre 40 et 300")
        args = [f"-bpm={value:g}"]
        tag = f"bpm{value:g}"
    elif mode == "pitch":
        if not (-48 <= value <= 48):
            raise HTTPException(400, "hauteur limitée à ±48 demi-tons")
        args = [f"-pitch={value:g}"]
        tag = f"pitch{value:+g}st"
    else:
        if not (0.1 <= value <= 4.0):
            raise HTTPException(400, "facteur de vitesse entre 0.1 et 4.0")
        percent = (value - 1) * 100
        # -speech : optimisé parole plutôt que musique -- le cas d'usage visé
        # ici est un message vocal déformé, pas un morceau ; nettement moins
        # de crachotements/coupures qu'avec un réglage générique.
        if mode == "tempo":
            args = [f"-tempo={percent:g}", "-speech"]
        else:
            args = [f"-rate={percent:g}"]
        tag = f"{mode}{value:g}x"

    dest = scans / f"{src.stem}.{tag}.wav"
    r = run_cmd(["soundstretch", str(wav_src), str(dest)] + args, timeout=60)
    if not r.ok or not dest.exists():
        raise HTTPException(400, f"échec soundstretch: {r.stderr[:500] or r.stdout[-500:]}")
    detected_bpm = None
    if mode == "bpm":
        # soundstretch écrit tout sur stderr, pas stdout.
        m = re.search(r"Detected BPM rate\s+([\d.]+)", r.stderr)
        if m:
            detected_bpm = float(m.group(1))
    return {"file": f"scans/{dest.name}", "mode": mode, "value": value, "detected_bpm": detected_bpm}


@router.post("/{ctf}/{cat}/{chall}/audio-bpm-detect")
def audio_bpm_detect(ctf: str, cat: str, chall: str, relpath: str):
    """Détecte le BPM d'un fichier audio sans rien modifier (soundstretch
    -bpm sans cible), pour afficher une valeur de départ avant de choisir
    un BPM cible."""
    if not tool_available("soundstretch"):
        raise HTTPException(400, "soundstretch n'est pas installé (paquet soundtouch) -- lance scripts/setup.sh")
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    scans = core.challenge_dir(ctf, cat, chall) / "scans"
    scans.mkdir(exist_ok=True)
    wav_src = _ensure_wav_pcm16(src, scans)
    with tempfile.TemporaryDirectory() as tmp:
        throwaway = Path(tmp) / "discard.wav"
        r = run_cmd(["soundstretch", str(wav_src), str(throwaway), "-bpm"], timeout=60)
    if not r.ok:
        raise HTTPException(400, f"échec soundstretch: {r.stderr[:500] or r.stdout[-500:]}")
    m = re.search(r"Detected BPM rate\s+([\d.]+)", r.stderr)
    if not m:
        return {"bpm": None, "verdict": "BPM non détectable (pas assez de rythme marqué dans ce fichier)."}
    bpm = float(m.group(1))
    return {"bpm": bpm, "verdict": f"BPM détecté : {bpm:g}"}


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
        text = src.read_text(encoding="utf-8", errors="replace")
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


@router.post("/{ctf}/{cat}/{chall}/analyze-image")
def analyze_image(ctf: str, cat: str, chall: str, relpath: str):
    """Toutes les vues façon Aperisolve/Stegsolve d'un coup (canaux,
    inversion, égalisation, palettes aléatoires, LSB, 32 plans de bits),
    en cache tant que le fichier ne change pas."""
    src = _resolve(ctf, cat, chall, relpath)
    out_root = core.challenge_dir(ctf, cat, chall) / "scans" / "analysis"
    try:
        m = stego_lab.analyze_image(src, out_root)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"image illisible : {e}") from None
    for g in m["groups"]:
        for v in g["views"]:
            v["path"] = "scans/analysis/" + v["file"]
    return m


class BitsBody(BaseModel):
    channels: str = "RGB"
    bits: list[int] = [0]
    scan: str = "row"
    bit_order: str = "msb"
    max_bytes: int = 262_144


@router.post("/{ctf}/{cat}/{chall}/extract-bits")
def extract_bits(ctf: str, cat: str, chall: str, relpath: str, body: BitsBody):
    """Extracteur de bits façon Stegsolve : canaux, bits, ordre de parcours
    et ordre des bits au choix ; aperçu + fichier dans loot/."""
    src = _resolve(ctf, cat, chall, relpath)
    bits = sorted({b for b in body.bits if 0 <= b <= 7}, reverse=True) or [0]
    try:
        data = stego_lab.extract_bits(src, body.channels, bits, body.scan, body.bit_order,
                                      max(1, min(body.max_bytes, 4_000_000)))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"extraction impossible : {e}") from None
    info = stego_lab.describe_bytes(data)
    name = f"bits_{Path(relpath).stem}_{body.channels}_b{''.join(map(str, bits))}_{body.scan}_{body.bit_order}.bin"
    dest = core.challenge_dir(ctf, cat, chall) / "loot" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return {**info, "saved": f"loot/{name}", "bits": bits}


# ── AngeCryption : fichier chiffré AES qui est aussi un autre format ───────
class AngeDecryptBody(BaseModel):
    relpath: str
    key: str
    iv: str | None = None
    mode: str = "cbc"
    save_as: str | None = None


@router.post("/{ctf}/{cat}/{chall}/angecryption-decrypt")
def angecryption_decrypt(ctf: str, cat: str, chall: str, body: AngeDecryptBody):
    """Déchiffre un fichier en AES-CBC/ECB et dit quel vrai format en sort
    (PNG, PDF, ZIP...). Pour résoudre un challenge AngeCryption."""
    try:
        from .. import angecryption as ange
    except ImportError:
        raise HTTPException(409, "pycryptodome non installé (scripts/setup.sh ou pip install pycryptodome).")
    src = _resolve(ctf, cat, chall, body.relpath)
    try:
        key = ange.parse_key(body.key)
        iv = ange.parse_iv(body.iv)
    except ValueError as e:
        raise HTTPException(400, str(e))
    res = ange.solve(src.read_bytes(), key, iv, body.mode)
    plain = res.pop("plaintext", None)
    if plain is not None and (res.get("type_detecte", "").startswith(("png", "jpg", "gif", "pdf", "zip", "bmp", "elf", "wav", "ogg", "class")) or res.get("flags") or body.save_as):
        loot = core.challenge_dir(ctf, cat, chall) / "loot"
        loot.mkdir(parents=True, exist_ok=True)
        out = loot / (body.save_as or f"{src.stem}_dechiffre")
        out.write_bytes(plain)
        res["fichier_sauve"] = f"loot/{out.name}"
    return res


class AngeCraftBody(BaseModel):
    relpath: str
    key: str
    target: str  # png/pdf/zip/jpg/gif/bmp/elf/... ou en-tête hex brut
    save_as: str | None = None


@router.post("/{ctf}/{cat}/{chall}/angecryption-craft")
def angecryption_craft(ctf: str, cat: str, chall: str, body: AngeCraftBody):
    """Calcule l'IV pour que le chiffré AES-CBC du fichier commence par
    l'en-tête du format cible, et sauve le fichier chiffré."""
    try:
        from .. import angecryption as ange
    except ImportError:
        raise HTTPException(409, "pycryptodome non installé (scripts/setup.sh ou pip install pycryptodome).")
    src = _resolve(ctf, cat, chall, body.relpath)
    try:
        key = ange.parse_key(body.key)
        res = ange.craft(src.read_bytes(), key, body.target)
    except ValueError as e:
        raise HTTPException(400, str(e))
    cipher = res.pop("ciphertext")
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    loot.mkdir(parents=True, exist_ok=True)
    ext = body.target if body.target in ange.MAGICS else "bin"
    out = loot / (body.save_as or f"{src.stem}_ange.{ext}")
    out.write_bytes(cipher)
    res["fichier_sauve"] = f"loot/{out.name}"
    return res


# ── Données collées après la fin + construction de polyglotte ─────────────
@router.post("/{ctf}/{cat}/{chall}/extract-appended")
def extract_appended_route(ctf: str, cat: str, chall: str, relpath: str, subdir: str = "files"):
    """Extrait et enregistre dans loot/ tout ce qui est collé APRÈS la fin
    logique du conteneur (après IEND d'un PNG, EOI d'un JPEG, trailer d'un
    GIF, %%EOF d'un PDF) -- le cas classique du ZIP/flag planqué en fin de
    fichier. Détecte le type et cherche un flag."""
    try:
        src = core.resolve_in_challenge(ctf, cat, chall, subdir, relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    res = stego_tools.extract_appended(src, loot)
    if res.get("saved"):
        res["saved"] = f"loot/{res['saved']}"
    return res


class PolyglotBody(BaseModel):
    carrier_relpath: str
    carrier_subdir: str = "files"
    payload_relpath: str
    payload_subdir: str = "files"
    save_as: str | None = None


@router.post("/{ctf}/{cat}/{chall}/polyglot-build")
def polyglot_build_route(ctf: str, cat: str, chall: str, body: PolyglotBody):
    """Fabrique un polyglotte en collant une charge juste après un porteur
    (ex: PNG + ZIP). Enregistre le résultat dans loot/."""
    try:
        carrier = core.resolve_in_challenge(ctf, cat, chall, body.carrier_subdir, body.carrier_relpath)
        payload = core.resolve_in_challenge(ctf, cat, chall, body.payload_subdir, body.payload_relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not carrier.exists() or not payload.exists():
        raise HTTPException(404, "fichier introuvable")
    name = body.save_as or f"{carrier.stem}_polyglot{carrier.suffix}"
    dest = core.challenge_dir(ctf, cat, chall) / "loot" / Path(name).name
    res = stego_tools.build_polyglot(carrier, payload, dest)
    res["saved"] = f"loot/{res['saved']}"
    return res


@router.post("/{ctf}/{cat}/{chall}/gif-frames")
def gif_frames_route(ctf: str, cat: str, chall: str, relpath: str):
    """Décompose un GIF animé en frames PNG dans loot/."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    loot = core.challenge_dir(ctf, cat, chall) / "loot"
    try:
        return stego_tools.gif_frames(src, loot)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"GIF illisible : {e}") from None
