"""Opérations stégo pures Python (Pillow / wave), sans dépendance externe.

Complète les outils CLI (binwalk, steghide, stegseek, zsteg, exiftool,
zbarimg, ffmpeg) pilotés depuis le router pour tout ce qui relève du
traitement d'image/son fin : plans de bits LSB, split de canaux, réglages
de couleur, split stéréo + inversion.
"""
from __future__ import annotations

import wave
from pathlib import Path

from PIL import Image, ImageChops, ImageEnhance, ImageOps


def generate_bitplanes(src: Path, out_dir: Path) -> list[str]:
    """Pour chaque canal (R,G,B[,A]) et chaque bit (0=LSB..7=MSB), génère une
    image noir/blanc du plan de bit correspondant. C'est l'outil n°1 pour
    repérer un message caché en LSB à l'œil (les plans de poids faible
    d'une image "normale" ont l'air de bruit ; un plan qui dessine une
    forme/texte nette trahit une stégano LSB)."""
    img = Image.open(src)
    mode = img.mode
    if mode not in ("RGB", "RGBA", "L"):
        img = img.convert("RGBA")
        mode = img.mode
    out_dir.mkdir(parents=True, exist_ok=True)
    channels = img.split()
    names = {"RGB": "RGB", "RGBA": "RGBA", "L": "L"}.get(mode, mode)
    saved = []
    for ci, cname in enumerate(names):
        chan = channels[ci]
        for bit in range(8):
            plane = chan.point(lambda p, b=bit: 255 if (p >> b) & 1 else 0)
            fname = f"{src.stem}_{cname}_bit{bit}.png"
            plane.save(out_dir / fname)
            saved.append(fname)
    return saved


def split_channels(src: Path, out_dir: Path) -> list[str]:
    """Isole chaque canal en niveaux de gris + sa version inversée."""
    img = Image.open(src).convert("RGBA")
    out_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    for cname, chan in zip("RGBA", img.split()):
        fname = f"{src.stem}_{cname}.png"
        chan.save(out_dir / fname)
        saved.append(fname)
        inv_name = f"{src.stem}_{cname}_inv.png"
        ImageOps.invert(chan.convert("L")).save(out_dir / inv_name)
        saved.append(inv_name)
    return saved


def adjust_and_save(src: Path, dest: Path, brightness: float = 1.0,
                     contrast: float = 1.0, invert: bool = False,
                     grayscale: bool = False, channel: str | None = None,
                     ) -> None:
    """Applique des réglages simples et sauvegarde (pour la palette couleurs
    de l'onglet Stego). channel: None | 'R' | 'G' | 'B' | 'A' pour isoler
    un canal avant les réglages."""
    img = Image.open(src).convert("RGBA")
    if channel:
        idx = {"R": 0, "G": 1, "B": 2, "A": 3}.get(channel.upper())
        if idx is not None:
            chan = img.split()[idx]
            img = Image.merge("RGBA", [chan, chan, chan, Image.new("L", img.size, 255)])
    if grayscale:
        img = img.convert("L").convert("RGBA")
    if brightness != 1.0:
        img = ImageEnhance.Brightness(img.convert("RGB")).enhance(brightness).convert("RGBA")
    if contrast != 1.0:
        img = ImageEnhance.Contrast(img.convert("RGB")).enhance(contrast).convert("RGBA")
    if invert:
        rgb = img.convert("RGB")
        img = ImageOps.invert(rgb).convert("RGBA")
    dest.parent.mkdir(parents=True, exist_ok=True)
    img.convert("RGB").save(dest)


def diff_images(a: Path, b: Path, dest: Path) -> dict | None:
    """Différence pixel à pixel entre deux images de même taille -- le cas
    classique de deux visuels presque identiques où seule une poignée de
    pixels cache un message (texte, QR...). Amplifie fortement (tout pixel
    qui diffère devient blanc pur sur fond noir, quelle que soit l'ampleur
    de la différence -- un delta de 1/255 sur un seul canal serait invisible
    avec un simple ×contraste) et recadre automatiquement sur la zone qui
    diffère pour ne pas avoir à la chercher à l'œil dans toute l'image."""
    try:
        ia, ib = Image.open(a).convert("RGB"), Image.open(b).convert("RGB")
        if ia.size != ib.size:
            return None
        diff = ImageChops.difference(ia, ib)
        bbox = diff.getbbox()
        # max des 3 canaux (pas .convert("L"), qui pondère par luma et peut
        # arrondir à 0 un écart de 1 sur un seul canal -- exactement le cas
        # d'un message caché par +1 sur le rouge seul, invisible sinon)
        r, g, b = diff.split()
        max_channel = ImageChops.lighter(ImageChops.lighter(r, g), b)
        mask = max_channel.point(lambda p: 255 if p > 0 else 0)
        highlighted = Image.merge("RGB", (mask, mask, mask))
        dest.parent.mkdir(parents=True, exist_ok=True)
        highlighted.save(dest)
        crop_path = None
        if bbox:
            pad = 10
            x0, y0, x1, y1 = bbox
            crop_box = (max(0, x0 - pad), max(0, y0 - pad),
                        min(ia.width, x1 + pad), min(ia.height, y1 + pad))
            crop = highlighted.crop(crop_box)
            scale = max(1, min(6, 1200 // max(1, crop.width)))
            if scale > 1:
                crop = crop.resize((crop.width * scale, crop.height * scale), Image.NEAREST)
            crop_path = dest.with_name(dest.stem + "_zoom" + dest.suffix)
            crop.save(crop_path)
        return {
            "identical": bbox is None,
            "bbox": list(bbox) if bbox else None,
            "diff_file": dest.name,
            "zoom_file": crop_path.name if crop_path else None,
        }
    except Exception:
        return None


def carve_offset(src: Path, dest: Path, start: int, end: int | None) -> int:
    """Découpe des octets [start:end] (end=None -> jusqu'à la fin) dans un
    nouveau fichier -- pour le cas classique où `binwalk` repère plusieurs
    signatures concaténées dans un même fichier mais n'en extrait qu'une
    partie. Renvoie le nombre d'octets écrits."""
    data = src.read_bytes()
    chunk = data[start:end]
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(chunk)
    return len(chunk)


def wav_channel_tricks(src: Path, out_dir: Path) -> list[str]:
    """Pour un WAV stéréo : extrait L, R, L inversé, R inversé, et les
    recombinaisons (L+Rinv, R+Linv, (L-R), (R-L)) — technique classique pour
    révéler un message caché dans une seule voie ou en opposition de phase.
    Nécessite un WAV PCM non compressé (convertir avec ffmpeg sinon, géré
    par le router)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    with wave.open(str(src), "rb") as w:
        nch = w.getnchannels()
        sw = w.getsampwidth()
        fr = w.getframerate()
        nframes = w.getnframes()
        raw = w.readframes(nframes)
    if nch != 2 or sw != 2:
        return []  # seul le cas stéréo 16-bit est géré ici (le plus courant)

    import array
    data = array.array("h")
    data.frombytes(raw)
    left = data[0::2]
    right = data[1::2]

    def write_mono(samples, name):
        with wave.open(str(out_dir / name), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(sw)
            w.setframerate(fr)
            w.writeframes(array.array("h", samples).tobytes())
        saved.append(name)

    def clamp(v):
        return max(-32768, min(32767, v))

    write_mono(left, f"{src.stem}_L.wav")
    write_mono(right, f"{src.stem}_R.wav")
    write_mono([clamp(-s) for s in left], f"{src.stem}_Linv.wav")
    write_mono([clamp(-s) for s in right], f"{src.stem}_Rinv.wav")
    write_mono([clamp(a - b) for a, b in zip(left, right)], f"{src.stem}_L-R.wav")
    write_mono([clamp(b - a) for a, b in zip(left, right)], f"{src.stem}_R-L.wav")
    write_mono([clamp(a + b) // 1 for a, b in zip(left, right)], f"{src.stem}_L+R.wav")
    return saved


def lsb_extract_raw(src: Path, max_bits: int = 200_000) -> bytes:
    """Extraction naïve des LSB (canal par canal, ordre RGB) en octets bruts
    — utile pour un essai rapide avant d'utiliser zsteg/stegsolve."""
    img = Image.open(src).convert("RGB")
    bits = []
    for px in img.getdata():
        for c in px:
            bits.append(c & 1)
            if len(bits) >= max_bits:
                break
        if len(bits) >= max_bits:
            break
    b = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        b.append(byte)
    return bytes(b)
