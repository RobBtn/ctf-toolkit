"""Opérations stégo pures Python (Pillow / wave), sans dépendance externe.

Complète les outils CLI (binwalk, steghide, stegseek, zsteg, exiftool,
zbarimg, ffmpeg) pilotés depuis le router pour tout ce qui relève du
traitement d'image/son fin : plans de bits LSB, split de canaux, réglages
de couleur, split stéréo + inversion.
"""
from __future__ import annotations

import re
import struct
import wave
import zlib
from pathlib import Path

from PIL import Image, ImageChops, ImageEnhance, ImageOps

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}")

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_BYTES_PER_PIXEL = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}  # colortype -> octets/pixel (8 bits/canal)


def fix_png_dimensions(src: Path, out_path: Path) -> dict:
    """Technique classique (popularisée par Ange Albertini/corkami) : la
    hauteur (ou largeur) déclarée dans l'IHDR d'un PNG est volontairement
    plus petite que les données réellement présentes dans les IDAT, ce qui
    coupe l'image affichée avant la fin -- une zone (souvent le flag) reste
    invisible dans n'importe quelle visionneuse tant que l'en-tête n'est
    pas corrigé. Détecte l'écart en comparant la taille décompressée réelle
    des IDAT à la taille attendue pour les dimensions déclarées, corrige la
    hauteur dans l'IHDR, recalcule le CRC32 du chunk, et enregistre le PNG
    réparé. Entièrement automatique : à utiliser en premier sur tout PNG
    suspect avant de chercher plus loin."""
    data = bytearray(src.read_bytes())
    if data[:8] != _PNG_SIG:
        raise ValueError("pas un PNG valide (signature manquante)")

    pos = 8
    ihdr_offset = None
    idat = bytearray()
    while pos < len(data):
        if pos + 8 > len(data):
            break
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = bytes(data[pos + 4:pos + 8])
        cdata = data[pos + 8:pos + 8 + length]
        if ctype == b"IHDR":
            ihdr_offset = pos
        elif ctype == b"IDAT":
            idat += cdata
        pos += 8 + length + 4
        if ctype == b"IEND":
            break
    if ihdr_offset is None:
        raise ValueError("chunk IHDR introuvable")

    ihdr_data_start = ihdr_offset + 8
    width, height, bitdepth, colortype = struct.unpack(">IIBB", data[ihdr_data_start:ihdr_data_start + 10])
    bpp = _BYTES_PER_PIXEL.get(colortype)
    if bpp is None or bitdepth != 8:
        raise ValueError(f"bitdepth={bitdepth}/colortype={colortype} non géré (seul 8 bits/canal est supporté)")

    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as e:
        raise ValueError(f"décompression IDAT impossible : {e}") from e

    line_len = 1 + width * bpp  # +1 : octet de filtre PNG en tête de chaque ligne
    declared_total = line_len * height
    actual_height = len(raw) // line_len
    remainder = len(raw) % line_len

    if actual_height == height and remainder == 0:
        return {
            "mismatch": False,
            "declared": {"width": width, "height": height},
            "verdict": "La hauteur déclarée correspond aux données réelles -- pas ce genre de trafiquage ici.",
        }

    struct.pack_into(">I", data, ihdr_data_start + 4, actual_height)
    chunk_type_and_data = bytes(data[ihdr_offset + 4:ihdr_offset + 8 + 13])
    new_crc = zlib.crc32(chunk_type_and_data) & 0xFFFFFFFF
    crc_offset = ihdr_offset + 8 + 13
    struct.pack_into(">I", data, crc_offset, new_crc)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)

    revealed_rows = actual_height - height
    return {
        "mismatch": True,
        "declared": {"width": width, "height": height},
        "actual": {"width": width, "height": actual_height},
        "revealed_rows": revealed_rows,
        "remainder_bytes": remainder,
        "verdict": (f"Hauteur corrigée : {height} -> {actual_height} px ({revealed_rows} lignes "
                    f"étaient cachées). PNG réparé enregistré, zone révélée extraite à part."),
    }


def ocr_preprocess(src: Path, out_path: Path) -> None:
    """Isole les pixels verts vifs (texte superposé classique sur fond de
    "pluie numérique" façon Matrix, très courant pour cacher un flag dans
    une zone révélée) en noir sur blanc -- améliore nettement la lecture
    OCR par rapport à l'image couleur brute, même si un fond très chargé
    peut encore gêner la lecture automatique sur certains caractères."""
    img = Image.open(src).convert("RGB")
    w, h = img.size
    px = img.load()
    out = Image.new("L", (w, h), 255)
    out_px = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            if g > 110 and g - r > 25 and g - b > 25:
                out_px[x, y] = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.save(out_path)


def crop_bottom_strip(src: Path, out_path: Path, rows: int, margin: int = 15) -> tuple[int, int]:
    """Découpe les `rows` dernières lignes de l'image (+ une marge au-dessus
    pour le contexte), agrandie x3 -- pour repérer à l'oeil ou à l'OCR un
    texte qui vient d'être révélé par fix_png_dimensions sans avoir à
    charger l'image entière (souvent plusieurs mégapixels)."""
    img = Image.open(src)
    w, h = img.size
    top = max(0, h - rows - margin)
    crop = img.crop((0, top, w, h))
    crop = crop.resize((crop.width * 3, crop.height * 3), Image.LANCZOS)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    crop.save(out_path)
    return crop.size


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


def wav_lsb_extract(src: Path, max_bits: int = 200_000) -> bytes:
    """LSB audio : même principe que lsb_extract_raw sur une image, mais
    sur les échantillons PCM d'un WAV -- technique très courante en stego
    audio (message caché dans le bit de poids faible de chaque sample),
    distincte du split de voies (wav_channel_tricks). Nécessite un WAV PCM
    non compressé (8/16/24/32 bits)."""
    with wave.open(str(src), "rb") as w:
        sw = w.getsampwidth()
        nframes = w.getnframes()
        raw = w.readframes(nframes)
    if sw not in (1, 2, 3, 4):
        raise ValueError(f"largeur d'échantillon non gérée : {sw} octets")
    bits = []
    # le LSB d'un échantillon est son premier octet en little-endian (WAV),
    # quelle que soit sa largeur -- pas besoin de décoder la valeur entière
    for i in range(0, len(raw) - sw + 1, sw):
        bits.append(raw[i] & 1)
        if len(bits) >= max_bits:
            break
    b = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        b.append(byte)
    return bytes(b)


def list_png_chunks(src: Path) -> list[dict]:
    """Liste tous les chunks d'un PNG, y compris les chunks non standards ou
    privés (en-tête en minuscule) -- exiftool ne remonte que les métadonnées
    qu'il connaît (tEXt/iTXt usuels) et peut passer à côté d'un chunk
    personnalisé où un flag a été glissé tel quel. Décompresse zTXt/iTXt
    compressés, et tente un décodage texte de chaque chunk non-image pour
    repérer un flag en clair directement sans avoir à hexdump à la main."""
    data = src.read_bytes()
    if data[:8] != _PNG_SIG:
        raise ValueError("pas un PNG valide (signature manquante)")
    pos = 8
    chunks = []
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        cdata = data[pos + 8:pos + 8 + length]
        name = ctype.decode("latin1")
        is_standard = name in ("IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA",
                                "cHRM", "sRGB", "iCCP", "pHYs", "tIME", "tEXt",
                                "zTXt", "iTXt", "sBIT", "hIST", "sPLT")
        entry = {"type": name, "offset": pos, "length": length, "standard": is_standard}
        text = None
        try:
            if name == "tEXt":
                keyword, _, text_bytes = cdata.partition(b"\x00")
                text = f"{keyword.decode('latin1')}: {text_bytes.decode('latin1')}"
            elif name == "zTXt":
                keyword, _, rest = cdata.partition(b"\x00")
                text = f"{keyword.decode('latin1')}: {zlib.decompress(rest[1:]).decode('latin1', 'replace')}"
            elif name == "iTXt":
                keyword, _, rest = cdata.partition(b"\x00")
                text = f"{keyword.decode('latin1')}: {rest.decode('latin1', 'replace')}"
            elif not is_standard:
                # chunk inconnu -- tente un texte brut, sinon un hexdump court
                try:
                    text = cdata.decode("ascii")
                except UnicodeDecodeError:
                    text = cdata[:64].hex()
        except Exception:
            pass
        if text:
            entry["text"] = text[:500]
        chunks.append(entry)
        pos += 8 + length + 4
        if name == "IEND":
            break
    return chunks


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


def pdf_scan_objects(src: Path) -> dict:
    """Analyse PDF sans dépendance externe (pas de qpdf installé) : trouve
    tous les objets `N G obj ... endobj`, décompresse les flux /FlateDecode
    (c'est la grande majorité des flux PDF), et cherche un flag dans le
    texte brut et dans chaque flux décompressé -- un flag est parfois posé
    tel quel dans un objet jamais affiché par un lecteur PDF normal (objet
    orphelin, annotation invisible, flux non référencé). Repère aussi les
    données ajoutées après le dernier %%EOF, technique classique de PDF
    polyglotte (fichier caché après la fin officielle du PDF)."""
    data = src.read_bytes()
    flags: list[str] = []

    obj_re = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)endobj", re.S)
    stream_re = re.compile(rb"stream\r?\n(.*?)endstream", re.S)
    objects = []
    for m in obj_re.finditer(data):
        num, gen, body = m.group(1).decode(), m.group(2).decode(), m.group(3)
        entry = {"obj": f"{num} {gen}", "dict_preview": body[:300].decode("latin1", "replace")}
        flags += [f.decode("latin1") for f in FLAG_RE.findall(body)]
        sm = stream_re.search(body)
        if sm:
            raw = sm.group(1)
            if b"/FlateDecode" in body:
                try:
                    decoded = zlib.decompress(raw)
                    entry["stream_decoded_preview"] = decoded[:300].decode("latin1", "replace")
                    flags += [f.decode("latin1") for f in FLAG_RE.findall(decoded)]
                except zlib.error:
                    entry["stream_decode_error"] = True
            else:
                flags += [f.decode("latin1") for f in FLAG_RE.findall(raw)]
        objects.append(entry)

    # données après le dernier %%EOF -- un PDF valide s'arrête là, tout ce
    # qui suit est invisible pour un lecteur mais bien présent dans le fichier
    eof_positions = [m.start() for m in re.finditer(rb"%%EOF", data)]
    trailing_after_eof = None
    if eof_positions:
        last_eof_end = eof_positions[-1] + len(b"%%EOF")
        trailing = data[last_eof_end:].strip(b"\r\n")
        if trailing:
            trailing_after_eof = {"bytes": len(trailing), "preview": trailing[:300].decode("latin1", "replace")}
            flags += [f.decode("latin1") for f in FLAG_RE.findall(trailing)]

    return {
        "objects_count": len(objects),
        "objects": objects[:50],
        "trailing_after_eof": trailing_after_eof,
        "flag_candidates": list(dict.fromkeys(flags)),
    }


def whitespace_decode(text: str) -> dict:
    """Décode une stéganographie par espaces/tabulations en fin de ligne
    (technique "snow" classique sur fichier texte) : espace=0, tabulation=1,
    8 bits par ligne -> un octet. Ignore les lignes sans espace/tabulation
    de fin (texte normal)."""
    bits = []
    lines_used = 0
    for line in text.splitlines():
        trailing = re.search(r"[ \t]+$", line)
        if not trailing:
            continue
        ws = trailing.group(0)
        line_bits = [1 if c == "\t" else 0 for c in ws]
        if line_bits:
            bits.extend(line_bits)
            lines_used += 1
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    decoded = bytes(out)
    try:
        text_out = decoded.decode("utf-8")
    except UnicodeDecodeError:
        text_out = decoded.decode("latin1")
    return {"lines_with_trailing_whitespace": lines_used, "decoded_bytes": len(decoded), "decoded_text": text_out}


_JPEG_SOF_MARKERS = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def jpeg_find_sof_dimensions(src: Path) -> dict:
    """Lit le marqueur SOF (Start Of Frame) d'un JPEG pour en extraire la
    hauteur/largeur déclarées -- équivalent JPEG du trafiquage d'IHDR PNG :
    un décodeur JPEG s'arrête à la hauteur du SOF même si le flux entropique
    encode plus de lignes MCU que ça. Contrairement au PNG, on ne peut pas
    recalculer la hauteur réelle à partir d'une taille décompressée simple
    (l'entropie JPEG n'a pas une taille prévisible) -- ce outil sert donc
    surtout à repérer l'anomalie (hauteur very petite vs taille fichier
    improbable) pour orienter vers un réencodage avec une hauteur corrigée
    à la main (ex: via un éditeur hex ou `jpegtran`/ImageMagick)."""
    data = src.read_bytes()
    if data[:2] != b"\xff\xd8":
        raise ValueError("pas un JPEG valide (SOI manquant)")
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9):  # SOI/EOI, pas de longueur
            pos += 2
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # pas de segment de longueur
            pos += 2
            continue
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if marker in _JPEG_SOF_MARKERS:
            height, width = struct.unpack(">HH", data[pos + 5:pos + 9])
            precision = data[pos + 4]
            return {"width": width, "height": height, "precision": precision,
                    "file_size": len(data), "sof_offset": pos}
        pos += 2 + length
    raise ValueError("aucun marqueur SOF trouvé (JPEG corrompu ou non standard)")


_JPEG_RESTART_MARKERS = set(range(0xD0, 0xD8))


def jpeg_find_eoi_offset(data: bytes) -> int | None:
    """Trouve l'offset juste après le marqueur EOI réel (fin propre des
    données JPEG), en respectant le bourrage d'octets (0xFF 0x00) du flux
    entropique -- naïvement chercher b"\\xff\\xd9" se ferait piéger par une
    occurrence fortuite de ces deux octets dans des données collées après
    la fin, ou dans l'entropie elle-même sans ce traitement."""
    if data[:2] != b"\xff\xd8":
        return None
    pos = 2
    in_scan = False
    while pos < len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        if pos + 1 >= len(data):
            return None
        marker = data[pos + 1]
        if marker == 0x00:  # bourrage -- 0xFF littéral dans le flux entropique
            pos += 2
            continue
        if marker == 0xD9:
            return pos + 2
        if marker in _JPEG_RESTART_MARKERS:
            pos += 2
            continue
        if not in_scan:
            if marker == 0xDA:  # SOS -- bascule en flux entropique après son en-tête
                if pos + 4 > len(data):
                    return None
                length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
                pos += 2 + length
                in_scan = True
                continue
            if marker == 0xD8:
                pos += 2
                continue
            if pos + 4 > len(data):
                return None
            length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
            pos += 2 + length
            continue
        pos += 1  # dans le flux entropique : un 0xFF isolé (ni bourrage, ni RST, ni EOI) -- avance d'un octet
    return None


def detect_hidden_boundary_data(src: Path) -> dict:
    """Repère des données cachées AVANT le début ou APRÈS la fin réelle d'un
    PNG/JPEG -- technique très courante (coller un zip, une archive ou un
    message en clair après la fin du fichier) : invisible dans n'importe
    quelle visionneuse, qui s'arrête à la fin propre du format, mais
    présente tel quel sur le disque. Contrairement à binwalk (qui ne repère
    que des signatures de formats connus), ceci détecte la présence de
    N'IMPORTE QUELLES données collées, même un simple flag en texte brut."""
    data = src.read_bytes()
    suffix = src.suffix.lower()
    result: dict = {"checked": False}

    is_png = data[:8] == _PNG_SIG or suffix == ".png"
    is_jpeg = data[:2] == b"\xff\xd8" or suffix in (".jpg", ".jpeg")
    if not is_png and not is_jpeg:
        return result

    fmt = "png" if is_png else "jpeg"
    sig = _PNG_SIG if is_png else b"\xff\xd8"
    result["format"] = fmt

    if data[:len(sig)] != sig:
        idx = data.find(sig)
        result["checked"] = True
        result["leading_bytes"] = idx if idx > 0 else 0
        if idx > 0:
            result["verdict"] = (f"{idx} octet(s) de données avant la signature {fmt.upper()} -- "
                                 "le fichier est précédé d'autre chose (découpe de 0 à cet offset).")
        else:
            result["verdict"] = f"Signature {fmt.upper()} introuvable -- fichier non standard."
        return result

    result["checked"] = True
    result["leading_bytes"] = 0
    end = _png_end_offset(data) if is_png else jpeg_find_eoi_offset(data)
    if end is None:
        result["verdict"] = f"Fin de données introuvable ({'IEND' if is_png else 'EOI'} manquant) -- {fmt.upper()} tronqué ou non standard."
        return result

    trailing = len(data) - end
    result["real_end_offset"] = end
    result["file_size"] = len(data)
    result["trailing_bytes"] = trailing
    if trailing > 0:
        tail = data[end:end + 200]
        result["trailing_preview_hex"] = tail[:64].hex()
        try:
            result["trailing_preview_ascii"] = tail.decode("ascii")
        except UnicodeDecodeError:
            result["trailing_preview_ascii"] = None
        flags = [m.decode() for m in FLAG_RE.findall(tail)]
        if flags:
            result["flag_candidates"] = flags
        result["verdict"] = (f"{trailing} octet(s) cachés après la fin réelle du {fmt.upper()} "
                             f"(offset {end}) -- probablement un fichier ou un message concaténé.")
    else:
        result["verdict"] = f"Rien après la fin du {fmt.upper()} -- pas de données collées à la suite."
    return result


def _png_end_offset(data: bytes) -> int | None:
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        pos += 8 + length + 4
        if ctype == b"IEND":
            return pos
    return None


# ── Extraction des données collées après la fin logique d'un conteneur, et
#    construction d'un polyglotte (carrier + charge concaténés). Pur Python.
_MAGIC_EXT = [
    (b"PK\x03\x04", ".zip"), (b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"),
    (b"GIF87a", ".gif"), (b"GIF89a", ".gif"), (b"%PDF", ".pdf"), (b"\x1f\x8b", ".gz"),
    (b"7z\xbc\xaf\x27\x1c", ".7z"), (b"Rar!\x1a\x07", ".rar"), (b"BZh", ".bz2"),
    (b"ID3", ".mp3"), (b"OggS", ".ogg"), (b"RIFF", ".wav"), (b"\x7fELF", ".elf"),
    (b"MZ", ".exe"), (b"fLaC", ".flac"), (b"\x25\x21", ".ps"),
]


def _guess_ext(blob: bytes) -> str:
    for magic, ext in _MAGIC_EXT:
        if blob[:len(magic)] == magic:
            return ext
    sample = blob[:32]
    if sample and b"\x00" not in sample and all(9 <= b <= 126 or b in (10, 13) for b in sample):
        return ".txt"
    return ".bin"


def _container_end(data: bytes) -> int | None:
    """Offset juste après la fin logique du conteneur, ou None si inconnu."""
    if data[:8] == _PNG_SIG:
        return _png_end_offset(data)
    if data[:2] == b"\xff\xd8":
        return jpeg_find_eoi_offset(data)
    if data[:6] in (b"GIF87a", b"GIF89a"):
        i = data.rfind(b"\x3b")
        return i + 1 if i >= 0 else None
    if data[:4] == b"%PDF":
        i = data.rfind(b"%%EOF")
        return i + 5 if i >= 0 else None
    return None


def extract_appended(src: Path, dest_dir: Path) -> dict:
    """Trouve la fin logique (IEND / EOI / trailer GIF / %%EOF), et enregistre
    tout ce qui suit dans loot/, avec détection du type et recherche de flag."""
    data = src.read_bytes()
    end = _container_end(data)
    if end is None:
        return {"ok": False, "verdict": "Format non géré ou fin introuvable (PNG, JPEG, GIF, PDF seulement)."}
    trailing = data[end:].lstrip(b"\r\n")
    if not trailing:
        return {"ok": True, "trailing_bytes": 0, "real_end_offset": end,
                "verdict": f"Rien après la fin (offset {end}) -- pas de données collées."}
    ext = _guess_ext(trailing)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{src.stem}_appended{ext}"
    dest.write_bytes(trailing)
    flags = [m.decode("latin1") for m in FLAG_RE.findall(trailing)]
    verdict = (f"Flag dans les données collées : {flags[0]}" if flags
               else f"{len(trailing)} octet(s) après la fin (type {ext}), enregistrés -- ouvre-les avec Forensics/Reverse.")
    return {"ok": True, "real_end_offset": end, "trailing_bytes": len(trailing),
            "detected_ext": ext, "saved": dest.name, "flags": flags, "verdict": verdict}


def build_polyglot(carrier: Path, payload: Path, dest: Path) -> dict:
    """Colle la charge juste après le porteur : la plupart des lecteurs
    d'images ignorent les octets en trop, tandis qu'un lecteur ZIP lit depuis
    la fin -- d'où le polyglotte PNG+ZIP classique. Pendant « fabriquer »
    d'AngeCryption, mais par simple concaténation (pas de chiffrement)."""
    cb = carrier.read_bytes()
    pb = payload.read_bytes()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(cb + pb)
    end = _container_end(cb)
    return {"saved": dest.name, "carrier_bytes": len(cb), "payload_bytes": len(pb),
            "total": len(cb) + len(pb),
            "note": ("Le porteur garde une fin logique nette ; la charge est lisible depuis la fin "
                     "(ex: ouvrir en .zip)." if end is not None
                     else "Porteur sans fin logique reconnue -- le polyglotte peut ne pas s'ouvrir des deux côtés.")}


def gif_frames(src: Path, dest_dir: Path, max_frames: int = 400) -> dict:
    """Décompose un GIF animé en images PNG dans loot/ -- le cas classique
    d'un message réparti image par image, trop rapide à l'œil. Signale aussi
    les durées par frame (une frame très longue cache souvent l'indice)."""
    img = Image.open(src)
    n = getattr(img, "n_frames", 1)
    dest_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    durations = []
    for i in range(min(n, max_frames)):
        img.seek(i)
        durations.append(img.info.get("duration", 0))
        out = dest_dir / f"{src.stem}_frame{i:03d}.png"
        img.convert("RGBA").save(out)
        saved.append(out.name)
    slow = max(range(len(durations)), key=lambda i: durations[i]) if durations else None
    verdict = f"{len(saved)} frame(s) extraite(s) dans loot/."
    if slow is not None and durations[slow] and durations[slow] >= 2 * (sum(durations) / len(durations) + 1):
        verdict += f" La frame {slow} dure bien plus longtemps ({durations[slow]} ms) -- regarde-la en premier."
    return {"frames": len(saved), "total_in_gif": n, "saved_dir": "loot/", "fichiers": saved[:30],
            "durees_ms": durations, "verdict": verdict}
