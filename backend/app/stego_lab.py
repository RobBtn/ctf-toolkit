"""Atelier image façon Aperisolve / Stegsolve, en Pillow pur.

- analyze_image : toutes les vues utiles d'un coup (canaux, inversion,
  égalisation, palettes aléatoires, LSB combinés, 32 plans de bits),
  mises en cache dans scans/analysis/ tant que le fichier ne change pas.
- extract_bits : l'extracteur de données de Stegsolve (« Data Extract ») :
  choisir les canaux, les bits, l'ordre de parcours et l'ordre des bits,
  et récupérer les octets cachés (aperçu texte/hex + fichier dans loot/).
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from pathlib import Path

from PIL import Image, ImageOps

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,12}\{[ -~]{3,100}?\}")

MAGICS = [
    (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"PK\x03\x04", "ZIP"),
    (b"%PDF", "PDF"), (b"BM", "BMP"), (b"Rar!", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"RIFF", "RIFF (WAV/AVI)"), (b"\x7fELF", "ELF"),
    (b"ID3", "MP3"), (b"OggS", "OGG"), (b"fLaC", "FLAC"),
]


def _file_key(src: Path) -> str:
    st = src.stat()
    return hashlib.sha1(f"{src.name}:{st.st_size}:{st.st_mtime_ns}".encode()).hexdigest()[:10]


def _save(img: Image.Image, out: Path) -> None:
    img.save(out, compress_level=1)


def _random_map(img: Image.Image, seed: int) -> Image.Image:
    """Palette aléatoire (Stegsolve « Random colour map ») : chaque valeur
    0-255 reçoit une couleur au hasard -> deux valeurs voisines (invisibles
    à l'œil) deviennent deux couleurs franchement différentes."""
    rnd = random.Random(seed)
    lut = []
    for _ in range(3):
        lut += [rnd.randrange(256) for _ in range(256)]
    return img.convert("RGB").point(lut)


def analyze_image(src: Path, out_root: Path) -> dict:
    """Génère toutes les vues (ou relit le cache) et renvoie le manifeste :
    {"key", "width", "height", "mode", "groups": [{"title", "views": [{"name", "file"}]}]}"""
    key = _file_key(src)
    out_dir = out_root / f"{src.stem}-{key}"
    manifest_path = out_dir / "manifest.json"
    if manifest_path.exists():
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            m["cached"] = True
            return m
        except (OSError, ValueError):
            pass
    out_dir.mkdir(parents=True, exist_ok=True)

    img = Image.open(src)
    img.load()
    if getattr(img, "n_frames", 1) > 1:
        img.seek(0)
    orig_mode = img.mode
    has_alpha = img.mode in ("RGBA", "LA", "PA") or (img.mode == "P" and "transparency" in img.info)
    rgba = img.convert("RGBA")
    r, g, b, a = rgba.split()
    rel = lambda name: f"{out_dir.name}/{name}"  # noqa: E731
    groups: list[dict] = []

    def add(group: dict, name: str, fname: str, im: Image.Image):
        _save(im, out_dir / fname)
        group["views"].append({"name": name, "file": rel(fname)})

    base = {"title": "Vues", "views": []}
    add(base, "Original", "original.png", rgba)
    add(base, "Inversé", "inverse.png", ImageOps.invert(rgba.convert("RGB")))
    add(base, "Égalisé (contraste max)", "equalize.png", ImageOps.equalize(rgba.convert("RGB")))
    add(base, "Niveaux de gris", "gray.png", rgba.convert("L"))
    for i in (1, 2, 3):
        add(base, f"Palette aléatoire {i}", f"random{i}.png", _random_map(rgba, 1337 * i))
    lsb = Image.merge("RGB", [c.point(lambda p: 255 if p & 1 else 0) for c in (r, g, b)])
    add(base, "LSB R+G+B (couleur)", "lsb_rgb.png", lsb)
    low2 = Image.merge("RGB", [c.point(lambda p: (p & 3) * 85) for c in (r, g, b)])
    add(base, "2 bits faibles ×85", "low2.png", low2)
    xr = Image.new("L", rgba.size)
    xr.putdata([((pr ^ pb) & 1) * 255 for pr, pb in zip(r.getdata(), b.getdata())])
    add(base, "XOR LSB R⊕B", "xor_rb.png", xr)
    groups.append(base)

    chans = {"title": "Canaux", "views": []}
    for cname, ch in (("Rouge", r), ("Vert", g), ("Bleu", b)) + ((("Alpha", a),) if has_alpha else ()):
        add(chans, f"{cname} seul", f"chan_{cname[0]}.png", ch)
        add(chans, f"{cname} inversé", f"chan_{cname[0]}_inv.png", ImageOps.invert(ch))
        add(chans, f"{cname} égalisé", f"chan_{cname[0]}_eq.png", ImageOps.equalize(ch))
    groups.append(chans)

    for cname, letter, ch in (("Rouge", "R", r), ("Vert", "G", g), ("Bleu", "B", b)) + ((("Alpha", "A", a),) if has_alpha else ()):
        grp = {"title": f"Plans de bits — {cname}", "views": []}
        for bit in range(8):
            plane = ch.point(lambda p, bb=bit: 255 if (p >> bb) & 1 else 0)
            add(grp, f"{letter} bit {bit}{' (LSB)' if bit == 0 else ' (MSB)' if bit == 7 else ''}", f"plane_{letter}{bit}.png", plane)
        groups.append(grp)

    manifest = {"key": key, "width": rgba.width, "height": rgba.height, "mode": orig_mode,
                "alpha": has_alpha, "groups": groups, "cached": False}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def extract_bits(src: Path, channels: str = "RGB", bits: list[int] | None = None,
                 scan: str = "row", bit_order: str = "msb", max_bytes: int = 262_144) -> bytes:
    """Lit les bits demandés de chaque pixel et les regroupe en octets.
    channels : ordre des canaux lus dans chaque pixel (ex: "RGB", "BGR", "R").
    bits     : bits lus dans chaque canal, du premier au dernier (ex: [0], [1, 0]).
    scan     : "row" (ligne par ligne) ou "col" (colonne par colonne).
    bit_order: "msb" = le premier bit lu est le bit de poids fort de l'octet."""
    bits = bits or [0]
    img = Image.open(src).convert("RGBA")
    idx = ["RGBA".index(c) for c in channels.upper() if c in "RGBA"]
    if not idx:
        raise ValueError("aucun canal choisi")
    w, h = img.size
    px = img.load()
    coords = ((x, y) for y in range(h) for x in range(w)) if scan == "row" else ((x, y) for x in range(w) for y in range(h))
    out = bytearray()
    acc = n = 0
    msb = bit_order != "lsb"
    for x, y in coords:
        p = px[x, y]
        for ci in idx:
            v = p[ci]
            for b in bits:
                bit = (v >> b) & 1
                if msb:
                    acc = (acc << 1) | bit
                else:
                    acc |= bit << n
                n += 1
                if n == 8:
                    out.append(acc)
                    if len(out) >= max_bytes:
                        return bytes(out)
                    acc = n = 0
    return bytes(out)


def describe_bytes(data: bytes) -> dict:
    """Aperçu utile d'octets extraits : type reconnu, flag, texte, hex."""
    kind = next((name for magic, name in MAGICS if data.startswith(magic)), None)
    printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in data[:4096])
    ratio = printable / max(1, min(len(data), 4096))
    flag = FLAG_RE.search(data[:2_000_000])
    # texte jusqu'au premier long bloc non imprimable (souvent la fin du message)
    m = re.match(rb"[\t\n\r -~]*", data)
    head_text = m.group(0)[:2000].decode("latin1") if m else ""
    return {
        "length": len(data), "type": kind, "printable_ratio": round(ratio, 2),
        "flag": flag.group(0).decode("latin1") if flag else None,
        "text_head": head_text,
        "hex_head": data[:256].hex(" "),
    }
