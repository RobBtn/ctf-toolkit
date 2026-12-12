"""AngeCryption : technique d'Ange Albertini où un fichier chiffré en AES est
*aussi* un fichier valide d'un autre type. On s'en sert dans deux sens en CTF :

- DÉCHIFFRER (résoudre) : on reçoit un fichier chiffré + une clé (parfois un
  IV). On déchiffre en AES-CBC ou ECB et on regarde quel vrai fichier sort
  (PNG, PDF, ZIP...). `solve()`.
- FABRIQUER : on a un fichier d'entrée valide et on veut que son chiffré
  commence par l'en-tête d'un autre format. On calcule l'IV qui force ça.
  `craft()`. Principe en CBC : C0 = E(P0 ^ IV) ; pour que C0 = cible0, il
  suffit de poser IV = D(cible0) ^ P0.

Nécessite pycryptodome (Crypto). Importé paresseusement par le routeur."""
from __future__ import annotations

from Crypto.Cipher import AES

# en-têtes (magic bytes) des formats visés le plus souvent en AngeCryption
MAGICS: dict[str, bytes] = {
    "png": bytes.fromhex("89504E470D0A1A0A"),
    "jpg": bytes.fromhex("FFD8FFE000104A4649"),
    "gif": b"GIF89a",
    "pdf": b"%PDF-1.5\n",
    "zip": bytes.fromhex("504B0304"),
    "bmp": b"BM",
    "elf": bytes.fromhex("7F454C46"),
    "wav": b"RIFF",
    "ogg": b"OggS",
    "class": bytes.fromhex("CAFEBABE"),
}


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def parse_key(value: str) -> bytes:
    """Clé AES depuis du texte : hex (32/48/64 car.) ou UTF-8 (16/24/32 oct.)."""
    v = value.strip()
    hexish = all(c in "0123456789abcdefABCDEF" for c in v) and len(v) % 2 == 0
    if hexish and len(v) in (32, 48, 64):
        return bytes.fromhex(v)
    raw = v.encode("utf-8")
    if len(raw) in (16, 24, 32):
        return raw
    raise ValueError(
        f"Clé AES invalide : il faut 16/24/32 octets. Reçu {len(raw)} octets "
        f"(ou de l'hex de 32/48/64 caractères)."
    )


def parse_iv(value: str | None) -> bytes:
    """IV 16 octets : hex (32 car.), UTF-8 (16 oct.), ou zéro si vide."""
    if not value or not value.strip():
        return b"\x00" * 16
    v = value.strip()
    hexish = all(c in "0123456789abcdefABCDEF" for c in v) and len(v) % 2 == 0
    if hexish and len(v) == 32:
        return bytes.fromhex(v)
    raw = v.encode("utf-8")
    if len(raw) == 16:
        return raw
    raise ValueError(f"IV invalide : 16 octets (ou 32 car. hex). Reçu {len(raw)}.")


def detect_type(data: bytes) -> str | None:
    for name, magic in MAGICS.items():
        if data.startswith(magic[:4]) or data.startswith(magic):
            return name
    return None


def solve(data: bytes, key: bytes, iv: bytes, mode: str = "cbc") -> dict:
    """Déchiffre `data` (tronqué au multiple de 16) et décrit ce qui sort."""
    usable = data[: len(data) - (len(data) % 16)]
    if not usable:
        return {"erreur": "Fichier trop court (moins d'un bloc AES de 16 octets)."}
    if mode == "ecb":
        plain = AES.new(key, AES.MODE_ECB).decrypt(usable)
    else:
        plain = AES.new(key, AES.MODE_CBC, iv).decrypt(usable)
    typ = detect_type(plain)
    import re
    flags = re.findall(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}", plain)
    return {
        "mode": mode,
        "type_detecte": typ or "inconnu (en-tête non reconnu)",
        "apercu_hex": plain[:32].hex(" "),
        "flags": [f.decode("latin1") for f in flags],
        "plaintext": plain,  # retiré avant JSON par le routeur, sert à sauver
    }


def craft(input_data: bytes, key: bytes, target: str) -> dict:
    """Calcule l'IV pour que le chiffré AES-CBC de `input_data` commence par
    l'en-tête de `target` (nom connu ou hex brut), et renvoie le chiffré."""
    if target in MAGICS:
        tmagic = MAGICS[target]
    else:
        th = target.strip()
        if not (all(c in "0123456789abcdefABCDEF" for c in th) and len(th) % 2 == 0):
            raise ValueError("Cible inconnue : donne un nom (png, pdf, zip...) ou de l'hex.")
        tmagic = bytes.fromhex(th)
    t0 = (tmagic + b"\x00" * 16)[:16]
    p0 = (input_data + b"\x00" * 16)[:16]
    # IV = D_K(cible0) XOR P0  ->  C0 = E_K(P0 XOR IV) = cible0
    iv = _xor(AES.new(key, AES.MODE_ECB).decrypt(t0), p0)
    padded = input_data + (b"\x00" * ((-len(input_data)) % 16))
    cipher = AES.new(key, AES.MODE_CBC, iv).encrypt(padded)
    return {
        "iv_hex": iv.hex(),
        "cle_hex": key.hex(),
        "cible": target,
        "debut_chiffre_hex": cipher[:16].hex(" "),
        "commence_bien_par_la_cible": cipher.startswith(t0[: len(tmagic)]),
        "note": ("Le chiffré commence par l'en-tête visé. Pour un fichier PARFAITEMENT "
                 "valide, il faut en général ajouter/arranger la suite selon le format "
                 "(chunk PNG, commentaire, données après le ZIP...)."),
        "ciphertext": cipher,  # retiré avant JSON, sert à sauver
    }
