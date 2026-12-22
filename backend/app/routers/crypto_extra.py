"""Endpoints crypto supplémentaires (prédiction de PRNG, etc.).

Fichier séparé du routeur crypto principal pour limiter les conflits quand
plusieurs personnes travaillent la catégorie en même temps. Même préfixe
`/api/crypto`, enregistré à côté dans main.py.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from .. import classic_ciphers, crypto_prng, crypto_tools, hash_len_ext

router = APIRouter(prefix="/api/crypto", tags=["crypto"])


class TextBody(BaseModel):
    text: str


@router.post("/mt19937-predict")
def mt19937_predict(body: TextBody):
    return crypto_prng.mt19937_predict(body.text)


@router.post("/lcg-solve")
def lcg_solve(body: TextBody):
    return crypto_prng.lcg_solve(body.text)


@router.post("/xor-crib")
def xor_crib(body: TextBody):
    """Clé XOR réutilisée : colle les chiffrés en hexadécimal (un par ligne).
    Une ligne « crib: MOT » ajoute un mot probable à draguer."""
    cipher_hexes, cribs = [], []
    for line in body.text.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("crib:") or low.startswith("clair:"):
            cribs.append(line.split(":", 1)[1])
        else:
            cipher_hexes.append(line)
    return crypto_tools.xor_crib_drag(cipher_hexes, cribs)


# ── Chiffre affine ─────────────────────────────────────────────────────────
@router.post("/affine-break")
def affine_break(body: TextBody):
    """Casse un chiffre affine sans la clé : teste les 312 couples (a, b)
    valides et classe par lisibilité / flag. Colle juste le texte chiffré."""
    return classic_ciphers.affine_break(body.text)


class AffineBody(BaseModel):
    text: str
    a: int
    b: int
    decode: bool = True


@router.post("/affine")
def affine(body: AffineBody):
    """Chiffre/déchiffre affine avec a et b connus (E(x)=a·x+b mod 26)."""
    res = classic_ciphers.affine(body.text, body.a, body.b, body.decode)
    return {"result": res, "flags": classic_ciphers._flags(res)}


# ── Attaque par extension de longueur sur un hash Merkle-Damgård ────────────
class LengthExtBody(BaseModel):
    algo: str = "sha256"
    known_hash: str
    original_data: str
    append_data: str
    secret_len: int
    # Comment interpréter original_data / append_data : "utf8" (par défaut),
    # "hex" ou "latin1" (octet à octet).
    encoding: str = "utf8"


def _as_bytes(s: str, enc: str) -> bytes:
    enc = (enc or "utf8").lower()
    if enc == "hex":
        return bytes.fromhex(s.strip())
    if enc == "latin1":
        return s.encode("latin1", "ignore")
    return s.encode("utf-8")


@router.post("/length-extension")
def length_extension(body: LengthExtBody):
    """Forge H(secret || message || padding || ajout) sans connaître le secret
    (MAC maison H(secret||message) sur MD5/SHA-1/SHA-256)."""
    try:
        orig = _as_bytes(body.original_data, body.encoding)
        app_ = _as_bytes(body.append_data, body.encoding)
    except ValueError as exc:
        return {"ok": False, "erreur": f"Encodage invalide ({body.encoding}) : {exc}"}
    return hash_len_ext.length_extension(
        body.algo, body.known_hash, orig, app_, body.secret_len)


# ── Chiffre de Hill ────────────────────────────────────────────────────────
from .. import hill_cipher  # noqa: E402


class HillBody(BaseModel):
    text: str
    key: str   # nombres (« 3 3 2 5 ») ou lettres (« GYBNQKURP »)


@router.post("/hill/encrypt")
def hill_encrypt(body: HillBody):
    """Chiffre de Hill : chiffre avec la matrice clé (nombres ou lettres)."""
    return hill_cipher.encrypt(body.text, body.key)


@router.post("/hill/decrypt")
def hill_decrypt(body: HillBody):
    """Chiffre de Hill : déchiffre (inverse la matrice clé mod 26)."""
    return hill_cipher.decrypt(body.text, body.key)


class HillKpBody(BaseModel):
    plaintext: str
    ciphertext: str
    n: int = 2


@router.post("/hill/known-plaintext")
def hill_known_plaintext(body: HillKpBody):
    """Retrouve la clé de Hill à partir d'un couple clair/chiffré connu."""
    if body.n < 2 or body.n > 5:
        return {"ok": False, "erreur": "n doit être entre 2 et 5."}
    return hill_cipher.known_plaintext(body.plaintext, body.ciphertext, body.n)
