"""Endpoints crypto supplémentaires (prédiction de PRNG, etc.).

Fichier séparé du routeur crypto principal pour limiter les conflits quand
plusieurs personnes travaillent la catégorie en même temps. Même préfixe
`/api/crypto`, enregistré à côté dans main.py.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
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


# ── Fuites de composants de clé RSA ────────────────────────────────────────
from .. import rsa_leaks  # noqa: E402


def _bigint(s: str | None):
    if s is None or str(s).strip() == "":
        return None
    t = str(s).strip().replace("_", "").replace(" ", "")
    return int(t, 16) if t.lower().startswith("0x") else int(t)


def _json_safe_ints(obj):
    """Convertit les grands entiers en chaînes pour que le front (JavaScript,
    limité à 2^53) ne les affiche pas en notation scientifique tronquée."""
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, int) and abs(obj) > 2 ** 53:
        return str(obj)
    if isinstance(obj, dict):
        return {k: _json_safe_ints(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_json_safe_ints(v) for v in obj]
    return obj


class RsaDpLeakBody(BaseModel):
    n: str
    e: str = "65537"
    dp: str
    c: str | None = None


@router.post("/rsa/dp-leak")
def rsa_dp_leak(body: RsaDpLeakBody):
    """Fuite de l'exposant CRT dp (= d mod p-1) : retrouve p et déchiffre."""
    try:
        return _json_safe_ints(rsa_leaks.factor_with_dp(_bigint(body.n), _bigint(body.e),
                                        _bigint(body.dp), _bigint(body.c)))
    except ValueError as e:
        raise HTTPException(400, f"entrée numérique invalide : {e}")


class RsaPhiLeakBody(BaseModel):
    n: str
    phi: str
    e: str = "65537"
    c: str | None = None


@router.post("/rsa/phi-leak")
def rsa_phi_leak(body: RsaPhiLeakBody):
    """Fuite de φ(n) : résout p et q par l'équation du second degré."""
    try:
        return _json_safe_ints(rsa_leaks.factor_with_phi(_bigint(body.n), _bigint(body.phi),
                                         _bigint(body.e), _bigint(body.c)))
    except ValueError as e:
        raise HTTPException(400, f"entrée numérique invalide : {e}")


class RsaSumLeakBody(BaseModel):
    n: str
    p_plus_q: str
    e: str = "65537"
    c: str | None = None


@router.post("/rsa/sum-leak")
def rsa_sum_leak(body: RsaSumLeakBody):
    """Fuite de p+q : même résolution quadratique que pour φ."""
    try:
        return _json_safe_ints(rsa_leaks.factor_with_sum(_bigint(body.n), _bigint(body.p_plus_q),
                                         _bigint(body.e), _bigint(body.c)))
    except ValueError as e:
        raise HTTPException(400, f"entrée numérique invalide : {e}")


class RsaCrtBody(BaseModel):
    n: str
    p: str
    q: str
    dp: str
    dq: str
    c: str
    qinv: str | None = None


@router.post("/rsa/crt-decrypt")
def rsa_crt_decrypt(body: RsaCrtBody):
    """Déchiffre avec une clé privée CRT complète (dp, dq, p, q), sans d."""
    try:
        return _json_safe_ints(rsa_leaks.decrypt_with_crt(
            _bigint(body.n), _bigint(body.dp), _bigint(body.dq),
            _bigint(body.p), _bigint(body.q), _bigint(body.c), _bigint(body.qinv)))
    except ValueError as e:
        raise HTTPException(400, f"entrée numérique invalide : {e}")
