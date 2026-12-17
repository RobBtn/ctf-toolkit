"""Endpoints crypto supplémentaires (prédiction de PRNG, etc.).

Fichier séparé du routeur crypto principal pour limiter les conflits quand
plusieurs personnes travaillent la catégorie en même temps. Même préfixe
`/api/crypto`, enregistré à côté dans main.py.
"""
from __future__ import annotations

import base64
import binascii

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import cbc_attacks, classic_ciphers, crypto_prng, crypto_tools, hash_len_ext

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


# ── Attaques AES-CBC (bit-flipping + padding oracle) ───────────────────────
def _decode_blob(s: str) -> bytes:
    """Décode hex ou base64 (standard/url) selon le contenu."""
    s = s.strip()
    try:
        return bytes.fromhex(s)
    except ValueError:
        pass
    pad = "=" * (-len(s) % 4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return dec(s + pad)
        except (binascii.Error, ValueError):
            continue
    raise ValueError("ni hexadécimal ni base64 valide")


def _encode_blob(b: bytes, encoding: str) -> str:
    if encoding == "base64":
        return base64.b64encode(b).decode()
    if encoding == "base64url":
        return base64.urlsafe_b64encode(b).decode()
    return b.hex()


class BitFlipBody(BaseModel):
    ciphertext: str          # hex ou base64 (IV inclus par défaut)
    offset: int              # position dans le clair (IV non compté)
    known: str               # clair actuel à cette position
    desired: str             # clair voulu
    block_size: int = 16
    iv_included: bool = True


@router.post("/cbc/bit-flip")
def cbc_bit_flip(body: BitFlipBody):
    """Bit-flipping CBC : transforme un clair connu en clair choisi sans la clé."""
    try:
        ct = _decode_blob(body.ciphertext)
    except ValueError as e:
        raise HTTPException(400, f"chiffré illisible : {e}")
    return cbc_attacks.bit_flip(ct, body.offset, body.known.encode(),
                                body.desired.encode(), body.block_size, body.iv_included)


class OracleSpec(BaseModel):
    url: str                              # {CIPHER} = point d'injection
    encoding: str = "hex"                 # hex | base64 | base64url
    method: str = "GET"
    data: str | None = None               # corps (peut contenir {CIPHER})
    headers: dict[str, str] | None = None
    cookies: dict[str, str] | None = None
    # Détection « padding valide » (au moins une règle) :
    valid_status: list[int] | None = None
    invalid_body_contains: str | None = None   # présent => padding INVALIDE
    valid_body_contains: str | None = None     # présent => padding VALIDE
    via_caido: bool = False
    timeout: float = 10.0


class PaddingOracleDecryptBody(BaseModel):
    ciphertext: str             # IV||C... (hex/base64), ou C... si iv fourni
    iv: str | None = None
    block_size: int = 16
    max_blocks: int = 8
    oracle: OracleSpec


class PaddingOracleEncryptBody(BaseModel):
    plaintext: str              # clair voulu (texte)
    block_size: int = 16
    oracle: OracleSpec


def _build_sync_oracle(spec: OracleSpec):
    """Construit un oracle synchrone oracle(ct_bytes)->bool à partir d'une
    config HTTP. Lève si aucune règle de détection n'est donnée."""
    if (spec.valid_status is None and not spec.invalid_body_contains
            and not spec.valid_body_contains):
        raise HTTPException(400, "Donne au moins une règle de détection du padding "
                                 "(valid_status, invalid_body_contains ou valid_body_contains).")
    client_kwargs = {"follow_redirects": True, "timeout": spec.timeout}
    if spec.via_caido:
        from .. import caido_integration
        client_kwargs["proxy"] = caido_integration.get_caido_proxy_url()
        ca = caido_integration.get_caido_ca_cert_path()
        if ca:
            client_kwargs["verify"] = ca
    client = httpx.Client(**client_kwargs)

    def _sub(template: str, token: str) -> str:
        return template.replace("{CIPHER}", token)

    def oracle(ct: bytes) -> bool:
        token = _encode_blob(ct, spec.encoding)
        url = _sub(spec.url, token)
        data = _sub(spec.data, token) if spec.data else None
        headers = {k: _sub(v, token) for k, v in (spec.headers or {}).items()}
        cookies = {k: _sub(v, token) for k, v in (spec.cookies or {}).items()}
        try:
            r = client.request(spec.method.upper(), url, content=data.encode() if data else None,
                               headers=headers or None, cookies=cookies or None)
        except httpx.HTTPError:
            return False
        if spec.invalid_body_contains and spec.invalid_body_contains in r.text:
            return False
        if spec.valid_body_contains is not None:
            return spec.valid_body_contains in r.text
        if spec.valid_status is not None:
            return r.status_code in spec.valid_status
        # Seulement invalid_body_contains fourni, et absent => valide.
        return True

    return oracle, client


@router.post("/cbc/padding-oracle-decrypt")
def cbc_padding_oracle_decrypt(body: PaddingOracleDecryptBody):
    """Déchiffre un AES-CBC via un oracle de padding HTTP, sans la clé."""
    try:
        ct = _decode_blob(body.ciphertext)
        iv = _decode_blob(body.iv) if body.iv else None
    except ValueError as e:
        raise HTTPException(400, f"entrée illisible : {e}")
    total = (len(ct) + (len(iv) if iv else 0)) // body.block_size
    if total - 1 > body.max_blocks:
        raise HTTPException(400, f"{total-1} blocs à casser > max_blocks={body.max_blocks}. "
                                 "Augmente max_blocks si tu es sûr (ça fait beaucoup de requêtes).")
    oracle, client = _build_sync_oracle(body.oracle)
    try:
        return cbc_attacks.padding_oracle_decrypt(ct, oracle, body.block_size, iv)
    except ValueError as e:
        raise HTTPException(400, str(e))
    finally:
        client.close()


@router.post("/cbc/padding-oracle-encrypt")
def cbc_padding_oracle_encrypt(body: PaddingOracleEncryptBody):
    """Forge un chiffré AES-CBC pour un clair choisi, via un oracle de padding."""
    oracle, client = _build_sync_oracle(body.oracle)
    try:
        return cbc_attacks.padding_oracle_encrypt(body.plaintext.encode(), oracle, body.block_size)
    except ValueError as e:
        raise HTTPException(400, str(e))
    finally:
        client.close()
