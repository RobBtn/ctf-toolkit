"""Endpoints crypto supplémentaires (prédiction de PRNG, etc.).

Fichier séparé du routeur crypto principal pour limiter les conflits quand
plusieurs personnes travaillent la catégorie en même temps. Même préfixe
`/api/crypto`, enregistré à côté dans main.py.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from .. import crypto_prng, crypto_tools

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
