"""Endpoints crypto supplémentaires (prédiction de PRNG, etc.).

Fichier séparé du routeur crypto principal pour limiter les conflits quand
plusieurs personnes travaillent la catégorie en même temps. Même préfixe
`/api/crypto`, enregistré à côté dans main.py.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from .. import crypto_prng

router = APIRouter(prefix="/api/crypto", tags=["crypto"])


class TextBody(BaseModel):
    text: str


@router.post("/mt19937-predict")
def mt19937_predict(body: TextBody):
    return crypto_prng.mt19937_predict(body.text)


@router.post("/lcg-solve")
def lcg_solve(body: TextBody):
    return crypto_prng.lcg_solve(body.text)
