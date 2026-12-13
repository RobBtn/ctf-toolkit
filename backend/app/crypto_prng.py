"""Prédiction de générateurs pseudo-aléatoires (PRNG) à partir de leurs
sorties -- Python pur, aucune dépendance. Deux classiques de CTF :

- **Mersenne Twister (MT19937)** : le `random` de Python, le `mt_rand` de
  PHP, le `Random` de beaucoup de langages. En observant 624 sorties 32
  bits consécutives, on reconstruit l'état interne complet et on prédit
  TOUTES les sorties suivantes (jeton de session « aléatoire », OTP
  prévisible...).
- **LCG (générateur congruentiel linéaire)** : `s_{n+1} = (a·s_n + c) mod m`.
  À partir d'une poignée de sorties, on retrouve m, a, c même inconnus, puis
  on prédit la suite.

Rien n'est « cassé » par force brute ici : ce sont des reconstructions
exactes, vérifiées contre les sorties fournies avant de prédire.
"""
from __future__ import annotations

import re
from math import gcd

_INT_RE = re.compile(r"[0-9a-fA-FxX]+")


def parse_ints(text: str) -> list[int]:
    """Extrait une suite d'entiers d'un texte libre : un par ligne, séparés
    par des espaces/virgules, en décimal ou en 0x hexadécimal."""
    out: list[int] = []
    for tok in re.split(r"[^0-9a-fA-FxX]+", text.strip()):
        if not tok:
            continue
        try:
            out.append(int(tok, 16) if tok.lower().startswith("0x") else int(tok))
        except ValueError:
            # jeton hexadécimal sans préfixe (ex: "deadbeef") -> tente l'hexa
            try:
                out.append(int(tok, 16))
            except ValueError:
                continue
    return out


# ── MT19937 ────────────────────────────────────────────────────────────
_N, _M = 624, 397
_MATRIX_A = 0x9908B0DF
_UPPER, _LOWER = 0x80000000, 0x7FFFFFFF


def _unshift_right(value: int, shift: int) -> int:
    """Inverse y ^= y >> shift (reconstruit les bits de poids fort vers les
    faibles). Répéter la même opération ne suffit PAS : il faut toujours
    repartir de la valeur d'origine de cette étape."""
    result = value
    for _ in range((32 // shift) + 1):
        result = value ^ (result >> shift)
    return result & 0xFFFFFFFF


def _unshift_left(value: int, shift: int, mask: int) -> int:
    """Inverse y ^= (y << shift) & mask."""
    result = value
    for _ in range((32 // shift) + 1):
        result = value ^ ((result << shift) & mask)
    return result & 0xFFFFFFFF


def _untemper(y: int) -> int:
    """Inverse le « tempering » final de MT19937 : sortie 32 bits -> mot
    d'état correspondant. Les étapes sont inversées dans l'ordre inverse."""
    y = _unshift_right(y, 18)
    y = _unshift_left(y, 15, 0xEFC60000)
    y = _unshift_left(y, 7, 0x9D2C5680)
    y = _unshift_right(y, 11)
    return y & 0xFFFFFFFF


class _MT:
    def __init__(self, state: list[int]):
        self.mt = list(state)
        # i=0 : les 624 mots d'état fournis sont les sorties (dé-temperisées)
        # déjà observées. En les re-temperisant un par un sans re-twister, on
        # reproduit exactement les 624 sorties ; le twist n'arrive qu'au 625e
        # appel, qui donne alors la vraie valeur suivante -- l'astuce marche
        # quel que soit l'alignement des 624 sorties sur un bloc.
        self.i = 0

    def _twist(self) -> None:
        for i in range(_N):
            y = (self.mt[i] & _UPPER) | (self.mt[(i + 1) % _N] & _LOWER)
            nxt = self.mt[(i + _M) % _N] ^ (y >> 1)
            if y & 1:
                nxt ^= _MATRIX_A
            self.mt[i] = nxt & 0xFFFFFFFF
        self.i = 0

    def next32(self) -> int:
        if self.i >= _N:
            self._twist()
        y = self.mt[self.i]
        self.i += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & 0xFFFFFFFF


def mt19937_predict(text: str, count: int = 10) -> dict:
    outs = parse_ints(text)
    if len(outs) < _N:
        return {"verdict": f"Il faut au moins {_N} sorties 32 bits consécutives du générateur "
                           f"(tu en as donné {len(outs)}). Mets-en une par ligne, en décimal ou 0x.",
                "ok": False}
    if any(not (0 <= v < 2**32) for v in outs):
        return {"verdict": "Au moins une valeur dépasse 32 bits : MT19937 sort des entiers 32 bits "
                           "non signés (0 à 4294967295). Si tes nombres sont plus grands, ce ne sont "
                           "pas des sorties MT brutes (peut-être concaténées : découpe-les).",
                "ok": False}

    # On cale l'état sur les 624 DERNIÈRES sorties, pour prédire juste après.
    window = outs[-_N:]
    state = [_untemper(v) for v in window]
    mt = _MT(state)
    # d'abord on reconsomme les 624 sorties observées (doit les reproduire à
    # l'identique) ; la prédiction commence juste après.
    reproduced = [mt.next32() for _ in range(_N)]
    if reproduced != window:
        return {"verdict": "Reconstruction incohérente : ces nombres ne se suivent pas comme des "
                           "sorties MT19937 consécutives (sorties manquées, mélangées, ou ce n'est "
                           "pas un MT19937 brut).", "ok": False}

    predicted = [mt.next32() for _ in range(max(1, min(count, 2000)))]
    return {
        "ok": True,
        "verdict": f"État MT19937 reconstruit à partir de {_N} sorties. Prochaines valeurs prédites "
                   "(exactes) ci-dessous.",
        "prochaines_valeurs": predicted,
        "prochaines_valeurs_hex": [f"{v:08x}" for v in predicted],
        "note": "Mêmes 624 sorties observées reproduites : la prédiction est fiable tant que le "
                "générateur n'est pas ré-initialisé entre-temps.",
    }


# ── LCG ─────────────────────────────────────────────────────────────────
def _modinv(a: int, m: int) -> int | None:
    g, x = gcd(a, m), None
    if g != 1:
        return None
    # inverse via pow (Python 3.8+)
    try:
        return pow(a, -1, m)
    except ValueError:
        return None


def lcg_solve(text: str, count: int = 10) -> dict:
    """Retrouve (m, a, c) d'un LCG `s_{n+1} = (a·s_n + c) mod m` à partir de
    ses sorties successives, même si les trois paramètres sont inconnus."""
    s = parse_ints(text)
    if len(s) < 4:
        return {"verdict": "Donne au moins 4 sorties successives du LCG (idéalement 6 et plus pour "
                           "retrouver un module inconnu). Une par ligne.", "ok": False}

    # 1. module m inconnu : via les différences t_i = s_{i+1}-s_i, les
    #    déterminants (t_{i+2}·t_i − t_{i+1}²) sont tous multiples de m ; leur
    #    PGCD donne m (classique).
    diffs = [s[i + 1] - s[i] for i in range(len(s) - 1)]
    zeroes = [t2 * t0 - t1 * t1 for t0, t1, t2 in zip(diffs, diffs[1:], diffs[2:])]
    m = 0
    for z in zeroes:
        m = gcd(m, abs(z))
    if m <= 1:
        return {"verdict": "Impossible de retrouver le module avec ces valeurs (donnes-en plus, ou "
                           "ce n'est pas un LCG simple).", "ok": False}

    # 2. a et c
    inv = _modinv((s[1] - s[0]) % m, m)
    if inv is None:
        return {"verdict": f"Module candidat trouvé (m = {m}) mais a/c non déterminables directement "
                           "(s1−s0 non inversible mod m) : il faut d'autres sorties.", "ok": False,
                "module": str(m)}
    a = ((s[2] - s[1]) * inv) % m
    c = (s[1] - a * s[0]) % m

    # 3. vérification stricte sur toute la suite
    for i in range(len(s) - 1):
        if (a * s[i] + c) % m != s[i + 1] % m:
            return {"verdict": "Paramètres reconstruits mais ils ne reproduisent pas la suite : ce "
                               "n'est probablement pas un LCG classique.", "ok": False,
                    "module": str(m), "multiplicateur": str(a), "increment": str(c)}

    cur = s[-1]
    nxt = []
    for _ in range(max(1, min(count, 2000))):
        cur = (a * cur + c) % m
        nxt.append(cur)
    return {
        "ok": True,
        "verdict": f"LCG reconstruit : s→(a·s+c) mod m, avec m={m}, a={a}, c={c}. Suite vérifiée sur "
                   "toutes les sorties fournies.",
        "module": str(m), "multiplicateur": str(a), "increment": str(c),
        "prochaines_valeurs": [str(v) for v in nxt],
    }
