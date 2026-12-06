"""Aides reverse/pwn pures Python (pas de dépendance pwntools côté
serveur) : motif cyclique de Broujin pour trouver un offset de débordement,
et petites comparaisons de strings."""
from __future__ import annotations

import string

DEFAULT_ALPHABET = string.ascii_lowercase


def de_bruijn(alphabet: str = DEFAULT_ALPHABET, n: int = 4) -> str:
    """Séquence de De Bruijn B(k, n) : toute sous-séquence de longueur n
    n'apparaît qu'une fois -> permet de retrouver un unique offset depuis
    4 octets lus dans un registre/une pile après un crash."""
    k = len(alphabet)
    a = [0] * k * n
    sequence: list[int] = []

    def db(t: int, p: int) -> None:
        if t > n:
            if n % p == 0:
                sequence.extend(a[1:p + 1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    return "".join(alphabet[i] for i in sequence)


_CACHE: dict[tuple[str, int], str] = {}


def cyclic(length: int, alphabet: str = DEFAULT_ALPHABET, n: int = 4) -> str:
    key = (alphabet, n)
    if key not in _CACHE:
        _CACHE[key] = de_bruijn(alphabet, n)
    seq = _CACHE[key]
    if length <= len(seq):
        return seq[:length]
    # très rare (offset > 26^4 ~ 456k) : boucle le motif
    out = []
    while len(out) < length:
        out.append(seq)
    return "".join(out)[:length]


def cyclic_find(subseq: str, alphabet: str = DEFAULT_ALPHABET, n: int = 4) -> int:
    key = (alphabet, n)
    if key not in _CACHE:
        _CACHE[key] = de_bruijn(alphabet, n)
    seq = _CACHE[key]
    idx = seq.find(subseq[:n])
    return idx
