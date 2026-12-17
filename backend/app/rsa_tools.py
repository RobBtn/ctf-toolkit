"""Attaques RSA classiques de CTF, en Python pur (aucune dépendance externe :
`math.isqrt` et `pow(a, -1, m)` suffisent pour tout ce qui suit). Couvre les
cas qui reviennent sans arrêt dans les challenges "pas juste faciles" :
exposant privé petit (Wiener), p et q proches (Fermat), même module utilisé
deux fois (module commun), modules qui partagent un facteur (batch GCD), et
même message diffusé avec petit exposant vers plusieurs destinataires
(Håstad / broadcast).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from math import gcd, isqrt


def _long_to_bytes(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, "big")


def _try_decode(n: int) -> str | None:
    try:
        b = _long_to_bytes(n)
        s = b.decode("utf-8")
        if s.isprintable() or "{" in s:
            return s
    except Exception:
        pass
    return None


# ── Wiener (exposant privé d petit, d < n^0.25 / 3 environ) ─────────────
def _continued_fraction(num: int, den: int) -> list[int]:
    cf = []
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den
    return cf


def _convergents(cf: list[int]) -> list[tuple[int, int]]:
    convs = []
    h_prev, h = 1, cf[0]
    k_prev, k = 0, 1
    convs.append((h, k))
    for a in cf[1:]:
        h_prev, h = h, a * h + h_prev
        k_prev, k = k, a * k + k_prev
        convs.append((h, k))
    return convs


def wiener_attack(e: int, n: int) -> dict:
    """Retrouve d si d est anormalement petit (clé mal générée). Renvoie
    aussi p, q si la factorisation en découle."""
    cf = _continued_fraction(e, n)
    for k, d in _convergents(cf):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # x^2 - (n - phi + 1)x + n = 0  -> racines p, q
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        sq = isqrt(disc)
        if sq * sq != disc:
            continue
        p = (b + sq) // 2
        q = (b - sq) // 2
        if p * q == n and p > 1 and q > 1:
            return {"found": True, "d": d, "p": p, "q": q}
    return {"found": False}


# ── Fermat (p et q proches) ──────────────────────────────────────────────
def fermat_factor(n: int, max_steps: int = 2_000_000) -> dict:
    a = isqrt(n)
    if a * a < n:
        a += 1
    for i in range(max_steps):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a + b, a - b
            if p * q == n and q > 1:
                return {"found": True, "p": p, "q": q, "steps": i}
        a += 1
    return {"found": False, "steps": max_steps}


# ── Module commun (même n, deux (e, c) pour le même message) ────────────
def common_modulus_attack(n: int, e1: int, c1: int, e2: int, c2: int) -> dict:
    g, a, b = _egcd(e1, e2)
    if g != 1:
        return {"found": False, "error": f"gcd(e1, e2) = {g} != 1, l'attaque ne s'applique pas"}
    if a < 0:
        c1 = pow(c1, -1, n)
        a = -a
    if b < 0:
        c2 = pow(c2, -1, n)
        b = -b
    m = (pow(c1, a, n) * pow(c2, b, n)) % n
    return {"found": True, "m": m, "m_bytes_utf8": _try_decode(m)}


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x1, y1 = _egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


# ── Batch GCD (plusieurs n, certains partagent un facteur premier) ──────
def batch_gcd(ns: list[int]) -> dict:
    shared: list[dict] = []
    for i in range(len(ns)):
        for j in range(i + 1, len(ns)):
            g = gcd(ns[i], ns[j])
            if g > 1:
                shared.append({
                    "i": i, "j": j, "p": g,
                    "q_i": ns[i] // g, "q_j": ns[j] // g,
                })
    return {"pairs_sharing_a_factor": shared, "count": len(shared)}


# ── Håstad / broadcast (même message, même petit e, n différents) ──────
def _integer_nth_root(x: int, n: int) -> int:
    """Racine entière n-ième par dichotomie (fonctionne pour de très grands
    entiers, contrairement à x ** (1/n) en flottant)."""
    if x < 0:
        raise ValueError("x doit être positif")
    if x == 0:
        return 0
    lo, hi = 0, 1 << ((x.bit_length() // n) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _crt(residues: list[int], moduli: list[int]) -> int:
    """CRT standard -- suppose les moduli premiers entre eux deux à deux
    (quasi certain pour des n RSA distincts ; si deux modules partagent un
    facteur, c'est plutôt l'attaque batch-gcd qui s'applique)."""
    total_mod = 1
    for m in moduli:
        total_mod *= m
    x = 0
    for r, m in zip(residues, moduli):
        mi = total_mod // m
        x += r * mi * pow(mi, -1, m)
    return x % total_mod


def hastad_broadcast(ns: list[int], cs: list[int], e: int) -> dict:
    if len(ns) < e or len(cs) < e:
        return {"found": False, "error": f"il faut au moins e={e} paires (n, c) distinctes"}
    ns, cs = ns[:e], cs[:e]
    combined = _crt(cs, ns)
    root = _integer_nth_root(combined, e)
    exact = root ** e == combined
    return {
        "found": exact, "m": root if exact else None,
        "m_bytes_utf8": _try_decode(root) if exact else None,
        "note": None if exact else "racine non exacte -- vérifie qu'il s'agit bien du même message en clair pour chaque (n, c)",
    }


# ── e petit, pas de padding, m^e < n (racine entière directe) ──────────
def small_e_no_padding(n: int, e: int, c: int) -> dict:
    root = _integer_nth_root(c, e)
    exact = root ** e == c
    return {"found": exact, "m": root if exact else None,
            "m_bytes_utf8": _try_decode(root) if exact else None}


def _decrypt_with_pq(n: int, e: int, p: int, q: int, c: int | None) -> dict:
    """Depuis la factorisation (p, q), reconstruit la clé privée et, si un
    chiffré c est fourni, déchiffre."""
    phi = (p - 1) * (q - 1)
    try:
        d = pow(e, -1, phi)
    except ValueError:
        return {"found": True, "p": p, "q": q,
                "error": f"e={e} n'est pas inversible mod phi (pgcd(e, phi) != 1) : "
                         "impossible de reconstruire d avec cet exposant."}
    out = {"found": True, "p": p, "q": q, "d": d}
    if c is not None:
        m = pow(c, d, n)
        out["m"] = m
        out["m_bytes_utf8"] = _try_decode(m)
    return out


def factor_with_d(n: int, e: int, d: int, c: int | None = None) -> dict:
    """Factorise n connaissant l'exposant privé d (algorithme classique :
    e·d − 1 = 2^s · t est un multiple de l'ordre ; on tire a au hasard et on
    cherche une racine carrée non triviale de 1 mod n). Déterministe en
    pratique, quelques essais suffisent."""
    import random as _random
    k = e * d - 1
    if k <= 0:
        return {"found": False, "error": "e·d − 1 doit être positif : vérifie e et d."}
    t = k
    s = 0
    while t % 2 == 0:
        t //= 2
        s += 1
    for _ in range(64):
        a = _random.randrange(2, n - 1)
        g = gcd(a, n)
        if 1 < g < n:  # coup de chance : a partage un facteur avec n
            p, q = g, n // g
            return _decrypt_with_pq(n, e, p, q, c)
        x = pow(a, t, n)
        if x in (1, n - 1):
            continue
        for _ in range(s):
            y = pow(x, 2, n)
            if y == 1:
                p = gcd(x - 1, n)
                if 1 < p < n:
                    return _decrypt_with_pq(n, e, p, n // p, c)
                break
            if y == n - 1:
                break
            x = y
    return {"found": False,
            "error": "Échec de la factorisation après 64 essais : d ou e sont peut-être faux, "
                     "ou n n'est pas un produit de deux premiers."}


def decrypt_with_factor(n: int, e: int, p: int, c: int | None = None) -> dict:
    """Déchiffre connaissant UN facteur p de n (l'autre, q = n/p, en découle
    -- typiquement quand factordb a rendu un facteur)."""
    if p <= 1 or n % p != 0:
        return {"found": False, "error": f"{p} ne divise pas n : ce n'est pas un facteur de n."}
    return _decrypt_with_pq(n, e, p, n // p, c)
