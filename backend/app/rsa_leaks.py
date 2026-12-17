"""Attaques RSA sur fuite de composants de la clé privée, en Python pur.

Très fréquent en CTF : une partie de la clé privée fuite (un exposant CRT dp,
φ(n), p+q…). Ces attaques reconstruisent la factorisation ou déchiffrent
directement, sans factoriser n par force brute.

Complète rsa_tools.py (Wiener, Fermat, module commun, Håstad, factorisation
depuis d, etc.) dont on réutilise les helpers de déchiffrement.
"""
from __future__ import annotations

from math import gcd, isqrt

from .rsa_tools import _decrypt_with_pq, _try_decode


def factor_with_dp(n: int, e: int, dp: int, c: int | None = None,
                   dq: int | None = None, q_known: int | None = None) -> dict:
    """Fuite de l'exposant CRT dp = d mod (p-1) : retrouve p, donc la clé.

    e·dp ≡ 1 mod (p-1) ⇒ e·dp − 1 = k·(p-1) avec 1 ≤ k < e. On teste chaque k
    (rapide tant que e est petit, typiquement 65537) et on garde le candidat p
    qui divise n.
    """
    if e <= 1:
        return {"found": False, "error": "e doit être > 1."}
    if e > 5_000_000:
        return {"found": False,
                "error": f"e={e} est trop grand pour balayer k (jusqu'à e). "
                         "L'attaque dp-leak suppose un e petit (ex: 65537)."}
    edp = e * dp - 1
    for k in range(1, e):
        if edp % k != 0:
            continue
        p = edp // k + 1
        if n % p == 0 and 1 < p < n:
            q = n // p
            res = _decrypt_with_pq(n, e, p, q, c)
            res["k"] = k
            res["via"] = "dp leak"
            return res
    out = {"found": False,
           "error": "Aucun p trouvé via dp. Vérifie que dp = d mod (p-1) et que e est petit."}
    # Repli : si dq ET q sont aussi connus, on peut tenter par dq.
    if dq is not None and q_known is None:
        alt = factor_with_dp(n, e, dq, c)  # dq joue le rôle symétrique de dp
        if alt.get("found"):
            alt["via"] = "dq leak"
            return alt
    return out


def factor_with_phi(n: int, phi: int, e: int = 65537, c: int | None = None) -> dict:
    """Fuite de φ(n) : avec p+q = n − φ + 1 et p·q = n, p et q sont les racines
    de x² − (p+q)x + n. On résout l'équation du second degré."""
    s = n - phi + 1           # p + q
    disc = s * s - 4 * n      # (p - q)²
    if disc < 0:
        return {"found": False, "error": "φ invalide (discriminant négatif)."}
    r = isqrt(disc)
    if r * r != disc:
        return {"found": False, "error": "φ invalide : le discriminant n'est pas un carré parfait."}
    p = (s + r) // 2
    q = (s - r) // 2
    if p * q != n:
        return {"found": False, "error": "φ invalide : p·q ne redonne pas n."}
    return {**_decrypt_with_pq(n, e, p, q, c), "via": "phi leak"}


def factor_with_sum(n: int, p_plus_q: int, e: int = 65537, c: int | None = None) -> dict:
    """Fuite de p+q : même résolution quadratique que pour φ."""
    phi = n - p_plus_q + 1
    res = factor_with_phi(n, phi, e, c)
    if res.get("via"):
        res["via"] = "p+q leak"
    return res


def decrypt_with_crt(n: int, dp: int, dq: int, p: int, q: int,
                     c: int, qinv: int | None = None) -> dict:
    """Déchiffre directement avec une clé privée au format CRT (dp, dq, p, q),
    sans reconstruire d. Pratique quand toute la clé CRT fuite."""
    if p * q != n:
        return {"found": False, "error": "p·q ne redonne pas n."}
    if qinv is None:
        try:
            qinv = pow(q, -1, p)
        except ValueError:
            return {"found": False, "error": "q non inversible mod p."}
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    h = (qinv * (m1 - m2)) % p
    m = (m2 + h * q) % n
    return {"found": True, "p": p, "q": q, "m": m,
            "m_bytes_utf8": _try_decode(m), "via": "CRT privé complet"}
