"""Chiffre de Hill (chiffrement par blocs à base d'algèbre linéaire mod 26),
en Python pur. Chiffre/déchiffre avec une matrice clé n×n, et retrouve la clé
à partir d'un couple clair/chiffré connu (attaque à clair connu).

Classique des CTF « crypto classique ». Travaille sur les 26 lettres (A=0..Z=25),
la casse et les non-lettres du clair d'origine sont restituées au mieux.
"""
from __future__ import annotations

from math import gcd


# ── Arithmétique modulaire sur matrices ───────────────────────────────────
def _mod_inv(a: int, m: int = 26) -> int | None:
    a %= m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


def _mat_mul_vec(mat: list[list[int]], vec: list[int], m: int = 26) -> list[int]:
    n = len(mat)
    return [sum(mat[i][j] * vec[j] for j in range(n)) % m for i in range(n)]


def _det(mat: list[list[int]]) -> int:
    n = len(mat)
    if n == 1:
        return mat[0][0]
    if n == 2:
        return mat[0][0] * mat[1][1] - mat[0][1] * mat[1][0]
    total = 0
    for c in range(n):
        minor = [row[:c] + row[c + 1:] for row in mat[1:]]
        total += ((-1) ** c) * mat[0][c] * _det(minor)
    return total


def _adjugate(mat: list[list[int]]) -> list[list[int]]:
    n = len(mat)
    if n == 1:
        return [[1]]
    cof = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [row[:j] + row[j + 1:] for k, row in enumerate(mat) if k != i]
            cof[i][j] = ((-1) ** (i + j)) * _det(minor)
    # adjugate = transposée des cofacteurs
    return [[cof[j][i] for j in range(n)] for i in range(n)]


def _mat_inv_mod(mat: list[list[int]], m: int = 26) -> list[list[int]] | None:
    det = _det(mat) % m
    det_inv = _mod_inv(det, m)
    if det_inv is None:
        return None
    adj = _adjugate(mat)
    n = len(mat)
    return [[(det_inv * (adj[i][j] % m)) % m for j in range(n)] for i in range(n)]


# ── Texte <-> nombres ──────────────────────────────────────────────────────
def _only_alpha_upper(text: str) -> str:
    return "".join(c for c in text.upper() if "A" <= c <= "Z")


def _restore_case(original: str, letters: str) -> str:
    """Réinjecte les lettres `letters` aux positions alphabétiques de
    `original`, en gardant casse et symboles. Le padding éventuel en trop est
    ajouté en fin."""
    out = []
    it = iter(letters)
    for ch in original:
        if ch.isalpha():
            nxt = next(it, "")
            out.append(nxt.lower() if ch.islower() else nxt)
    rest = "".join(it)
    return "".join(out) + rest


def _transform(text: str, key: list[list[int]], m: int = 26) -> str:
    n = len(key)
    nums = [ord(c) - 65 for c in _only_alpha_upper(text)]
    if len(nums) % n:
        nums += [ord("X") - 65] * (n - len(nums) % n)  # padding X
    out = []
    for i in range(0, len(nums), n):
        out += _mat_mul_vec(key, nums[i:i + n], m)
    return "".join(chr(65 + x) for x in out)


# ── API ────────────────────────────────────────────────────────────────────
def _parse_key(key_text: str) -> list[list[int]]:
    """Accepte une clé en nombres (ex: « 3 3 2 5 » ou « 3,3;2,5 ») ou en
    lettres (ex: « GYBNQKURP » pour une 3×3). Doit être un carré parfait."""
    kt = key_text.strip()
    if any(c.isdigit() for c in kt):
        nums = [int(x) for x in kt.replace(",", " ").replace(";", " ").split()]
    else:
        nums = [ord(c) - 65 for c in _only_alpha_upper(kt)]
    size = int(round(len(nums) ** 0.5))
    if size * size != len(nums) or size < 2:
        raise ValueError("la clé doit contenir n² valeurs (n≥2) : 4 pour une 2×2, 9 pour une 3×3.")
    return [nums[i * size:(i + 1) * size] for i in range(size)]


def encrypt(text: str, key_text: str) -> dict:
    """Chiffre avec la matrice clé donnée (nombres ou lettres)."""
    try:
        key = _parse_key(key_text)
    except ValueError as e:
        return {"ok": False, "erreur": str(e)}
    det = _det(key) % 26
    if gcd(det, 26) != 1:
        return {"ok": False,
                "erreur": f"clé non inversible mod 26 (det={det}, pgcd(det,26)≠1) : "
                          "le déchiffrement serait impossible. Change la clé."}
    ct = _transform(text, key)
    return {"ok": True, "resultat": _restore_case(text, ct), "taille_bloc": len(key)}


def decrypt(text: str, key_text: str) -> dict:
    """Déchiffre : inverse la matrice clé mod 26 puis l'applique."""
    try:
        key = _parse_key(key_text)
    except ValueError as e:
        return {"ok": False, "erreur": str(e)}
    inv = _mat_inv_mod(key)
    if inv is None:
        return {"ok": False, "erreur": "clé non inversible mod 26 : déchiffrement impossible."}
    pt = _transform(text, inv)
    return {"ok": True, "resultat": _restore_case(text, pt), "cle_inverse": inv}


def known_plaintext(plaintext: str, ciphertext: str, n: int = 2) -> dict:
    """Retrouve la matrice clé à partir d'un couple clair/chiffré connu.

    On prend n blocs de clair (matrice P, n×n) et les blocs de chiffré
    correspondants (C) : K = C · P⁻¹ mod 26. Il faut que P soit inversible —
    sinon essaie d'autres blocs (décale le point de départ).
    """
    p = _only_alpha_upper(plaintext)
    c = _only_alpha_upper(ciphertext)
    if len(p) < n * n or len(c) < n * n:
        return {"ok": False,
                "erreur": f"il faut au moins {n*n} lettres de clair ET de chiffré "
                          f"alignés pour une clé {n}×{n}."}
    from itertools import combinations

    pn = [ord(x) - 65 for x in p]
    cn = [ord(x) - 65 for x in c]
    # Blocs alignés sur les frontières du chiffrement (positions 0, n, 2n, …) :
    # le bloc de chiffré i correspond au bloc de clair i.
    nblocks = min(len(pn), len(cn)) // n
    p_blocks = [pn[i * n:(i + 1) * n] for i in range(nblocks)]
    c_blocks = [cn[i * n:(i + 1) * n] for i in range(nblocks)]
    verify_len = (len(c) // n) * n  # longueur alignée pour la vérification
    # On cherche n blocs dont la matrice (colonnes = blocs) est inversible mod 26.
    for combo in combinations(range(nblocks), n):
        P = [[p_blocks[combo[col]][row] for col in range(n)] for row in range(n)]
        Pinv = _mat_inv_mod(P)
        if Pinv is None:
            continue
        C = [[c_blocks[combo[col]][row] for col in range(n)] for row in range(n)]
        key = [[sum(C[i][k] * Pinv[k][j] for k in range(n)) % 26 for j in range(n)]
               for i in range(n)]
        # Vérifie que la clé rechiffre bien le clair connu en chiffré connu.
        if _transform(p[:verify_len], key) == c[:verify_len]:
            return {"ok": True, "cle": key, "blocs_utilises": list(combo),
                    "cle_lettres": "".join(chr(65 + v) for row in key for v in row),
                    "verdict": f"Clé {n}×{n} retrouvée. Utilise-la pour déchiffrer le reste."}
    return {"ok": False,
            "erreur": f"Aucune combinaison de blocs inversible trouvée pour une clé {n}×{n}. "
                      "Donne plus de clair/chiffré connu, vérifie l'alignement, ou essaie une autre taille n."}
