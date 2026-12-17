"""Chiffres et encodages classiques, tout en Python pur (aucun binaire
externe requis). Regroupe les transformations que les CTF « crypto facile »
demandent sans arrêt : Atbash, ROT47, Vigenère (avec clé ou cassé tout seul),
rail fence, Morse, A1Z26, Bacon, bases exotiques (58/62/85/91) et les
encodages web (URL, entités HTML, échappement unicode).

Chaque fonction renvoie des données simples ; le routeur les emballe avec la
détection de flag (FLAG_RE) partagée avec crypto_tools."""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import string
import urllib.parse

from .crypto_tools import FLAG_RE, _text_score

# ── fréquences de lettres, pour casser Vigenère en EN et en FR ────────────
_FREQ_EN = {
    'a': 8.17, 'b': 1.49, 'c': 2.78, 'd': 4.25, 'e': 12.70, 'f': 2.23,
    'g': 2.02, 'h': 6.09, 'i': 6.97, 'j': 0.15, 'k': 0.77, 'l': 4.03,
    'm': 2.41, 'n': 6.75, 'o': 7.51, 'p': 1.93, 'q': 0.10, 'r': 5.99,
    's': 6.33, 't': 9.06, 'u': 2.76, 'v': 0.98, 'w': 2.36, 'x': 0.15,
    'y': 1.97, 'z': 0.07,
}
_FREQ_FR = {
    'a': 7.64, 'b': 0.90, 'c': 3.26, 'd': 3.67, 'e': 14.72, 'f': 1.07,
    'g': 0.87, 'h': 0.74, 'i': 7.53, 'j': 0.55, 'k': 0.05, 'l': 5.46,
    'm': 2.97, 'n': 7.10, 'o': 5.80, 'p': 2.52, 'q': 1.36, 'r': 6.69,
    's': 7.95, 't': 7.24, 'u': 6.31, 'v': 1.84, 'w': 0.04, 'x': 0.43,
    'y': 0.13, 'z': 0.33,
}


def _flags(text: str) -> list[str]:
    return [m.decode("latin1") for m in FLAG_RE.findall(text.encode("latin1", "replace"))]


# ── transformations simples ───────────────────────────────────────────────
def atbash(text: str) -> str:
    """A<->Z, B<->Y... symétrique (le ré-appliquer redonne l'original)."""
    table = str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        string.ascii_lowercase[::-1] + string.ascii_uppercase[::-1],
    )
    return text.translate(table)


def rot47(text: str) -> str:
    """ROT13 du jeu ASCII imprimable (33..126) : décale aussi chiffres et
    ponctuation, symétrique."""
    out = []
    for ch in text:
        o = ord(ch)
        out.append(chr(33 + (o - 33 + 47) % 94) if 33 <= o <= 126 else ch)
    return "".join(out)


def a1z26_decode(text: str) -> str:
    """Suite de nombres 1..26 (séparés par n'importe quoi) -> lettres.
    Les séparateurs 0/espaces entre groupes deviennent des espaces."""
    import re
    parts = re.split(r"[^0-9]+", text.strip())
    out = []
    for p in parts:
        if not p:
            out.append(" ")
            continue
        n = int(p)
        out.append(chr(ord('a') + n - 1) if 1 <= n <= 26 else "?")
    return "".join(out).strip()


def bacon_decode(text: str) -> str:
    """Chiffre de Bacon (a/b ou A/B ou 0/1), 5 bits par lettre, variante
    I=J / U=V à 24 lettres pas gérée : on prend la table 26 lettres."""
    bits = "".join("0" if c in "aA0" else "1" for c in text if c in "aAbB01")
    out = []
    for i in range(0, len(bits) - 4, 5):
        n = int(bits[i:i + 5], 2)
        out.append(chr(ord('A') + n) if n < 26 else "?")
    return "".join(out)


# ── Morse ─────────────────────────────────────────────────────────────────
_MORSE = {
    'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.',
    'G': '--.', 'H': '....', 'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..',
    'M': '--', 'N': '-.', 'O': '---', 'P': '.--.', 'Q': '--.-', 'R': '.-.',
    'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-',
    'Y': '-.--', 'Z': '--..', '0': '-----', '1': '.----', '2': '..---',
    '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...',
    '8': '---..', '9': '----.', '.': '.-.-.-', ',': '--..--', '?': '..--..',
    '/': '-..-.', '-': '-....-', '(': '-.--.', ')': '-.--.-', '=': '-...-',
}
_MORSE_REV = {v: k for k, v in _MORSE.items()}


def morse(text: str, mode: str = "auto") -> str:
    looks_morse = set(text.strip()) <= set(".-/ \t\n")
    if mode == "encode" or (mode == "auto" and not looks_morse):
        return " ".join(_MORSE.get(c.upper(), "") for c in text if c.upper() in _MORSE or c == " ").strip()
    # décodage : mots séparés par / ou double espace, lettres par espace
    words = text.replace("\n", " ").strip().split("/") if "/" in text else [text]
    out = []
    for w in words:
        out.append("".join(_MORSE_REV.get(sym, "?") for sym in w.split()))
    return " ".join(x for x in out if x)


# ── rail fence ────────────────────────────────────────────────────────────
def rail_fence_decode(text: str, rails: int) -> str:
    if rails < 2:
        return text
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    idx = [pattern[i % len(pattern)] for i in range(len(text))]
    order = sorted(range(len(text)), key=lambda i: (idx[i], i))
    out = [""] * len(text)
    for pos, src in zip(order, text):
        out[pos] = src
    return "".join(out)


def rail_fence_all(text: str, max_rails: int = 10) -> list[dict]:
    seen = []
    for r in range(2, min(max_rails, len(text) - 1) + 1):
        res = rail_fence_decode(text, r)
        seen.append({"rails": r, "result": res,
                     "score": round(_text_score(res), 2), "flags": _flags(res)})
    seen.sort(key=lambda d: (bool(d["flags"]), d["score"]), reverse=True)
    return seen


# ── Vigenère ──────────────────────────────────────────────────────────────
def vigenere(text: str, key: str, decode: bool = True) -> str:
    key = [k for k in key.lower() if k.isalpha()]
    if not key:
        return text
    out, ki = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[ki % len(key)]) - ord('a')
            if decode:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def _ioc(letters: str) -> float:
    counts = {}
    for c in letters:
        counts[c] = counts.get(c, 0) + 1
    n = len(letters)
    if n < 2:
        return 0.0
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


def _best_shift(column: str) -> int:
    """Meilleur décalage pour une colonne : chi² minimal contre EN *et* FR."""
    best_shift, best_chi = 0, float("inf")
    n = len(column)
    for s in range(26):
        dec = [chr((ord(c) - ord('a') - s) % 26 + ord('a')) for c in column]
        freq = {}
        for c in dec:
            freq[c] = freq.get(c, 0) + 1
        for table in (_FREQ_EN, _FREQ_FR):
            chi = 0.0
            for letter, exp_pct in table.items():
                expected = exp_pct / 100 * n
                observed = freq.get(letter, 0)
                if expected > 0:
                    chi += (observed - expected) ** 2 / expected
            if chi < best_chi:
                best_chi, best_shift = chi, s
    return best_shift


def vigenere_break(text: str, max_keylen: int = 16) -> dict:
    letters = [c.lower() for c in text if c.isalpha()]
    if len(letters) < 40:
        return {"verdict": "Texte trop court pour casser Vigenère de façon fiable "
                           "(indice de coïncidence instable sous ~40 lettres). Donne "
                           "plus de texte, ou essaie une clé connue ci-dessus."}
    joined = "".join(letters)
    # longueur de clé la plus probable : IC moyen par colonne le plus proche
    # d'un texte naturel (EN ~0.067, FR ~0.078)
    cand = []
    for klen in range(1, min(max_keylen, len(joined) // 2) + 1):
        cols = ["".join(joined[i::klen]) for i in range(klen)]
        avg = sum(_ioc(c) for c in cols) / klen
        cand.append((klen, avg))
    # on vise ~0.072 (moyenne EN/FR) ; on préfère la plus courte à IC élevé
    best_klen = max(cand, key=lambda x: x[1] if x[1] else 0)[0]
    cols = ["".join(joined[i::best_klen]) for i in range(best_klen)]
    key = "".join(chr(ord('a') + _best_shift(c)) for c in cols)
    result = vigenere(text, key, decode=True)
    return {"cle_trouvee": key, "longueur_cle": best_klen,
            "ic_par_longueur": [{"longueur": k, "ic": round(v, 4)} for k, v in cand],
            "result": result[:1000], "flags": _flags(result)}


# ── bases exotiques ───────────────────────────────────────────────────────
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
_B91 = ('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
        '0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"')


def _base_decode_generic(text: str, alphabet: str) -> bytes | None:
    t = "".join(c for c in text.strip() if c in alphabet)
    if not t:
        return None
    base = len(alphabet)
    num = 0
    for c in t:
        num = num * base + alphabet.index(c)
    out = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b"\x00"
    if alphabet is _B58:  # base58 garde les zéros de tête ('1')
        pad = len(t) - len(t.lstrip("1"))
        out = b"\x00" * pad + out
    return out


def _b91_decode(text: str) -> bytes | None:
    v, b, n = -1, 0, 0
    out = bytearray()
    for ch in text:
        if ch not in _B91:
            continue
        c = _B91.index(ch)
        if v < 0:
            v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n >= 8:
                out.append(b & 255)
                b >>= 8
                n -= 8
            v = -1
    if v >= 0:
        out.append((b | v << n) & 255)
    return bytes(out) if out else None


def base_exotic(text: str) -> dict:
    out = {}
    tries = [
        ("base58", lambda: _base_decode_generic(text, _B58)),
        ("base62", lambda: _base_decode_generic(text, _B62)),
        ("base85 (ascii85)", lambda: base64.a85decode(text.strip(), adobe=False)),
        ("base85 (z85/b85)", lambda: base64.b85decode("".join(text.split()))),
        ("base91", lambda: _b91_decode(text)),
    ]
    for name, fn in tries:
        try:
            data = fn()
            if not data:
                continue
            try:
                preview = data.decode("utf-8")
            except UnicodeDecodeError:
                preview = data.decode("latin1")
            out[name] = {"preview": preview[:400], "flags": _flags(preview),
                         "hex": data.hex()[:120]}
        except Exception:
            continue
    if not out:
        return {"verdict": "Aucune base exotique n'a donné de résultat exploitable."}
    return {"verdict": "Décodages réussis (regarde celui qui donne du texte lisible) :",
            "resultats": out}


# ── encodages web ─────────────────────────────────────────────────────────
def web_encodings(text: str) -> dict:
    t = text
    out = {
        "url_encode": urllib.parse.quote(t, safe=""),
        "url_decode": urllib.parse.unquote(t),
        "url_double_decode": urllib.parse.unquote(urllib.parse.unquote(t)),
        "html_entities_encode": html.escape(t),
        "html_entities_decode": html.unescape(t),
    }
    try:
        out["unicode_escape_decode"] = codecs.decode(t, "unicode_escape")
    except Exception:
        pass
    try:
        out["hex_bytes"] = t.encode("utf-8").hex()
    except Exception:
        pass
    flags = []
    for v in out.values():
        if isinstance(v, str):
            flags += _flags(v)
    if flags:
        out["flags"] = sorted(set(flags))
    return out


# ── balayage « tout tester » ──────────────────────────────────────────────
def classic_sweep(text: str) -> dict:
    """Lance les chiffres classiques d'un coup et classe par lisibilité /
    présence de flag. Complète « Essayer tous les décodages » (qui, lui,
    couvre base64/hex/base32/rot13/césar/binaire)."""
    attempts = {}

    def add(name, result):
        if not result or not result.strip():
            return
        attempts[name] = {"preview": result[:300],
                          "score": round(_text_score(result), 2),
                          "flags": _flags(result)}

    add("atbash", atbash(text))
    add("rot47", rot47(text))
    add("a1z26", a1z26_decode(text))
    add("bacon", bacon_decode(text))
    try:
        add("morse", morse(text, "decode"))
    except Exception:
        pass
    for rf in rail_fence_all(text, 8)[:3]:
        add(f"rail_fence_{rf['rails']}", rf["result"])

    ranked = sorted(attempts.items(),
                    key=lambda kv: (bool(kv[1]["flags"]), kv[1]["score"]), reverse=True)
    if not ranked:
        return {"verdict": "Aucun chiffre classique n'a donné de résultat."}
    best = ranked[0]
    flag_hit = next((n for n, r in ranked if r["flags"]), None)
    if flag_hit:
        verdict = f"Flag trouvé via {flag_hit} : {attempts[flag_hit]['flags'][0]}"
    else:
        verdict = (f"Piste la plus lisible : {best[0]} -> {best[1]['preview'][:150]} "
                   "(vérifie à l'œil, ces chiffres n'ont pas de validation stricte)")
    return {"verdict": verdict, "attempts": dict(ranked)}


# ── Chiffre affine : E(x) = (a·x + b) mod 26 ──────────────────────────────
def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x, y = _egcd(b % a, a)
    return g, y - (b // a) * x, x


def _mod_inv(a: int, m: int) -> int | None:
    a %= m
    g, x, _ = _egcd(a, m)
    return x % m if g == 1 else None


# a doit être premier avec 26 pour que le chiffrement soit réversible.
_AFFINE_A_VALID = [a for a in range(1, 26) if _egcd(a, 26)[0] == 1]  # 12 valeurs


def affine(text: str, a: int, b: int, decode: bool = True) -> str:
    """Chiffre/déchiffre affine sur les lettres (a·x+b mod 26). a doit être
    premier avec 26 ; sinon on renvoie le texte tel quel."""
    inv = _mod_inv(a, 26)
    if inv is None:
        return text
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            x = ord(ch) - base
            y = (inv * (x - b)) % 26 if decode else (a * x + b) % 26
            out.append(chr(base + y))
        else:
            out.append(ch)
    return "".join(out)


def affine_break(text: str) -> dict:
    """Casse un chiffre affine sans la clé : essaie les 12×26 = 312 couples
    (a, b) valides et classe par lisibilité / présence de flag. Idéal quand
    on ne connaît ni a ni b."""
    results = []
    for a in _AFFINE_A_VALID:
        for b in range(26):
            dec = affine(text, a, b, decode=True)
            results.append({
                "a": a, "b": b, "preview": dec[:120],
                "score": round(_text_score(dec), 2), "flags": _flags(dec),
            })
    results.sort(key=lambda r: (bool(r["flags"]), r["score"]), reverse=True)
    flag_hit = next((r for r in results if r["flags"]), None)
    if flag_hit:
        verdict = (f"Flag trouvé avec a={flag_hit['a']}, b={flag_hit['b']} : "
                   f"{flag_hit['flags'][0]}")
    else:
        best = results[0]
        verdict = (f"Couple le plus lisible : a={best['a']}, b={best['b']} -> "
                   f"{best['preview'][:90]} (vérifie à l'œil)")
    return {"verdict": verdict, "a_possibles": _AFFINE_A_VALID,
            "resultats": results[:12]}
