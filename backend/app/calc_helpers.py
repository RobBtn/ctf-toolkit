"""Fonctions utilisables dans les formules Prog (calc.py) et dans les
scripts Python des règles : tout ce que demandent les challenges de prog
classiques -- expression écrite en toutes lettres, opérateur qui change à
chaque question, chiffres romains, morse, César, hash, nombres premiers,
factorisation, listes de nombres, conversions de base, octets (p64...).

Pur Python, aucune dépendance. Chaque fonction est bornée (taille, temps)
pour qu'une formule ne puisse pas bloquer le serveur.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import random
import re
import statistics
import struct
import zlib

from .binary_tools import cyclic as _cyclic, cyclic_find as _cyclic_find

# ── nombres en toutes lettres (anglais + français) ─────────────────────
_EN_UNITS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
    "fifteen sixteen seventeen eighteen nineteen".split())}
_EN_TENS = {w: 10 * (i + 2) for i, w in enumerate("twenty thirty forty fifty sixty seventy eighty ninety".split())}
_FR_UNITS = {
    "zéro": 0, "zero": 0, "un": 1, "une": 1, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "six": 6,
    "sept": 7, "huit": 8, "neuf": 9, "dix": 10, "onze": 11, "douze": 12, "treize": 13, "quatorze": 14,
    "quinze": 15, "seize": 16, "vingt": 20, "vingts": 20, "trente": 30, "quarante": 40, "cinquante": 50,
    "soixante": 60,
}
_SCALES = {"hundred": 100, "thousand": 10**3, "million": 10**6, "billion": 10**9, "trillion": 10**12,
           "cent": 100, "cents": 100, "mille": 1000, "millions": 10**6, "milliard": 10**9, "milliards": 10**9}


def words2num(s) -> int:
    """« forty-two » / « minus three hundred and five » / « quatre-vingt-dix-sept » -> entier."""
    words = re.findall(r"[a-zà-ÿ]+", str(s).lower().replace("-", " "))
    total, cur, neg, seen = 0, 0, False, False
    for w in words:
        if w in ("minus", "negative", "moins"):
            neg = True
        elif w in ("and", "et"):
            continue
        elif w in _EN_UNITS:
            cur += _EN_UNITS[w]; seen = True
        elif w in _EN_TENS:
            cur += _EN_TENS[w]; seen = True
        elif w in _FR_UNITS:
            v = _FR_UNITS[w]
            # quatre-vingt(s) = 4 * 20
            cur = cur * 20 if v == 20 and cur == 4 else cur + v
            seen = True
        elif w in _SCALES:
            sc = _SCALES[w]
            if sc == 100:
                cur = (cur or 1) * 100
            else:
                total += (cur or 1) * sc
                cur = 0
            seen = True
    if not seen:
        raise ValueError(f"aucun nombre en lettres dans « {s} »")
    n = total + cur
    return -n if neg else n


def num2words(n) -> str:
    """Entier -> anglais (« one hundred twenty-three »)."""
    n = int(n)
    if n < 0:
        return "minus " + num2words(-n)
    units = list(_EN_UNITS)
    tens = ["", ""] + list(_EN_TENS)
    if n < 20:
        return units[n]
    if n < 100:
        return tens[n // 10] + ("-" + units[n % 10] if n % 10 else "")
    if n < 1000:
        return units[n // 100] + " hundred" + (" " + num2words(n % 100) if n % 100 else "")
    for val, name in ((10**12, "trillion"), (10**9, "billion"), (10**6, "million"), (1000, "thousand")):
        if n >= val:
            return num2words(n // val) + " " + name + (" " + num2words(n % val) if n % val else "")
    return str(n)


# ── romains, morse, chiffrements simples ───────────────────────────────
_ROMAN = [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"),
          (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]


def roman(n) -> str:
    n = int(n)
    if not 0 < n < 400000:
        raise ValueError("chiffres romains : 1 à 399999")
    out = ""
    for v, sym in _ROMAN:
        while n >= v:
            out += sym; n -= v
    return out


def unroman(s) -> int:
    vals = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100, "D": 500, "M": 1000}
    s = str(s).strip().upper()
    total = 0
    for i, c in enumerate(s):
        v = vals[c]
        total += -v if i + 1 < len(s) and vals[s[i + 1]] > v else v
    return total


_MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....",
    "I": "..", "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.",
    "Q": "--.-", "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--",
    "?": "..--..", "'": ".----.", "!": "-.-.--", "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...",
    ":": "---...", ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-", '"': ".-..-.",
    "@": ".--.-.", "{": "-.--.", "}": "-.--.-",
}
_UNMORSE = {v: k for k, v in reversed(list(_MORSE.items()))}


def morse(s) -> str:
    return " / ".join(" ".join(_MORSE.get(c, "?") for c in w) for w in str(s).upper().split())


def unmorse(s) -> str:
    s = str(s).replace("_", "-").replace("·", ".").replace("−", "-")
    words = re.split(r"\s*/\s*|\s{3,}|\|", s.strip())
    return " ".join("".join(_UNMORSE.get(c, "?") for c in w.split()) for w in words if w.strip())


def caesar(s, k) -> str:
    k = int(k) % 26
    out = []
    for c in str(s):
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + k) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + k) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


def rot13(s) -> str:
    return caesar(s, 13)


def rot47(s) -> str:
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in str(s))


def atbash(s) -> str:
    return "".join(chr(219 - ord(c)) if c.islower() and c.isascii() else
                   chr(155 - ord(c)) if c.isupper() and c.isascii() else c for c in str(s))


def vigenere(s, key, decrypt=0) -> str:
    key = [ord(c.lower()) - 97 for c in str(key) if c.isalpha()]
    if not key:
        raise ValueError("clé vide")
    out, i = [], 0
    for c in str(s):
        if c.isascii() and c.isalpha():
            k = -key[i % len(key)] if decrypt else key[i % len(key)]
            base = 97 if c.islower() else 65
            out.append(chr((ord(c) - base + k) % 26 + base)); i += 1
        else:
            out.append(c)
    return "".join(out)


def xorstr(s, key) -> str:
    """XOR texte/octets avec une clé (texte, octets ou entier 0-255) -> texte latin1."""
    data = s if isinstance(s, bytes) else str(s).encode("latin1")
    k = bytes([key]) if isinstance(key, int) else key if isinstance(key, bytes) else str(key).encode("latin1")
    return bytes(b ^ k[i % len(k)] for i, b in enumerate(data)).decode("latin1")


# ── hash / encodages ───────────────────────────────────────────────────
def _b(s) -> bytes:
    return s if isinstance(s, bytes) else str(s).encode("utf-8")


def md5(s): return hashlib.md5(_b(s)).hexdigest()
def sha1(s): return hashlib.sha1(_b(s)).hexdigest()
def sha256(s): return hashlib.sha256(_b(s)).hexdigest()
def sha512(s): return hashlib.sha512(_b(s)).hexdigest()
def crc32(s): return zlib.crc32(_b(s)) & 0xFFFFFFFF
def b32(s): return base64.b32encode(_b(s)).decode()
def unb32(s): return base64.b32decode(str(s) + "=" * (-len(str(s)) % 8)).decode("latin1")
def b85(s): return base64.b85encode(_b(s)).decode()
def unb85(s): return base64.b85decode(str(s)).decode("latin1")
def urlenc(s):
    from urllib.parse import quote
    return quote(str(s), safe="")
def urldec(s):
    from urllib.parse import unquote
    return unquote(str(s))
def tobin8(s): return " ".join(format(b, "08b") for b in _b(s))
def frombin8(s):
    bits = re.sub(r"[^01]", "", str(s))
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - len(bits) % 8, 8)).decode("latin1")
def texthex(s): return _b(s).hex()
def unhextext(s): return bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", str(s))).decode("latin1")


# ── bases ──────────────────────────────────────────────────────────────
_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


def tobase(n, b) -> str:
    n, b = int(n), int(b)
    if not 2 <= b <= 36:
        raise ValueError("base de 2 à 36")
    if n == 0:
        return "0"
    neg, n = n < 0, abs(n)
    out = []
    while n:
        n, r = divmod(n, b)
        out.append(_DIGITS[r])
    return ("-" if neg else "") + "".join(reversed(out))


def frombase(s, b) -> int:
    return int(str(s).strip(), int(b))


# ── arithmétique : premiers, factorisation, suites ─────────────────────
def isprime(n) -> bool:
    n = int(n)
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2; r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def nextprime(n) -> int:
    n = int(n) + 1
    while not isprime(n):
        n += 1
    return n


def prevprime(n) -> int:
    n = int(n) - 1
    while n >= 2 and not isprime(n):
        n -= 1
    if n < 2:
        raise ValueError("pas de premier avant 2")
    return n


def _pollard(n: int) -> int:
    if n % 2 == 0:
        return 2
    while True:
        x = y = random.randrange(2, n)
        c, d = random.randrange(1, n), 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d


def factor(n) -> list:
    """Facteurs premiers (avec répétition), triés. Pollard rho : rapide
    jusqu'à ~40 chiffres."""
    n = int(n)
    if n < 2:
        return []
    out, stack = [], [n]
    for p in (2, 3, 5, 7, 11, 13):
        while stack[0] % p == 0 and stack[0] > 1:
            out.append(p); stack[0] //= p
    stack = [m for m in stack if m > 1]
    while stack:
        m = stack.pop()
        if isprime(m):
            out.append(m); continue
        d = _pollard(m)
        stack += [d, m // d]
    return sorted(out)


def phi(n) -> int:
    n = int(n)
    r = n
    for p in set(factor(n)):
        r -= r // p
    return r


def divisors(n) -> list:
    n = int(n)
    ds = {1}
    for p in factor(n):
        ds |= {d * p for d in ds}
    return sorted(ds)


def fib(n) -> int:
    n = int(n)
    if n > 200000:
        raise ValueError("fib : n trop grand")
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a


def crt(remainders, moduli) -> int:
    x, m = 0, 1
    for r, mi in zip(remainders, moduli):
        r, mi = int(r), int(mi)
        g = math.gcd(m, mi)
        if (r - x) % g:
            raise ValueError("CRT sans solution")
        t = ((r - x) // g * pow(m // g, -1, mi // g)) % (mi // g)
        x += m * t
        m = m * mi // g
    return x % m


# ── expressions et opérateurs pris dans le texte ───────────────────────
_OPS_WORDS = [
    (r"\bdivided\s+by\b|\bdivisé\s+par\b|÷|:(?=\s*-?\d)", "/"),
    (r"\btimes\b|\bmultiplied\s+by\b|\bfois\b|×|\bx\b(?=\s*[-(\d])", "*"),
    (r"\bplus\b|\badded\s+to\b", "+"),
    (r"\bminus\b|\bmoins\b|−", "-"),
    (r"\bmodulo\b|\bmod\b", "%"),
    (r"\bto\s+the\s+power\s+of\b|\bpuissance\b|\^", "**"),
]


def normalize_expr(s) -> str:
    """« 12 × 3 − 4 », « 5 times 6 », « 7 mod 3 », « 2^10 » -> syntaxe Python."""
    t = str(s)
    for pat, rep in _OPS_WORDS:
        t = re.sub(pat, f" {rep} ", t, flags=re.I)
    t = re.sub(r"[=?]\s*$", "", t.strip())
    return t


_OP_TABLE = {
    "+": "+", "plus": "+", "-": "-", "−": "-", "minus": "-", "moins": "-",
    "*": "*", "x": "*", "×": "*", "·": "*", "times": "*", "fois": "*", "multiplied by": "*",
    "/": "/", "÷": "/", ":": "/", "divided by": "/", "divisé par": "/",
    "//": "//", "%": "%", "mod": "%", "modulo": "%", "^": "**", "**": "**", "puissance": "**",
}


def op(a, sym, b):
    """Applique l'opérateur `sym` lu dans la question (« + », « x », « times »...)."""
    from .calc import evaluate  # import tardif (calc importe ce module)
    k = re.sub(r"\s+", " ", str(sym).strip().lower())
    if k not in _OP_TABLE:
        raise ValueError(f"opérateur inconnu : {sym!r}")
    return evaluate(f"__a {_OP_TABLE[k]} __b", {"__a": a, "__b": b})


def calc(s):
    """Évalue une expression écrite dans la question (« (3 + 4) × 12 - 7 »)
    avec le même évaluateur sûr que les formules."""
    from .calc import evaluate
    return evaluate(normalize_expr(s))


# ── listes / texte ─────────────────────────────────────────────────────
def nums(s) -> list:
    """Tous les entiers d'un texte, dans l'ordre."""
    return [int(x) for x in re.findall(r"-?\d+", str(s))]


def floats(s) -> list:
    return [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", str(s))]


def words(s) -> list:
    return re.findall(r"\S+", str(s))


def join(lst, sep=" ") -> str:
    from .calc import format_result
    return str(sep).join(format_result(x) for x in lst)


def prod(lst):
    return math.prod(lst)


def mean(lst):
    return statistics.mean(lst)


def median(lst):
    return statistics.median(lst)


def mode(lst):
    return statistics.mode(lst)


def unique(lst) -> list:
    seen, out = set(), []
    for x in lst:
        if x not in seen:
            seen.add(x); out.append(x)
    return out


def count(s, sub) -> int:
    return (s if isinstance(s, (list, tuple)) else str(s)).count(sub)


def lcount(s, sub) -> int:
    """Nombre d'occurrences, sans tenir compte de la casse."""
    return str(s).lower().count(str(sub).lower())


# ── octets (pwn) ───────────────────────────────────────────────────────
def _pack(fmt_little: str, fmt_big: str, x, endian="little") -> bytes:
    fmt = fmt_big if str(endian).lower().startswith("b") else fmt_little
    size = struct.calcsize(fmt)
    return struct.pack(fmt, int(x) & ((1 << (8 * size)) - 1))


def p8(x, endian="little"): return _pack("<B", ">B", x, endian)
def p16(x, endian="little"): return _pack("<H", ">H", x, endian)
def p32(x, endian="little"): return _pack("<I", ">I", x, endian)
def p64(x, endian="little"): return _pack("<Q", ">Q", x, endian)


def _unpack(b, size, endian):
    b = b if isinstance(b, bytes) else str(b).encode("latin1")
    b = b[:size].ljust(size, b"\0")
    return int.from_bytes(b, "big" if str(endian).lower().startswith("b") else "little")


def u32(b, endian="little"): return _unpack(b, 4, endian)
def u64(b, endian="little"): return _unpack(b, 8, endian)


def unhex(s) -> bytes:
    return binascii.unhexlify(re.sub(r"[^0-9a-fA-F]", "", str(s)))


def enhex(b) -> str:
    return (b if isinstance(b, bytes) else str(b).encode("latin1")).hex()


def tobytes(s) -> bytes:
    return s if isinstance(s, bytes) else str(s).encode("latin1")


def text(b) -> str:
    return b.decode("latin1") if isinstance(b, bytes) else str(b)


def cyclic(n) -> bytes:
    n = int(n)
    if n > 100000:
        raise ValueError("cyclic : 100000 max")
    return _cyclic(n).encode()


def cyclic_find(x) -> int:
    if isinstance(x, int):
        x = x.to_bytes(4, "little")
    return _cyclic_find(x.decode("latin1") if isinstance(x, bytes) else str(x))


HELPERS = {name: obj for name, obj in dict(globals()).items()
           if callable(obj) and not name.startswith("_") and getattr(obj, "__module__", "") == __name__}
