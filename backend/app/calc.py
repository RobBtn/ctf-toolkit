"""Évaluateur de formules sûr pour les challenges de prog (« combien font
a * b ? », « racine carrée de n », « renvoie n en hexadécimal »...).

- Entiers Python : précision illimitée (un produit de deux nombres à 12
  chiffres reste exact, contrairement au Number de JavaScript, faux
  au-delà de 2**53).
- Jamais d'eval() : l'expression est analysée en AST, et seuls les nœuds et
  fonctions de la liste blanche ci-dessous sont acceptés.
- Garde-fous contre les calculs démesurés (puissances, factorielles,
  répétitions de chaînes).
"""
from __future__ import annotations

import ast
import base64
import math
import operator
import re

from .calc_helpers import HELPERS

MAX_POW_EXP = 100_000
MAX_INT_BITS = 1_000_000
MAX_FACT = 5_000
MAX_STR = 1_000_000


class CalcError(ValueError):
    pass


def _iroot(n: int, k: int) -> int:
    """Racine k-ième entière (arrondie vers le bas) d'un entier positif."""
    if n < 0:
        if k % 2 == 0:
            raise CalcError("racine paire d'un nombre négatif")
        return -_iroot(-n, k)
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            return x
        x = y


def _num(v):
    """Convertit une valeur extraite (texte) en nombre quand c'est possible."""
    if isinstance(v, (list, tuple)):
        return [_num(x) for x in v]
    if isinstance(v, str):
        t = v.strip().replace("_", "")
        if re.fullmatch(r"[+-]?\d+", t):
            return int(t)
        if re.fullmatch(r"[+-]?\d*\.\d+(e[+-]?\d+)?|[+-]?\d+e[+-]?\d+", t, re.I):
            return float(t)
        if re.fullmatch(r"0x[0-9a-f]+", t, re.I):
            return int(t, 16)
        if re.fullmatch(r"0b[01]+", t, re.I):
            return int(t, 2)
    return v


def _fact(n):
    n = int(n)
    if n > MAX_FACT:
        raise CalcError(f"factorielle trop grande (max {MAX_FACT})")
    return math.factorial(n)


def _b64d(s):
    return base64.b64decode(str(s) + "=" * (-len(str(s)) % 4)).decode("latin1")


FUNCS = {
    # racines / puissances
    "sqrt": lambda x: math.isqrt(x) if isinstance(x, int) and math.isqrt(x) ** 2 == x else math.sqrt(x),
    "isqrt": lambda x: math.isqrt(int(x)),
    "cbrt": lambda x: _iroot(x, 3) if isinstance(x, int) and _iroot(x, 3) ** 3 == x else math.copysign(abs(x) ** (1 / 3), x),
    "iroot": lambda x, k: _iroot(int(x), int(k)),
    "pow": lambda a, b, m=None: pow(a, b, m) if m is not None else _pow(a, b),
    "exp": math.exp, "log": math.log, "log2": math.log2, "log10": math.log10,
    # arrondis
    "abs": abs, "round": round, "floor": math.floor, "ceil": math.ceil, "trunc": math.trunc,
    "int": lambda x, base=10: int(x, base) if isinstance(x, str) else int(x),
    "float": float,
    # arithmétique
    "gcd": math.gcd, "lcm": math.lcm, "factorial": _fact, "fact": _fact,
    "min": min, "max": max, "sum": lambda *a: sum(a[0]) if len(a) == 1 and isinstance(a[0], (list, tuple)) else sum(a),
    "divmod": divmod, "comb": math.comb, "perm": math.perm,
    "invmod": lambda a, m: pow(a, -1, m),
    # trigo
    "sin": math.sin, "cos": math.cos, "tan": math.tan, "asin": math.asin, "acos": math.acos,
    "atan": math.atan, "atan2": math.atan2, "degrees": math.degrees, "radians": math.radians,
    "hypot": math.hypot,
    # bases / texte
    "hex": lambda x: format(int(x), "x"), "bin": lambda x: format(int(x), "b"), "oct": lambda x: format(int(x), "o"),
    "fromhex": lambda s: int(str(s), 16), "frombin": lambda s: int(str(s), 2),
    "chr": lambda x: chr(int(x)), "ord": lambda s: ord(str(s)[0]),
    "str": str, "len": lambda s: len(str(s)) if not isinstance(s, (list, tuple)) else len(s),
    "rev": lambda s: str(s)[::-1], "upper": lambda s: str(s).upper(), "lower": lambda s: str(s).lower(),
    "b64": lambda s: base64.b64encode(str(s).encode("latin1")).decode(), "unb64": _b64d,
    "digits": lambda x: sum(int(c) for c in str(abs(int(x)))),
    "sorted": lambda x, rev=0: sorted(x, reverse=bool(rev)),
    "reversed": lambda x: list(x)[::-1] if isinstance(x, (list, tuple)) else str(x)[::-1],
    "list": list, "range": lambda *a: list(range(*a)) if len(range(*a)) <= 1_000_000 else (_ for _ in ()).throw(CalcError("range trop grand")),
    "split": lambda s, sep=None: str(s).split(sep), "replace": lambda s, a, b: str(s).replace(str(a), str(b)),
    "strip": lambda s, chars=None: str(s).strip(chars), "title": lambda s: str(s).title(),
    "zfill": lambda s, n: str(s).zfill(int(n)), "num": lambda s: _num(s),
    "bytes": lambda x: bytes(x) if isinstance(x, (list, tuple)) else str(x).encode("latin1"),
}
# fonctions de calc_helpers (texte, crypto, premiers, octets...) ; celles
# définies ci-dessus gardent la priorité
FUNCS = {**HELPERS, **FUNCS}
CONSTS = {"pi": math.pi, "e": math.e, "tau": math.tau}


def _pow(a, b):
    if isinstance(b, int) and abs(b) > MAX_POW_EXP:
        raise CalcError(f"exposant trop grand (max {MAX_POW_EXP})")
    if isinstance(a, int) and isinstance(b, int) and b > 0 and a not in (0, 1, -1):
        if abs(a).bit_length() * b > MAX_INT_BITS:
            raise CalcError("résultat trop grand")
    return operator.pow(a, b)


def _mul(a, b):
    if isinstance(a, (str, bytes, list)) or isinstance(b, (str, bytes, list)):
        n = b if isinstance(a, (str, bytes, list)) else a
        if isinstance(n, int) and n * len(a if isinstance(a, (str, bytes, list)) else b) > MAX_STR:
            raise CalcError("chaîne trop longue")
    return operator.mul(a, b)


def _div(a, b):
    # 10 / 2 -> 5 (entier) plutôt que 5.0 : ce qu'attend un serveur de prog
    if isinstance(a, int) and isinstance(b, int) and b != 0 and a % b == 0:
        return a // b
    return operator.truediv(a, b)


BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: _mul, ast.Div: _div,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: _pow,
    ast.BitXor: operator.xor, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
    ast.LShift: lambda a, b: a << b if b <= MAX_INT_BITS else (_ for _ in ()).throw(CalcError("décalage trop grand")),
    ast.RShift: operator.rshift,
}
UNOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert, ast.Not: operator.not_}
CMPOPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
          ast.Gt: operator.gt, ast.GtE: operator.ge}


def evaluate(expr: str, variables: dict | None = None):
    """Évalue `expr` avec les variables données (valeurs texte converties
    en nombres quand elles en ont l'air). Lève CalcError si refusé."""
    expr = (expr or "").strip()
    if not expr:
        raise CalcError("formule vide")
    if len(expr) > 2000:
        raise CalcError("formule trop longue")
    env = {k: _num(v) for k, v in (variables or {}).items()}
    # ^ écrit par habitude pour « puissance » : on le traite comme ** (le
    # xor reste accessible via xor(a, b))
    expr_py = re.sub(r"""("[^"]*"|'[^']*')|\^""", lambda m: m.group(1) or "**", expr)
    try:
        tree = ast.parse(expr_py, mode="eval")
    except SyntaxError as e:
        raise CalcError(f"syntaxe invalide : {e.msg}") from None

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str, bytes)):
            return node.value
        if isinstance(node, ast.Subscript):
            base = ev(node.value)
            sl = node.slice
            if isinstance(sl, ast.Slice):
                return base[slice(ev(sl.lower) if sl.lower else None,
                                  ev(sl.upper) if sl.upper else None,
                                  ev(sl.step) if sl.step else None)]
            return base[ev(sl)]
        if isinstance(node, ast.BoolOp):
            vals = [ev(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return all(vals) and vals[-1]
            return next((v for v in vals if v), vals[-1])
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if node.id in CONSTS:
                return CONSTS[node.id]
            raise CalcError(f"variable inconnue : {node.id}")
        if isinstance(node, ast.BinOp) and type(node.op) in BINOPS:
            return BINOPS[type(node.op)](ev(node.left), ev(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in UNOPS:
            return UNOPS[type(node.op)](ev(node.operand))
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in CMPOPS:
            return CMPOPS[type(node.ops[0])](ev(node.left), ev(node.comparators[0]))
        if isinstance(node, ast.IfExp):
            return ev(node.body) if ev(node.test) else ev(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple)):
            return [ev(e) for e in node.elts]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords:
            name = node.func.id
            if name == "xor":
                a, b = (ev(x) for x in node.args)
                return a ^ b
            if name not in FUNCS:
                raise CalcError(f"fonction inconnue : {name}")
            return FUNCS[name](*[ev(a) for a in node.args])
        raise CalcError(f"élément non autorisé dans la formule : {type(node).__name__}")

    try:
        return ev(tree)
    except CalcError:
        raise
    except (ArithmeticError, ValueError, TypeError, OverflowError) as e:
        raise CalcError(str(e)) from None


def format_result(v) -> str:
    """Le texte envoyé au serveur : entier tel quel, flottant sans zéros
    inutiles (5.0 -> 5), liste séparée par des espaces, octets en latin1
    (to_wire() les envoie tels quels)."""
    if isinstance(v, bytes):
        return v.decode("latin1")
    if isinstance(v, bool):
        return str(v)
    if isinstance(v, float):
        if v.is_integer() and abs(v) < 1e16:
            return str(int(v))
        return repr(v)
    if isinstance(v, (list, tuple)):
        return " ".join(format_result(x) for x in v)
    return str(v)


def to_wire(v) -> bytes:
    """Ce qui part réellement sur le socket : octets tels quels, le reste
    en texte (latin1 si possible, sinon UTF-8)."""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    t = format_result(v)
    try:
        return t.encode("latin1")
    except UnicodeEncodeError:
        return t.encode("utf-8")
