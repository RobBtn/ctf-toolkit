"""Exécute les scripts Python des règles Prog (mode « script ») dans un
process à part : un script qui boucle à l'infini ou plante ne bloque pas
le serveur (le parent le tue après un délai et en relance un neuf).

Ces scripts sont écrits par l'utilisateur lui-même dans l'interface, sur
sa propre machine (comme un solve.py). Le texte du challenge ne leur
arrive qu'en DONNÉE (paramètre `q`), jamais comme code.

Protocole : une requête JSON par ligne sur stdin
    {"code": "...", "q": "texte reçu", "v": {"a": "12", ...}}
une réponse JSON par ligne sur stdout
    {"ok": true, "none": false, "b64": "...", "shown": "..."}
    {"ok": false, "error": "...", "trace": "..."}
Le script définit `def reponse(q, v):` (ou `solve`) et renvoie texte,
nombre, liste ou octets ; `None` = « pas encore, attends la suite ».
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import calc as _calc  # noqa: E402
from app.calc_helpers import HELPERS  # noqa: E402


def _namespace() -> dict:
    import base64 as _b64, binascii, collections, functools, hashlib, itertools, math, re, string, struct, zlib  # noqa: E401
    ns = {
        "__name__": "regle", "re": re, "math": math, "base64": _b64, "hashlib": hashlib,
        "itertools": itertools, "functools": functools, "collections": collections,
        "string": string, "struct": struct, "binascii": binascii, "zlib": zlib,
        "evaluate": _calc.evaluate, "fmt": _calc.format_result,
    }
    import builtins
    # fonctions des formules (rev, unb64, isqrt, sqrt...) -- sauf celles qui
    # masqueraient un builtin Python (hex, int, str, len, list...) : dans un
    # script, ces noms gardent leur sens Python habituel
    ns.update({k: f for k, f in _calc.FUNCS.items() if not hasattr(builtins, k)})
    ns.update(HELPERS)
    # fx.hex(...), fx.div(...) : la version « formule » d'une fonction que
    # Python masque (hex sans 0x, division entière quand elle tombe juste...).
    # Le script généré depuis les blocs s'en sert pour donner le même résultat.
    import types
    ns["fx"] = types.SimpleNamespace(**_calc.FUNCS, div=_calc._div, mul=_calc._mul)
    return ns


_cache: dict[str, dict] = {}


def run(req: dict) -> dict:
    code = req.get("code") or ""
    ns = _cache.get(code)
    if ns is None:
        ns = _namespace()
        exec(compile(code, "<règle>", "exec"), ns)  # code écrit par l'utilisateur (local)
        _cache.clear()
        _cache[code] = ns
    fn = ns.get("reponse") or ns.get("solve") or ns.get("answer")
    if not callable(fn):
        return {"ok": False, "error": "le script doit définir def reponse(q, v):"}
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        res = fn(req.get("q", ""), dict(req.get("v") or {}))
    logs = out.getvalue()[-2000:]
    if res is None:
        return {"ok": True, "none": True, "logs": logs}
    raw = _calc.to_wire(res)
    return {"ok": True, "none": False, "b64": base64.b64encode(raw).decode(),
            "shown": _calc.format_result(res)[:2000], "logs": logs}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = run(json.loads(line))
        except Exception as e:  # noqa: BLE001
            tb = traceback.format_exc(limit=6)
            resp = {"ok": False, "error": f"{type(e).__name__}: {e}", "trace": tb[-2000:]}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
