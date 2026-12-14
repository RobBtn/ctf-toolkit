"""Règles Prog : « quand la question ressemble à ça, réponds ça ».

Une règle = un déclencheur (regex, facultatif), des variables (une regex
chacune, dernière correspondance ou toutes), et soit une formule (calc.py),
soit un script Python (prog_worker.py). Plusieurs règles couvrent les
challenges qui mélangent les types de questions (calcul, puis texte à
inverser, puis base64...), ou qui ont un menu à passer avant.

Module pur (sans FastAPI) : réutilisé tel quel par les solve.py exportés.
"""
from __future__ import annotations

import base64
import re
import urllib.parse

from .calc import CalcError, evaluate, format_result, to_wire


def _fmt_int(s: str) -> str:
    m = re.search(r"-?\d+", s)
    return str(int(m.group())) if m else s


# Remise en forme d'un bloc capturé (chaîne -> chaîne), appliquée juste après
# la capture : la valeur nommée est déjà transformée quand la formule l'utilise
# ou quand on l'envoie telle quelle.
FORMATS = {
    "": lambda s: s,
    "base64": lambda s: base64.b64encode(s.encode("latin1")).decode(),
    "base64_decode": lambda s: base64.b64decode(s + "=" * (-len(s) % 4)).decode("latin1"),
    "hex": lambda s: s.encode("latin1").hex(),
    "unhex": lambda s: bytes.fromhex(re.sub(r"\s", "", s)).decode("latin1"),
    "reverse": lambda s: s[::-1],
    "upper": lambda s: s.upper(),
    "lower": lambda s: s.lower(),
    "strip": lambda s: s.strip(),
    "int": _fmt_int,
    "urlenc": lambda s: urllib.parse.quote(s),
    "urldec": lambda s: urllib.parse.unquote(s),
}


def apply_format(value, fmt: str):
    """Applique une remise en forme à une valeur (ou à chaque élément d'une
    liste pour une capture "toutes les correspondances")."""
    fn = FORMATS.get(fmt or "")
    if fn is None or not fmt:
        return value
    try:
        return [fn(x) for x in value] if isinstance(value, list) else fn(value)
    except Exception as e:  # noqa: BLE001
        raise CalcError(f"remise en forme « {fmt} » impossible : {e}") from None


def extract_vars(text: str, specs: list[dict]) -> tuple[dict, list[str]]:
    """Applique chaque regex sur `text`. Par défaut garde la DERNIÈRE
    correspondance (la question en cours, pas une ancienne) ; avec
    "all": true, la liste de toutes les correspondances. Un bloc peut porter
    un "format" (base64, hex, reverse, upper...) appliqué après la capture."""
    values, missing = {}, []
    for v in specs or []:
        name, rx = (v.get("name") or "").strip(), v.get("regex") or ""
        if not name or not rx:
            continue
        try:
            matches = list(re.finditer(rx, text))
        except re.error as e:
            raise CalcError(f"regex de {name} invalide : {e}") from None
        if not matches:
            missing.append(name)
            continue
        grab = (lambda m: m.group(1) if m.groups() else m.group(0))
        raw = [grab(m) for m in matches] if v.get("all") else grab(matches[-1])
        values[name] = apply_format(raw, v.get("format") or "")
    return values, missing


def choose_rule(text: str, rules: list[dict]) -> tuple[str, int, dict, list[str]]:
    """Première règle applicable au texte reçu.
    ("go", i, valeurs, [])        -> répondre avec la règle i
    ("wait", i, valeurs, manq.)   -> règle i déclenchée mais question incomplète
    ("none", -1, {}, [])          -> aucune règle ne correspond (encore)"""
    for i, r in enumerate(rules):
        if not r.get("enabled", True):
            continue
        trig = (r.get("trigger") or "").strip()
        if trig:
            try:
                if not re.search(trig, text):
                    continue
            except re.error as e:
                raise CalcError(f"déclencheur de la règle {i + 1} invalide : {e}") from None
        values, missing = extract_vars(text, r.get("vars") or [])
        if missing:
            if trig:
                return "wait", i, values, missing
            continue
        if not trig and not (r.get("vars") or []) and r.get("mode") not in ("script", "scraper"):
            continue  # règle vide : ne répond jamais à n'importe quoi
        return "go", i, values, []
    return "none", -1, {}, []


def formula_answer(rule: dict, values: dict) -> tuple[bytes, str]:
    """(octets à envoyer, texte affiché) pour une règle en mode formule."""
    res = evaluate(rule.get("formula") or "", values)
    raw, shown = to_wire(res), format_result(res)
    if rule.get("newline", True):
        raw += b"\n"
    return raw, shown
