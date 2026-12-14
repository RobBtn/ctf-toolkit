"""Règle « Scraper HTML » (Prog) — challenges type Root-Me « Apprentice
Scrapper ».

Le service TCP pose en boucle une question JSON :
    Question n°N:
    {"url": "http://ctfXX.root-me.org:8000/<page>", "cookie": {"random": "123456"}, "question": "..."}
La réponse n'est PAS dans le flux : il faut aller charger la page (avec le
cookie donné, qui change son contenu), parser le HTML, et répondre sur une
ligne, vite :
    {"solution": "<réponse>"}\\n

Ce module est PUR (ni réseau ni FastAPI) : le GET HTTP est fait par le
routeur pwn.py, qui appelle `solve(html, question)`. Tout le reste
(détection de la question, n° de salle, mise en forme de la réponse) est ici
et couvert par des tests unitaires.
"""
from __future__ import annotations

import json
import re

# ── Grammaire des questions (portée de l'implémentation de référence) ────
Q1 = re.compile(
    r"What's the (?:(?P<rel>first|last) child's )?(?P<prop>[\w-]+)(?: value)? "
    r"of (?:the element )?(?P<tag>[\w-]+) with (?P<attr>[\w-]+)=(?P<val>[^?\s]+)\?"
)
Q2 = re.compile(
    r"What's the (?P<tag>[\w-]+)'s (?P<prop>[\w-]+)(?: value)? "
    r"with (?P<attr>[\w-]+)=(?P<val>[^?\s]+)\?"
)
QP = re.compile(r"What's the page (?P<prop>[\w-]+)\?")

# un attribut multi-mots (ex: class="a b c") : la consigne du serveur est de
# renvoyer le jeton qui ressemble à un identifiant aléatoire de 10 caractères.
_TOKEN10 = re.compile(r"^[A-Za-z0-9]{10}$")

DEFAULT_DETECT = r'\{"url".*\}\s*$'
DEFAULT_SOLUTION_FORMAT = '{"solution": "%s"}'


class UnhandledQuestion(Exception):
    """Question dont le type n'est pas géré : on ne répond pas, on la montre
    et on arrête la réponse automatique pour que l'utilisateur ajoute le cas."""
    def __init__(self, question: str, detail: str = ""):
        self.question = question
        self.detail = detail
        super().__init__(detail or f"question non gérée : {question}")


def _soup(html: str):
    try:
        from bs4 import BeautifulSoup
    except ImportError as e:  # pragma: no cover
        raise UnhandledQuestion("", "BeautifulSoup (paquet beautifulsoup4) non installé — "
                                    "lance scripts/setup.sh ou `pip install beautifulsoup4`") from e
    return BeautifulSoup(html or "", "html.parser")


def _attr_value(el, prop: str) -> str:
    """Valeur d'un attribut ; si plusieurs mots, le jeton de 10 caractères
    alphanumériques (consigne du serveur), sinon la valeur telle quelle."""
    v = el.get(prop)
    if v is None:
        return None
    toks = v if isinstance(v, list) else str(v).split()
    if len(toks) > 1:
        for t in toks:
            if _TOKEN10.match(t):
                return t
        return " ".join(toks)
    return toks[0] if toks else ""


def _child_elements(el) -> list:
    from bs4 import Tag
    return [c for c in el.children if isinstance(c, Tag)]


def _find(soup, tag: str, attr: str, val: str):
    from bs4 import Tag
    for el in soup.find_all(tag):
        if not isinstance(el, Tag):
            continue
        av = el.get(attr)
        if av is None:
            continue
        if isinstance(av, list):
            if val in av or val == " ".join(av):
                return el
        elif str(av) == val:
            return el
    return None


def _resolve_prop(el, prop: str, question: str) -> str:
    pl = prop.lower()
    if pl == "tag":
        return el.name.lower()
    if pl == "innerhtml":
        return el.decode_contents().strip()
    if pl == "text":
        return el.get_text().strip()
    v = _attr_value(el, prop)
    if v is None:
        raise UnhandledQuestion(question, f"l'élément n'a pas d'attribut « {prop} »")
    return v


def solve(html: str, question: str) -> str:
    """Calcule la réponse à une question Apprentice-Scrapper à partir du HTML
    de la page. Lève UnhandledQuestion si le type n'est pas géré."""
    q = (question or "").strip()
    soup = _soup(html)

    m = QP.search(q)
    if m:
        prop = m.group("prop").lower()
        if prop == "description":
            meta = soup.find("meta", attrs={"name": "description"})
            return (meta.get("content") or "").strip() if meta else ""
        if prop == "title":
            t = soup.find("title")
            return t.get_text().strip() if t else ""
        raise UnhandledQuestion(q, f"propriété de page non gérée : {prop}")

    m = Q1.search(q)
    if m:
        d = m.groupdict()
        el = _find(soup, d["tag"].lower(), d["attr"], d["val"])
        if el is None:
            raise UnhandledQuestion(q, f"élément <{d['tag']} {d['attr']}={d['val']}> introuvable")
        if d.get("rel"):
            kids = _child_elements(el)
            if not kids:
                raise UnhandledQuestion(q, "l'élément n'a aucun enfant élément")
            el = kids[0] if d["rel"] == "first" else kids[-1]
        return _resolve_prop(el, d["prop"], q)

    m = Q2.search(q)
    if m:
        d = m.groupdict()
        el = _find(soup, d["tag"].lower(), d["attr"], d["val"])
        if el is None:
            raise UnhandledQuestion(q, f"élément <{d['tag']} {d['attr']}={d['val']}> introuvable")
        return _resolve_prop(el, d["prop"], q)

    raise UnhandledQuestion(q, "aucun motif de question reconnu")


# ── Détection de la question dans le flux TCP (tampon multi-morceaux) ────
def parse_question(buffer: str, detect: str | None = None) -> dict | None:
    """Cherche la DERNIÈRE ligne JSON {"url"...} dans le tampon reçu depuis la
    dernière réponse, et la décode. None si incomplète/absente."""
    rx = re.compile(detect or DEFAULT_DETECT, re.MULTILINE)
    matches = list(rx.finditer(buffer or ""))
    if not matches:
        return None
    m = matches[-1]
    raw = (m.group(1) if m.groups() else m.group(0)).strip()
    try:
        obj = json.loads(raw)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) and "url" in obj else None


def room_from_host(host: str) -> str:
    """Numéro de salle déduit de l'hôte de connexion (ctf10... -> « 10 »)."""
    m = re.search(r"ctf0*(\d+)", host or "", re.I)
    return m.group(1) if m else ""


def apply_room(url: str, room: str) -> str:
    """Remplace « XX » (ou ctfXX) dans l'URL par le numéro de salle."""
    if not room:
        return url
    return (url or "").replace("XX", room)


def cookie_header(cookie) -> str:
    """Transforme {"random": "123456"} en en-tête « random=123456 »."""
    if not cookie:
        return ""
    if isinstance(cookie, str):
        return cookie
    return "; ".join(f"{k}={v}" for k, v in cookie.items())


def format_solution(fmt: str, answer: str) -> str:
    """Construit la ligne de réponse. Le format par défaut produit un vrai
    JSON correctement échappé ; un format personnalisé fait un simple %s."""
    fmt = (fmt or DEFAULT_SOLUTION_FORMAT).strip()
    if fmt == DEFAULT_SOLUTION_FORMAT:
        return json.dumps({"solution": answer}, ensure_ascii=False)
    return fmt.replace("%s", answer)
