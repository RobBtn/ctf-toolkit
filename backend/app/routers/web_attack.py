"""Outils web pour CTF : recon rapide, fuzzing, sqlmap, et pont optionnel
vers Caido (si lancé en local avec son API activée). Prévu pour cibler les
services fournis par le challenge (host/port/URL de l'énoncé) — pas pour
scanner des cibles tierces.
"""
from __future__ import annotations

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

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
}


@router.get("/wordlists")
def wordlists():
    from pathlib import Path
    return {k: v for k, v in COMMON_WORDLISTS.items() if Path(v).exists()} | (
        {"rockyou": find_rockyou()} if find_rockyou() else {}
    )


class UrlBody(BaseModel):
    url: str


@router.post("/recon")
def recon(body: UrlBody):
    """curl -I + whatweb/nikto si dispo : stack détectée, en-têtes, cookies."""
    out = {}
    out["headers"] = run_cmd(["curl", "-sS", "-i", "-m", "15", body.url], timeout=20).stdout
    if tool_available("whatweb"):
        out["whatweb"] = run_cmd(["whatweb", "-a", "3", body.url], timeout=30).stdout
    return out


class FuzzBody(BaseModel):
    url: str  # doit contenir FUZZ
    wordlist_key: str = "dir-medium"
    extensions: str | None = None  # ex: "php,txt,html"
    tool: str = "ffuf"  # ffuf | gobuster | feroxbuster
    ctf: str | None = None
    cat: str | None = None
    chall: str | None = None


@router.post("/fuzz")
def fuzz(body: FuzzBody):
    wl = COMMON_WORDLISTS.get(body.wordlist_key, body.wordlist_key)
    scans_out = None
    if body.ctf and body.cat and body.chall:
        d = core.challenge_dir(body.ctf, body.cat, body.chall) / "scans"
        d.mkdir(parents=True, exist_ok=True)
        scans_out = d / f"{body.tool}_fuzz.json"

    if body.tool == "ffuf":
        cmd = ["ffuf", "-u", body.url, "-w", wl, "-mc", "200,204,301,302,307,401,403"]
        if body.extensions:
            cmd += ["-e", "," + body.extensions.replace(",", ",.")]
        if scans_out:
            cmd += ["-o", str(scans_out), "-of", "json"]
        r = run_cmd(cmd, timeout=180)
    elif body.tool == "gobuster":
        base_url = body.url.split("FUZZ")[0]
        cmd = ["gobuster", "dir", "-u", base_url, "-w", wl, "-q"]
        if body.extensions:
            cmd += ["-x", body.extensions]
        r = run_cmd(cmd, timeout=180)
    elif body.tool == "feroxbuster":
        base_url = body.url.split("FUZZ")[0]
        cmd = ["feroxbuster", "-u", base_url, "-w", wl, "--silent"]
        if body.extensions:
            cmd += ["-x", body.extensions]
        r = run_cmd(cmd, timeout=180)
    else:
        raise HTTPException(400, "tool doit être ffuf, gobuster ou feroxbuster")
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr, "scans_file": str(scans_out) if scans_out else None}


class SqlmapBody(BaseModel):
    url: str
    data: str | None = None  # corps POST éventuel
    cookie: str | None = None
    extra_args: list[str] = []
    dump: bool = False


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
    cmd += body.extra_args
    r = run_cmd(cmd, timeout=300)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr}


@router.post("/nuclei")
def nuclei(body: UrlBody):
    if not tool_available("nuclei"):
        raise HTTPException(409, "nuclei non installé")
    r = run_cmd(["nuclei", "-u", body.url, "-silent"], timeout=180)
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
    cmd += ["-P", pw, body.target, body.service] + body.extra_args
    r = run_cmd(cmd, timeout=300)
    return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr}


# ── Injection SQL aveugle (boolean-based / time-based) ──────────────────
class SqliCalibrateBody(BaseModel):
    url_template: str  # doit contenir {PAYLOAD}
    method: str = "GET"
    data_template: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    true_payload: str
    false_payload: str


@router.post("/sqli/calibrate")
async def sqli_calibrate(body: SqliCalibrateBody):
    """Envoie un payload censé être VRAI et un censé être FAUX, puis propose
    un oracle (longueur, statut ou marqueur texte) à réutiliser pour
    l'extraction. Étape manuelle classique avant toute extraction blind."""
    url_t = body.url_template.replace("{PAYLOAD}", body.true_payload)
    url_f = body.url_template.replace("{PAYLOAD}", body.false_payload)
    data_t = body.data_template.replace("{PAYLOAD}", body.true_payload) if body.data_template else None
    data_f = body.data_template.replace("{PAYLOAD}", body.false_payload) if body.data_template else None
    async with httpx.AsyncClient(follow_redirects=True) as client:
        resp_t, elapsed_t, err_t = await web_tools.send_request(client, url_t, body.method, data_t, body.headers, body.cookie)
        resp_f, elapsed_f, err_f = await web_tools.send_request(client, url_f, body.method, data_f, body.headers, body.cookie)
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
        time_budget_seconds=body.time_budget_seconds,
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


@router.post("/xss/test")
async def xss_test(body: ProbeBody):
    results = []
    async with httpx.AsyncClient(follow_redirects=True) as client:
        for payload in web_tools.XSS_PAYLOADS:
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie)
            reflected_raw = bool(resp and payload in resp.text)
            results.append({"payload": payload, "reflected_unescaped": reflected_raw, "error": err})
    return {"results": results}


@router.post("/ssti/test")
async def ssti_test(body: ProbeBody):
    results = []
    async with httpx.AsyncClient(follow_redirects=True) as client:
        for engine, payload in web_tools.SSTI_POLYGLOTS.items():
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie)
            hit = bool(resp and web_tools.SSTI_EXPECTED in resp.text)
            results.append({"engine": engine, "payload": payload, "evaluated": hit, "error": err})
    return {"results": results}


@router.post("/lfi/test")
async def lfi_test(body: ProbeBody):
    results = []
    async with httpx.AsyncClient(follow_redirects=True) as client:
        for payload in web_tools.LFI_PAYLOADS:
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie)
            hits = [m for m in web_tools.LFI_MARKERS if resp and m in resp.text]
            results.append({"payload": payload, "markers_found": hits, "error": err})
    return {"results": results}


class CmdiBody(ProbeBody):
    delay: float = 3.0


@router.post("/cmdi/test")
async def cmdi_test(body: CmdiBody):
    results = []
    async with httpx.AsyncClient(follow_redirects=True) as client:
        # ligne de base (sans injection) pour comparer les temps
        base_url = body.url_template.replace("{PAYLOAD}", "")
        _, baseline, _ = await web_tools.send_request(client, base_url, body.method,
                                                        body.data_template.replace("{PAYLOAD}", "") if body.data_template else None,
                                                        body.headers, body.cookie)
        for tmpl in web_tools.CMDI_PAYLOADS_TIME:
            payload = tmpl.format(d=int(body.delay))
            url = body.url_template.replace("{PAYLOAD}", payload)
            data = body.data_template.replace("{PAYLOAD}", payload) if body.data_template else None
            resp, elapsed, err = await web_tools.send_request(client, url, body.method, data, body.headers, body.cookie,
                                                                timeout=body.delay + 10)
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


# ── Pont Caido (optionnel) ──────────────────────────────────────────────
CAIDO_DEFAULT = "http://localhost:8080"


@router.get("/caido/status")
async def caido_status(base_url: str = CAIDO_DEFAULT):
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            r = await client.get(base_url)
            return {"reachable": True, "status_code": r.status_code}
    except Exception as e:
        return {"reachable": False, "error": str(e),
                "hint": "Lance Caido en local (port 8080 par défaut) pour activer le pont."}


class CaidoSendBody(BaseModel):
    url: str
    method: str = "GET"
    base_url: str = CAIDO_DEFAULT


@router.post("/caido/send")
async def caido_send(body: CaidoSendBody):
    """Envoie une requête via l'API GraphQL de Caido pour qu'elle apparaisse
    dans son HTTP History (si Caido tourne en local avec l'API activée).
    En repli : effectue simplement la requête nous-mêmes et renvoie le
    résultat, pour ne jamais bloquer l'utilisateur si Caido n'est pas lancé.
    """
    query = """
    mutation CreateRequest($input: CreateHttpRequestInput!) {
      createHttpRequest(input: $input) { id }
    }
    """
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.post(f"{body.base_url}/graphql", json={
                "query": query,
                "variables": {"input": {"url": body.url, "method": body.method}},
            })
            if resp.status_code < 400:
                return {"via": "caido", "result": resp.json()}
    except Exception:
        pass
    # repli : requête directe
    async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
        r = await client.request(body.method, body.url)
        return {"via": "direct", "status_code": r.status_code,
                "headers": dict(r.headers), "body_preview": r.text[:2000]}
