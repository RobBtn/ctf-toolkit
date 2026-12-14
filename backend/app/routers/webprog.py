"""Prog > Page web : challenges de programmation servis en page HTML
(« lis ce QR / ce calcul et renvoie la réponse dans le formulaire en moins
de 2 s »).

Une session HTTP (cookies gardés côté serveur) charge la page ; l'aperçu
permet de désigner à la souris les éléments à lire (QR, texte, attribut) et
le champ où renvoyer la réponse. « Résoudre » fait tout d'un coup côté
serveur -- recharger, lire, calculer (formule/blocs ou script Python, comme
les règles socket), envoyer le formulaire -- pour tenir les délais, et
peut enchaîner plusieurs tours jusqu'au flag.
"""
from __future__ import annotations

import base64
import re
import secrets
import time
from urllib.parse import urljoin

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..calc import CalcError, evaluate, format_result
from ..html_dom import Dom, form_fields, form_target
from ..prog_rules import apply_format
from ..qr_decode import decode_image
from .pwn import DEFAULT_STOP, ScriptRunner, rule_answer

router = APIRouter(prefix="/api/webprog", tags=["webprog"])

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/126.0 Safari/537.36")
MAX_IMG = 4 * 1024 * 1024
SESS: dict[str, dict] = {}
_runner = ScriptRunner()
# flags sans accolades (Root-Me : « Congratz, le flag est XXXX ») ; le flag
# rendu est le groupe 1
SUCCESS_RE = re.compile(r"(?i)(?:flag|password|mot de passe|validation)\s*(?:est|is|:|=)\s*:?\s*([^\s<>\"']{4,})")


def _find_flag(stop_re: re.Pattern, text: str, html: str) -> str:
    m = stop_re.search(text) or stop_re.search(html)
    if m:
        return m.group(0)
    m = SUCCESS_RE.search(text)
    return m.group(1) if m else ""


def _session(sid: str) -> tuple[str, dict]:
    now = time.time()
    for k in [k for k, s in SESS.items() if now - s["t"] > 3600]:
        SESS.pop(k, None)
    if not sid or sid not in SESS:
        sid = secrets.token_hex(8)
        SESS[sid] = {"client": httpx.AsyncClient(follow_redirects=True, verify=False, timeout=15,
                                                 headers={"User-Agent": UA}),
                     "url": "", "html": "", "images": {}, "t": now}
    SESS[sid]["t"] = now
    return sid, SESS[sid]


def _data_uri(raw: bytes, ctype: str) -> str:
    return f"data:{ctype or 'application/octet-stream'};base64,{base64.b64encode(raw).decode()}"


def _parse_data_uri(src: str) -> bytes | None:
    m = re.match(r"data:[^;,]*(;base64)?,(.*)", src, re.S)
    if not m:
        return None
    from urllib.parse import unquote_to_bytes
    return base64.b64decode(m.group(2) + "===") if m.group(1) else unquote_to_bytes(m.group(2))


async def _fetch_page(s: dict, url: str, method: str = "GET", data=None) -> httpx.Response:
    c: httpx.AsyncClient = s["client"]
    try:
        if method == "POST":
            r = await c.post(url, data=data)
        else:
            r = await c.get(url, params=data)
    except httpx.HTTPError as e:
        raise HTTPException(502, f"requête impossible : {e}") from None
    s["url"], s["html"], s["images"] = str(r.url), r.text, {}
    return r


async def _image(s: dict, src: str) -> bytes | None:
    """Octets d'une image de la page : data URI, cache de la session, ou
    téléchargement AVEC les cookies de la session (QR lié à la session)."""
    if not src:
        return None
    if src.startswith("data:"):
        return _parse_data_uri(src)
    if src in s["images"]:
        return s["images"][src]
    try:
        r = await s["client"].get(urljoin(s["url"], src))
    except httpx.HTTPError:
        return None
    if r.status_code >= 400 or len(r.content) > MAX_IMG:
        return None
    s["images"][src] = r.content
    return r.content


def _cookies(s: dict) -> list[dict]:
    return [{"name": c.name, "value": c.value, "domain": c.domain} for c in s["client"].cookies.jar]


async def _page_images(s: dict) -> dict:
    """Images de la page courante téléchargées avec la session : l'aperçu
    montre CE QR-là (celui que « Résoudre » lira), pas un autre."""
    images = {}
    for n in [n for n in Dom(s["html"]).all if n.tag == "img"][:30]:
        src = n.attrs.get("src", "")
        if src and not src.startswith("data:") and src not in images:
            raw = await _image(s, src)
            if raw:
                images[src] = _data_uri(raw, "image/png")
    return images


# ── charger la page (aperçu) ─────────────────────────────────────────────
class LoadReq(BaseModel):
    url: str
    sid: str = ""


@router.post("/load")
async def load(req: LoadReq):
    url = req.url.strip()
    if not re.match(r"https?://", url):
        url = "http://" + url
    sid, s = _session(req.sid)
    t0 = time.perf_counter()
    r = await _fetch_page(s, url)
    images = await _page_images(s)
    return {"sid": sid, "url": s["url"], "status": r.status_code, "html": s["html"], "images": images,
            "cookies": _cookies(s), "ms": round((time.perf_counter() - t0) * 1000)}


# ── lire un élément désigné ──────────────────────────────────────────────
async def _extract(s: dict, dom: Dom, v: dict) -> tuple[object, dict]:
    """Valeur d'une variable + détails (QR réparé...). Lève CalcError."""
    kind = v.get("kind") or "text"
    info: dict = {}
    if kind == "regex":
        rx = v.get("regex") or ""
        try:
            ms = list(re.finditer(rx, dom.text())) or list(re.finditer(rx, s["html"]))
        except re.error as e:
            raise CalcError(f"regex de {v.get('name')} invalide : {e}") from None
        if not ms:
            raise CalcError(f"{v.get('name')} : la regex ne trouve rien dans la page")
        grab = (lambda m: m.group(1) if m.groups() else m.group(0))
        val = [grab(m) for m in ms] if v.get("all") else grab(ms[-1])
    else:
        node = dom.find(v.get("sel") or {})
        if node is None:
            raise CalcError(f"{v.get('name')} : élément introuvable dans la page "
                            f"({(v.get('sel') or {}).get('tag', '?')} n°{(v.get('sel') or {}).get('nth', 0) + 1})")
        if kind == "qr":
            img = node if node.tag == "img" else next((d for d in node.descendants() if d.tag == "img"), None)
            if img is None:
                raise CalcError(f"{v.get('name')} : l'élément désigné n'est pas une image")
            raw = await _image(s, img.attrs.get("src", ""))
            if not raw:
                raise CalcError(f"{v.get('name')} : image impossible à récupérer")
            res = decode_image(raw)
            if res.get("repaired_png"):
                info["repaired"] = _data_uri(res.pop("repaired_png"), "image/png")
            info["qr"] = {k: res.get(k) for k in ("version", "ecl", "mask", "size", "via") if res.get(k) is not None}
            if not res.get("ok"):
                raise CalcError(f"{v.get('name')} : {res.get('error')}")
            val = res["text"]
        elif kind == "attr":
            val = node.attrs.get(v.get("attr") or "value", "")
        else:
            val = node.text() if node.tag not in ("input", "textarea") else node.attrs.get("value", node.text())
        info["raw"] = val
        flt = v.get("filter") or ""
        if flt:
            try:
                m = re.search(flt, str(val))
            except re.error as e:
                raise CalcError(f"filtre de {v.get('name')} invalide : {e}") from None
            if not m:
                raise CalcError(f"{v.get('name')} : le filtre ne trouve rien dans « {str(val)[:80]} »")
            val = m.group(1) if m.groups() else m.group(0)
    return apply_format(val, v.get("format") or ""), info


async def _compute(s, dom, vars_, rule) -> dict:
    values, details = {}, {}
    for v in vars_:
        name = (v.get("name") or "").strip()
        if not name:
            continue
        values[name], details[name] = await _extract(s, dom, v)
    rule = {**rule, "newline": False}
    if rule.get("mode") != "script" and not (rule.get("formula") or "").strip():
        raise CalcError("réponse vide : compose-la avec les blocs")
    kind, raw, shown, logs = await rule_answer(rule, values, dom.text(), _runner)
    if kind == "none":
        raise CalcError("le script a renvoyé None")
    try:
        answer = raw.decode("utf-8")
    except UnicodeDecodeError:
        answer = raw.decode("latin-1")
    return {"values": {k: (v if isinstance(v, (str, int, float, list)) else str(v)) for k, v in values.items()},
            "details": details, "answer": answer, "logs": logs}


class RunReq(BaseModel):
    sid: str = ""
    url: str = ""
    reload: bool = True          # recharger la page avant de lire (nouvelle question)
    submit: bool = True          # envoyer la réponse (sinon : simple test)
    vars: list[dict] = []
    rule: dict = {}
    target: dict = {}            # {sel: champ réponse, submit_sel: bouton (facultatif)}
    stop: str = DEFAULT_STOP
    rounds: int = 1              # tours enchaînés (la page de réponse = question suivante)


@router.post("/run")
async def run(req: RunReq):
    sid, s = _session(req.sid)
    t_all = time.perf_counter()
    rounds_out = []
    try:
        stop_re = re.compile(req.stop or DEFAULT_STOP)
    except re.error as e:
        raise HTTPException(400, f"regex du flag invalide : {e}") from None
    status = None
    for k in range(max(1, min(req.rounds, 500))):
        t0 = time.perf_counter()
        if k == 0 and (req.reload or not s["html"]):
            if not (req.url or s["url"]):
                raise HTTPException(400, "charge d'abord une page")
            status = (await _fetch_page(s, req.url or s["url"])).status_code
        dom = Dom(s["html"])
        page_url = s["url"]
        try:
            comp = await _compute(s, dom, req.vars, req.rule)
        except CalcError as e:
            rounds_out.append({"ok": False, "error": str(e), "ms": round((time.perf_counter() - t0) * 1000)})
            break
        rnd = {"ok": True, **comp}
        if not req.submit:
            rnd["ms"] = round((time.perf_counter() - t0) * 1000)
            rounds_out.append(rnd)
            break
        field = Dom.find(dom, (req.target or {}).get("sel") or {})
        if field is None or not field.attrs.get("name"):
            rnd.update(ok=False, error="champ de réponse introuvable (ou sans attribut name) : désigne-le dans l'aperçu")
            rounds_out.append(rnd)
            break
        form = field.ancestor("form")
        method, action = form_target(form, page_url)
        fields = [f for f in form_fields(form) if f[0] != field.attrs["name"]] + [[field.attrs["name"], comp["answer"]]]
        btn = Dom.find(dom, (req.target or {}).get("submit_sel") or {}) if (req.target or {}).get("submit_sel") else None
        if btn is not None and btn.attrs.get("name"):
            fields.append([btn.attrs["name"], btn.attrs.get("value", "")])
        data: dict[str, list[str]] = {}
        for name, value in fields:
            data.setdefault(name, []).append(value)
        r = await _fetch_page(s, action, method, data)
        status = r.status_code
        text = Dom(r.text).text()
        flag = _find_flag(stop_re, text, r.text)
        rnd.update(sent={"method": method, "url": action, "fields": fields}, status=r.status_code,
                   response_text=text[:4000], flag=flag,
                   ms=round((time.perf_counter() - t0) * 1000))
        rounds_out.append(rnd)
        if flag:
            break
    last = rounds_out[-1] if rounds_out else {}
    return {"sid": sid, "url": s["url"], "status": status, "rounds": rounds_out,
            "ok": bool(last.get("ok")), "flag": last.get("flag", ""), "html": s["html"],
            "images": await _page_images(s),
            "cookies": _cookies(s), "ms": round((time.perf_counter() - t_all) * 1000)}


# ── tableau d'étapes : blocs reliés par des flèches ──────────────────────
# Types de bloc : read (lire dans la page), const (valeur fixe), calc
# (formule composée en blocs, entrées = noms des blocs reliés), write (écrire
# dans un champ), submit (envoyer le formulaire), result (montrer la réponse).
class FlowReq(BaseModel):
    sid: str = ""
    url: str = ""
    reload: bool = True
    submit: bool = True
    nodes: list[dict] = []
    links: list[dict] = []
    stop: str = DEFAULT_STOP
    rounds: int = 1


def _topo(nodes: dict, links: list[dict]) -> list[str]:
    indeg = {k: 0 for k in nodes}
    for l in links:
        if l.get("to") in indeg and l.get("from") in nodes:
            indeg[l["to"]] += 1
    order, ready = [], [k for k, d in indeg.items() if d == 0]
    while ready:
        k = ready.pop(0)
        order.append(k)
        for l in links:
            if l.get("from") == k and l.get("to") in indeg:
                indeg[l["to"]] -= 1
                if indeg[l["to"]] == 0:
                    ready.append(l["to"])
    if len(order) != len(nodes):
        raise CalcError("les flèches forment une boucle : un bloc dépend de lui-même")
    return order


def _shown(v) -> str:
    if isinstance(v, (bytes, bytearray)):
        try:
            return bytes(v).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(v).decode("latin-1")
    if isinstance(v, str):
        return v
    try:
        return format_result(v)
    except Exception:  # noqa: BLE001
        return str(v)


async def _flow_round(s, req: FlowReq, stop_re, do_submit: bool) -> dict:
    t0 = time.perf_counter()
    nodes = {n["id"]: n for n in req.nodes if n.get("id")}
    links = [l for l in req.links if l.get("from") in nodes and l.get("to") in nodes]
    out: dict[str, dict] = {}
    vals: dict[str, object] = {}
    dom = Dom(s["html"])
    page_url = s["url"]
    res = {"nodes": out, "ok": True}

    def inputs(nid):
        return [l["from"] for l in links if l["to"] == nid]

    try:
        order = _topo(nodes, links)
    except CalcError as e:
        return {"nodes": out, "ok": False, "error": str(e), "ms": 0}
    writes: list[tuple[dict, str]] = []
    sent = None
    for nid in order:
        n, t = nodes[nid], nodes[nid].get("type")
        ins = inputs(nid)
        missing = [i for i in ins if i not in vals]
        try:
            if missing:
                raise CalcError("une entrée n'a pas de valeur (bloc en erreur avant)")
            if t == "read":
                val, info = await _extract(s, dom, {**n, "name": n.get("name") or "valeur"})
                vals[nid] = val
                out[nid] = {"ok": True, "value": _shown(val), **({"repaired": info["repaired"]} if info.get("repaired") else {}),
                            **({"raw": _shown(info["raw"])} if "raw" in info else {})}
            elif t == "const":
                v = n.get("value", "")
                vals[nid] = int(v) if re.fullmatch(r"-?\d+", str(v).strip() or "x") else v
                out[nid] = {"ok": True, "value": _shown(vals[nid])}
            elif t == "question":
                # Texte de la question posée par le service en ligne de commande,
                # injecté par le navigateur (il tient la connexion socket).
                # Un filtre regex facultatif permet d'en extraire une partie.
                q = str(n.get("value", "") or "")
                flt = (n.get("filter") or "").strip()
                if flt:
                    try:
                        m = re.search(flt, q)
                    except re.error as e:
                        raise CalcError(f"filtre de la question invalide : {e}") from None
                    if not m:
                        raise CalcError("le filtre ne trouve rien dans la question")
                    q = m.group(1) if m.groups() else m.group(0)
                vals[nid] = q
                out[nid] = {"ok": True, "value": _shown(q)}
            elif t == "send":
                # Marqueur : le navigateur enverra cette valeur sur le socket
                # (le serveur web ne parle pas au service en ligne de commande).
                if not ins:
                    raise CalcError("relie une flèche vers « Envoyer au service » : quelle réponse envoyer ?")
                v = _shown(vals[ins[0]])
                vals[nid] = v
                out[nid] = {"ok": True, "value": v, "to_socket": True}
            elif t == "calc":
                formula = (n.get("formula") or "").strip()
                if not formula:
                    raise CalcError("calcul vide : compose-le avec les blocs")
                env = {}
                for i in ins:
                    env[(nodes[i].get("name") or i)] = vals[i]
                vals[nid] = evaluate(formula, env)
                out[nid] = {"ok": True, "value": _shown(vals[nid])}
            elif t == "link":
                # Suivre un lien : trouver un <a> (par sélecteur désigné dans la
                # page, par un texte fixe à chercher, ou par la valeur reçue en
                # entrée — ex. le texte du lien tiré de la question) puis
                # naviguer la session vers son href. Les blocs placés APRÈS
                # (reliés par une flèche depuis ce bloc) liront la nouvelle page.
                needle = (n.get("match") or "").strip()
                if not needle and ins:
                    needle = _shown(vals[ins[0]]).strip()
                a = dom.find_link(contains=needle or None, sel=n.get("sel") or None)
                if a is None or not a.attrs.get("href"):
                    raise CalcError("lien introuvable : désigne-le dans la page, donne un texte à chercher, "
                                    "ou relie un bloc qui fournit le texte du lien")
                href = urljoin(page_url, a.attrs["href"])
                r = await _fetch_page(s, href)
                dom = Dom(s["html"])          # la suite du flux lit la page d'arrivée
                page_url = s["url"]
                vals[nid] = href
                out[nid] = {"ok": True, "value": href, "status": r.status_code,
                            "link_text": a.text()[:120]}
            elif t == "write":
                if not ins:
                    raise CalcError("relie une flèche vers ce bloc : quelle valeur écrire ?")
                field = dom.find(n.get("sel") or {})
                if field is None or not field.attrs.get("name"):
                    raise CalcError("champ introuvable (ou sans name) : désigne-le dans la page")
                v = _shown(vals[ins[0]])
                vals[nid] = v
                writes.append((n, v))
                out[nid] = {"ok": True, "value": f"{field.attrs['name']} = {v}"}
            elif t == "submit":
                mine = [w for w in writes if w[0]["id"] in ins] or writes
                if not do_submit:
                    vals[nid] = "(test : rien envoyé)"
                    out[nid] = {"ok": True, "value": vals[nid], "skipped": True}
                    continue
                if not mine and not n.get("sel"):
                    raise CalcError("rien à envoyer : relie un bloc « Écrire dans un champ » vers celui-ci")
                anchor_node = dom.find(mine[0][0].get("sel") or {}) if mine else dom.find(n.get("sel") or {})
                form = anchor_node.ancestor("form") if anchor_node is not None else None
                method, action = form_target(form, page_url)
                names = {}
                for w, v in mine:
                    f = dom.find(w.get("sel") or {})
                    names[f.attrs["name"]] = v
                fields = [f for f in form_fields(form) if f[0] not in names] + [[k, v] for k, v in names.items()]
                btn = dom.find(n["sel"]) if n.get("sel") else None
                if btn is not None and btn.attrs.get("name"):
                    fields.append([btn.attrs["name"], btn.attrs.get("value", "")])
                data: dict[str, list[str]] = {}
                for k, v in fields:
                    data.setdefault(k, []).append(v)
                r = await _fetch_page(s, action, method, data)
                text = Dom(r.text).text()
                vals[nid] = text
                sent = {"method": method, "url": action, "fields": fields, "status": r.status_code}
                flag = _find_flag(stop_re, text, r.text)
                out[nid] = {"ok": True, "value": text[:4000], "status": r.status_code, "flag": flag}
                res["flag"] = res.get("flag") or flag
            elif t == "result":
                v = _shown(vals[ins[0]]) if ins else ""
                vals[nid] = v
                flag = _find_flag(stop_re, v, v) if v else ""
                out[nid] = {"ok": True, "value": v[:4000], "flag": flag}
                res["flag"] = res.get("flag") or flag
            else:
                out[nid] = {"ok": False, "error": f"type de bloc inconnu : {t}"}
        except CalcError as e:
            out[nid] = {"ok": False, "error": str(e)}
            res["ok"] = False
    res["sent"] = sent
    res["ms"] = round((time.perf_counter() - t0) * 1000)
    return res


@router.post("/flow")
async def flow(req: FlowReq):
    sid, s = _session(req.sid)
    try:
        stop_re = re.compile(req.stop or DEFAULT_STOP)
    except re.error as e:
        raise HTTPException(400, f"regex du flag invalide : {e}") from None
    t_all = time.perf_counter()
    if req.reload or not s["html"]:
        if not (req.url or s["url"]):
            raise HTTPException(400, "charge d'abord une page")
        await _fetch_page(s, req.url or s["url"])
    rounds = []
    for _ in range(max(1, min(req.rounds, 500)) if req.submit else 1):
        r = await _flow_round(s, req, stop_re, req.submit)
        rounds.append(r)
        if r.get("flag") or not r["ok"] or not r.get("sent"):
            break
    last = rounds[-1]
    return {"sid": sid, "url": s["url"], "rounds": len(rounds), "first": rounds[0], "last": last,
            "flag": last.get("flag", ""), "html": s["html"], "images": await _page_images(s),
            "ms": round((time.perf_counter() - t_all) * 1000)}


class QrReq(BaseModel):
    sid: str = ""
    src: str = ""


@router.post("/qr")
async def qr(req: QrReq):
    """Décode une image (src de l'aperçu) : test rapide après l'avoir désignée."""
    sid, s = _session(req.sid)
    raw = await _image(s, req.src)
    if not raw:
        return {"ok": False, "error": "image impossible à récupérer"}
    res = decode_image(raw)
    if res.get("repaired_png"):
        res["repaired"] = _data_uri(res.pop("repaired_png"), "image/png")
    return res
