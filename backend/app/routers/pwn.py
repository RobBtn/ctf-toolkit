"""Pont TCP brut pour les challenges pwn/prog : la page web se connecte au
socket du challenge (host:port fourni par l'énoncé) via ce proxy WebSocket,
peut lire/filtrer ce qui revient et renvoyer des octets, sans quitter le
navigateur. Quand l'outil atteint ses limites, un clic ouvre solve.py (déjà
pointé sur le binaire) dans l'éditeur local pour continuer à la main avec
pwntools.

Prog : des règles (prog_rules.py) -- déclencheur, variables extraites par
regex, formule (calc.py, entiers exacts) ou script Python (prog_worker.py,
process à part) -- disent quoi répondre à chaque question. Le mode
automatique les applique côté serveur à chaque nouvelle question (pas
d'aller-retour navigateur : tient les challenges chronométrés), jusqu'au
flag, à la fermeture du socket ou au nombre maximal de tours. Le tout
s'exporte en solve_prog.py pwntools autonome.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from .. import challenges_core as core
from ..calc import CalcError, evaluate, format_result, to_wire
from ..prog_rules import choose_rule, extract_vars, formula_answer
from ..scraper_rules import (
    DEFAULT_DETECT, DEFAULT_SOLUTION_FORMAT, UnhandledQuestion, apply_room,
    cookie_header, format_solution, parse_question, room_from_host, solve,
)

router = APIRouter(prefix="/api/pwn", tags=["pwn"])

DEFAULT_STOP = r"[A-Za-z0-9_]{2,}\{[^}\n]+\}"
BACKEND_DIR = Path(__file__).resolve().parents[2]
WORKER = BACKEND_DIR / "app" / "prog_worker.py"


def _encode(data: bytes, encoding: str) -> str:
    if encoding == "hex":
        return data.hex()
    if encoding == "base64":
        return base64.b64encode(data).decode()
    return data.decode("latin1")


def _decode(data: str, encoding: str) -> bytes:
    if encoding == "hex":
        return bytes.fromhex(re.sub(r"\s+", "", data))
    if encoding == "base64":
        return base64.b64decode(data)
    if encoding == "expr":
        # p64(0x401196), b"A"*72 + p64(...), cyclic(200)... -> octets bruts
        return to_wire(evaluate(data))
    return data.encode("latin1", errors="replace") if all(ord(c) < 256 for c in data) else data.encode("utf-8")


# ── scripts Python des règles : process à part, tué s'il traîne ─────────
class ScriptRunner:
    def __init__(self, timeout: float = 5.0):
        self.proc: asyncio.subprocess.Process | None = None
        self.lock = asyncio.Lock()
        self.timeout = timeout

    async def _ensure(self):
        if self.proc is None or self.proc.returncode is not None:
            self.proc = await asyncio.create_subprocess_exec(
                sys.executable, "-I", str(WORKER),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, cwd=str(BACKEND_DIR),
                limit=16 * 1024 * 1024,
            )

    async def call(self, code: str, q: str, v: dict) -> dict:
        async with self.lock:
            await self._ensure()
            assert self.proc and self.proc.stdin and self.proc.stdout
            self.proc.stdin.write((json.dumps({"code": code, "q": q, "v": v}) + "\n").encode())
            await self.proc.stdin.drain()
            try:
                line = await asyncio.wait_for(self.proc.stdout.readline(), self.timeout)
            except asyncio.TimeoutError:
                self.kill()
                return {"ok": False, "error": f"script trop long (> {self.timeout:g} s) : boucle infinie ?"}
            if not line:
                self.kill()
                return {"ok": False, "error": "le process du script s'est arrêté"}
            return json.loads(line)

    def kill(self):
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.kill()
            except ProcessLookupError:
                pass
        self.proc = None


_preview_runner = ScriptRunner()


async def scraper_answer(rule: dict, text: str, host: str):
    """Règle « Scraper HTML » : lit la dernière question JSON du tampon, fait
    un GET, analyse le HTML et renvoie la solution formatée.
    ("send", octets, affiché, logs) ou ("none", None, "", "") si la question
    n'est pas encore complète. Lève UnhandledQuestion si le type de question
    n'est pas géré (pour arrêter la réponse automatique en l'expliquant)."""
    detect = (rule.get("trigger") or "").strip() or DEFAULT_DETECT
    q = parse_question(text, detect)
    if q is None:
        return "none", None, "", ""
    room = str(rule.get("room") or "").strip() or room_from_host(host or "")
    url = apply_room(q.get("url", ""), room)
    question = q.get("question", "")
    headers = {}
    ck = cookie_header(q.get("cookie"))
    if ck:
        headers["Cookie"] = ck
    timeout = max(0.5, min(float(rule.get("http_timeout") or 5), 60.0))
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, headers=headers)
            html = resp.text
            status = resp.status_code
    except httpx.HTTPError as e:
        raise UnhandledQuestion(question, f"requête HTTP échouée sur {url} : {e}") from e
    answer = solve(html, question)  # peut lever UnhandledQuestion
    line = format_solution(rule.get("solution_format") or DEFAULT_SOLUTION_FORMAT, answer)
    raw = line.encode("utf-8")
    if rule.get("newline", True):
        raw += b"\n"
    shown = f"Q: {question}\nGET {url}  [HTTP {status}]\n→ {line}"
    logs = f"salle={room or '?'}  url={url}  cookie={'oui' if ck else 'non'}  réponse={answer}"
    return "send", raw, shown, logs


async def rule_answer(rule: dict, values: dict, text: str, runner: ScriptRunner,
                      host: str = ""):
    """("send", octets, affiché, logs) ou ("none", None, "", logs)."""
    if rule.get("mode") == "scraper":
        return await scraper_answer(rule, text, host)
    if rule.get("mode") == "script":
        r = await runner.call(rule.get("script") or "", text, values)
        if not r.get("ok"):
            raise CalcError(r.get("error", "erreur du script") + ("\n" + r["trace"] if r.get("trace") else ""))
        if r.get("none"):
            return "none", None, "", r.get("logs", "")
        raw = base64.b64decode(r["b64"])
        if rule.get("newline", True):
            raw += b"\n"
        return "send", raw, r.get("shown", ""), r.get("logs", "")
    raw, shown = formula_answer(rule, values)
    return "send", raw, shown, ""


def _legacy_rules(msg: dict) -> list[dict]:
    """Ancien format {vars, formula} -> une seule règle."""
    if msg.get("rules"):
        return msg["rules"]
    return [{"trigger": "", "vars": msg.get("vars", []), "mode": "formula",
             "formula": msg.get("formula", ""), "newline": msg.get("newline", True)}]


# ── aperçu (bouton « Envoyer le résultat » et affichage en direct) ──────
class EvalRequest(BaseModel):
    text: str = ""
    rule: dict | None = None
    rules: list[dict] | None = None
    formula: str = ""     # ancien format
    vars: list[dict] = []


@router.post("/eval")
async def eval_rule(req: EvalRequest):
    """Valeurs extraites de `text` + réponse calculée. Avec `rules`, choisit
    la règle applicable comme le ferait le mode automatique ; avec `rule`,
    teste cette règle-là (déclencheur compris)."""
    try:
        if req.rules is not None:
            state, idx, values, missing = choose_rule(req.text, req.rules)
            if state != "go":
                return {"ok": False, "rule": idx, "values": values, "missing": missing,
                        "error": "aucune règle ne correspond à ce texte" if state == "none"
                        else "question incomplète, il manque : " + ", ".join(missing)}
            rule = req.rules[idx]
        else:
            rule = req.rule or {"vars": req.vars, "formula": req.formula, "mode": "formula"}
            idx = -1
            trig = (rule.get("trigger") or "").strip()
            trig_ok = bool(re.search(trig, req.text)) if trig else None
            values, missing = extract_vars(req.text, rule.get("vars") or [])
            if trig_ok is False:
                return {"ok": False, "values": values, "missing": missing, "trigger": False,
                        "error": "le déclencheur ne correspond pas au texte reçu"}
            if missing:
                return {"ok": False, "values": values, "missing": missing, "trigger": trig_ok,
                        "error": "pas de correspondance pour : " + ", ".join(missing)}
        if rule.get("mode") == "scraper":
            return {"ok": False, "rule": idx, "values": values, "missing": [],
                    "error": "règle « Scraper HTML » : utilisez le bouton « Tester » "
                             "(il fait réellement la requête HTTP)."}
        if rule.get("mode") != "script" and not (rule.get("formula") or "").strip():
            return {"ok": False, "rule": idx, "values": values, "missing": [], "error": "formule vide"}
        kind, raw, shown, logs = await rule_answer(rule, values, req.text, _preview_runner)
    except CalcError as e:
        return {"ok": False, "values": locals().get("values", {}), "missing": [], "error": str(e)}
    except re.error as e:
        return {"ok": False, "values": {}, "missing": [], "error": f"regex invalide : {e}"}
    if kind == "none":
        return {"ok": False, "rule": idx, "values": values, "missing": [], "logs": logs,
                "error": "le script a renvoyé None (il attend la suite)"}
    return {"ok": True, "rule": idx, "values": values, "missing": [], "result": shown, "logs": logs,
            "hex": raw.hex() if len(raw) <= 4096 else "", "bytes": len(raw)}


# ── mode « Tester » du scraper HTML ─────────────────────────────────────
class ScraperTestRequest(BaseModel):
    text: str = ""                 # question JSON collée (ou tampon brut)
    trigger: str = ""              # regex de détection (défaut : {"url"...})
    room: str = ""                 # numéro de salle (sinon déduit de l'hôte)
    host: str = ""                 # hôte de connexion (pour déduire la salle)
    http_timeout: float = 5.0
    solution_format: str = DEFAULT_SOLUTION_FORMAT
    newline: bool = True


@router.post("/scraper-test")
async def scraper_test(req: ScraperTestRequest):
    """Teste une règle Scraper HTML sur une question JSON collée : fait le GET,
    analyse la page et renvoie la réponse SANS l'envoyer au challenge."""
    rule = {"mode": "scraper", "trigger": req.trigger, "room": req.room,
            "http_timeout": req.http_timeout, "solution_format": req.solution_format,
            "newline": req.newline}
    detect = (req.trigger or "").strip() or DEFAULT_DETECT
    try:
        q = parse_question(req.text, detect)
    except re.error as e:
        return {"ok": False, "error": f"regex de détection invalide : {e}"}
    if q is None:
        return {"ok": False, "error": "aucune question JSON {\"url\": ...} complète trouvée "
                                      "dans le texte collé."}
    room = str(req.room or "").strip() or room_from_host(req.host or "")
    url = apply_room(q.get("url", ""), room)
    try:
        kind, raw, shown, logs = await scraper_answer(rule, req.text, req.host)
    except UnhandledQuestion as e:
        return {"ok": False, "question": e.question, "detail": e.detail, "url": url,
                "room": room, "error": (f"question non gérée : {e.question}" if e.question
                                        else "scraper") + (f" — {e.detail}" if e.detail else "")}
    if kind == "none":
        return {"ok": False, "error": "question incomplète (parse_question a renvoyé None)."}
    line = raw.decode("utf-8", "replace").rstrip("\n")
    return {"ok": True, "question": q.get("question", ""), "url": url, "room": room,
            "result": line, "detail": shown, "logs": logs,
            "hex": raw.hex() if len(raw) <= 4096 else "", "bytes": len(raw)}


# ── export solve_prog.py (pwntools) et transcript ───────────────────────
class ExportRequest(BaseModel):
    ctf: str
    cat: str
    chall: str
    host: str
    port: int
    rules: list[dict]
    stop: str = DEFAULT_STOP
    initial: str = ""
    max: int = 100000


SOLVE_TEMPLATE = '''#!/usr/bin/env python3
"""solve_prog.py -- généré par CTF Toolkit ({date}).

Rejoue les règles définies dans l'onglet Pwn / Prog : à chaque question,
la première règle dont le déclencheur correspond répond (formule ou
script). Modifie librement : RULES est une simple liste de dict, et les
scripts sont plus bas (fonction reponse de chaque règle).

Usage : python3 solve_prog.py [HOST PORT]      (DEBUG=1 pour tout voir)
"""
import base64, json, os, re, sys
sys.path.insert(0, {backend!r})  # calc.py / prog_rules.py de CTF Toolkit
from app.calc import evaluate, to_wire, format_result  # noqa: E402
from app.prog_rules import choose_rule, formula_answer  # noqa: E402
from app.prog_worker import _namespace  # noqa: E402
from pwn import remote, context  # noqa: E402

HOST = sys.argv[1] if len(sys.argv) > 2 else {host!r}
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else {port}
STOP = {stop!r}
INITIAL = {initial!r}
MAX = {max}
RULES = json.loads({rules_json!r})

context.log_level = "debug" if os.environ.get("DEBUG") else "info"
_ns = {{}}


def answer(text):
    state, i, values, _ = choose_rule(text, RULES)
    if state != "go":
        return None
    rule = RULES[i]
    if rule.get("mode") == "script":
        ns = _ns.setdefault(i, _namespace())
        if "reponse" not in ns:
            exec(rule.get("script") or "", ns)
        res = (ns.get("reponse") or ns.get("solve"))(text, values)
        if res is None:
            return None
        raw = to_wire(res) + (b"\\n" if rule.get("newline", True) else b"")
    else:
        raw, _ = formula_answer(rule, values)
    return raw


io = remote(HOST, PORT)
if INITIAL:
    io.send(INITIAL.encode("latin1") + b"\\n")
buf, tours = b"", 0
while tours < MAX:
    try:
        chunk = io.recv(timeout=0.15)
    except EOFError:
        text = buf.decode("latin1")
        print(text)
        m = re.search(STOP, text) if STOP else None
        if m:
            print("[+] FLAG :", m.group(0))
        break
    if chunk:
        buf += chunk
        continue          # attend la fin du paquet avant de répondre
    if not buf:
        continue
    text = buf.decode("latin1")
    m = re.search(STOP, text) if STOP else None
    if m:
        print(text)
        print("[+] FLAG :", m.group(0))
        break
    raw = answer(text)
    if raw is None:
        continue
    io.send(raw)
    buf, tours = b"", tours + 1
    print(f"[{{tours}}] -> {{raw[:80]!r}}")
io.close()
'''


@router.post("/export")
def export_solve(req: ExportRequest):
    try:
        d = core.challenge_dir(req.ctf, req.cat, req.chall)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    if not d.is_dir():
        raise HTTPException(404, "challenge introuvable")
    out = d / "solve_prog.py"
    out.write_text(SOLVE_TEMPLATE.format(
        date=datetime.now().strftime("%Y-%m-%d %H:%M"), backend=str(BACKEND_DIR),
        host=req.host, port=int(req.port), stop=req.stop, initial=req.initial,
        max=int(req.max), rules_json=json.dumps(req.rules, ensure_ascii=False),
    ), encoding="utf-8")
    try:
        out.chmod(0o755)
    except OSError:
        pass
    return {"ok": True, "path": str(out), "relpath": "solve_prog.py"}


class TranscriptRequest(BaseModel):
    ctf: str
    cat: str
    chall: str
    text: str


@router.post("/transcript")
def save_transcript(req: TranscriptRequest):
    try:
        d = core.challenge_dir(req.ctf, req.cat, req.chall)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    loot = d / "loot"
    loot.mkdir(parents=True, exist_ok=True)
    out = loot / f"transcript-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
    out.write_text(req.text[-5_000_000:], encoding="utf-8")
    return {"ok": True, "path": str(out), "name": out.name}


# ── WebSocket : connexion, envois, réponse automatique ──────────────────
@router.websocket("/ws")
async def pwn_ws(ws: WebSocket):
    await ws.accept()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    reader_task: asyncio.Task | None = None
    runner = ScriptRunner()
    # texte reçu depuis le dernier envoi -- les règles ne voient que ça
    s = {"buf": "", "auto": None, "iter": 0, "last_data": 0.0, "last_send": 0.0,
         "check": None, "watch": None, "host": ""}
    check_lock = asyncio.Lock()

    async def send_raw(raw: bytes, shown: str, auto: bool = False, rule: int = -1):
        assert writer is not None
        writer.write(raw)
        await writer.drain()
        s["buf"] = ""
        s["last_send"] = time.monotonic()
        await ws.send_json({"type": "sent", "bytes": len(raw), "text": shown, "auto": auto, "rule": rule})

    async def stop_auto(reason: str, **extra):
        if s["auto"] is None:
            return
        s["auto"] = None
        for k in ("check", "watch"):
            t = s[k]
            if t and t is not asyncio.current_task():
                t.cancel()
            s[k] = None
        await ws.send_json({"type": "auto", "state": "stopped", "reason": reason, "iter": s["iter"], **extra})

    def flag_in(text: str):
        cfg = s["auto"]
        if not cfg or not cfg["stop"]:
            return None
        try:
            return re.search(cfg["stop"], text)
        except re.error:
            return None

    async def auto_check():
        cfg = s["auto"]
        if cfg is None:
            return
        await asyncio.sleep(cfg["debounce"])  # laisse arriver la fin d'une question coupée en deux
        # la suite ne doit pas être interrompue par l'arrivée d'un nouveau
        # morceau (sinon : réponse envoyée mais tour non compté)
        await asyncio.shield(_do_check())

    async def _do_check():
        async with check_lock:
            cfg = s["auto"]
            if cfg is None or writer is None:
                return
            text = s["buf"]
            flag = flag_in(text)
            if flag:
                await stop_auto("flag trouvé", match=flag.group(0), tail=text[-400:])
                return
            try:
                state, idx, values, _missing = choose_rule(text, cfg["rules"])
                if state != "go":
                    return  # question pas encore complète : le chien de garde surveille
                kind, raw, shown, logs = await rule_answer(
                    cfg["rules"][idx], values, text, runner, s.get("host", ""))
            except UnhandledQuestion as e:
                why = f"question non gérée : {e.question}" if e.question else "scraper"
                if e.detail:
                    why += f" — {e.detail}"
                await stop_auto(why, tail=text[-400:])
                return
            except CalcError as e:
                await stop_auto(f"erreur : {e}", tail=text[-400:])
                return
            if kind == "none":
                return
            if s["auto"] is None:
                return
            s["iter"] += 1
            await send_raw(raw, shown, auto=True, rule=idx)
            await ws.send_json({"type": "auto", "state": "sent", "iter": s["iter"], "rule": idx,
                                "values": {k: (v if isinstance(v, str) else str(v))[:200] for k, v in values.items()},
                                "result": shown[:300], "logs": logs})
            if s["iter"] >= cfg["max"]:
                await stop_auto(f"{cfg['max']} tours atteints")

    async def watchdog():
        # Plus rien d'envoyé depuis `stall` s alors que des données sont
        # arrivées : aucune règle ne correspond (format qui change, ou
        # question finale différente). On s'arrête en le disant.
        while s["auto"] is not None:
            await asyncio.sleep(0.5)
            cfg = s["auto"]
            if cfg is None:
                return
            now = time.monotonic()
            if s["buf"].strip() and s["last_data"] > s["last_send"] and now - s["last_data"] > cfg["stall"]:
                try:
                    state, idx, _, missing = choose_rule(s["buf"], cfg["rules"])
                except CalcError:
                    state, idx, missing = "none", -1, []
                why = (f"la règle {idx + 1} se déclenche mais il manque : {', '.join(missing)}"
                       if state == "wait" else "aucune règle ne correspond à la dernière question")
                await stop_auto("bloqué : " + why, tail=s["buf"][-400:])
                return

    async def pump_reader():
        assert reader is not None
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    flag = flag_in(s["buf"])
                    if flag:  # flag envoyé juste avant de raccrocher
                        await stop_auto("flag trouvé", match=flag.group(0), tail=s["buf"][-400:])
                    else:
                        await stop_auto("connexion fermée par le serveur", tail=s["buf"][-400:])
                    await ws.send_json({"type": "status", "connected": False, "reason": "closed by remote"})
                    break
                s["buf"] += chunk.decode("latin1")
                if len(s["buf"]) > 1_000_000:
                    s["buf"] = s["buf"][-500_000:]
                s["last_data"] = time.monotonic()
                await ws.send_json({"type": "recv", "data": _encode(chunk, "hex"), "encoding": "hex"})
                if s["auto"] is not None:
                    if s["check"]:
                        s["check"].cancel()
                    s["check"] = asyncio.create_task(auto_check())
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            try:
                await stop_auto(f"erreur de lecture : {e}")
                await ws.send_json({"type": "status", "connected": False, "reason": str(e)})
            except Exception:
                pass

    try:
        while True:
            msg = await ws.receive_json()
            action = msg.get("action")

            if action == "connect":
                host, port = msg.get("host"), int(msg.get("port", 0))
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port), timeout=10)
                    s["buf"] = ""
                    s["host"] = host or ""
                    reader_task = asyncio.create_task(pump_reader())
                    await ws.send_json({"type": "status", "connected": True, "host": host, "port": port})
                except Exception as e:  # noqa: BLE001
                    await ws.send_json({"type": "status", "connected": False, "reason": str(e)})

            elif action == "send":
                if writer is None:
                    await ws.send_json({"type": "error", "message": "pas connecté"})
                    continue
                encoding = msg.get("encoding", "utf8")
                try:
                    raw = _decode(msg.get("data", ""), encoding)
                except (ValueError, CalcError) as e:
                    await ws.send_json({"type": "error", "message": f"données ({encoding}) invalides : {e}"})
                    continue
                if msg.get("newline", True):
                    raw += b"\n"
                shown = msg.get("data", "") if encoding in ("utf8", "") else f"{msg.get('data', '')}  [{len(raw)} octets]"
                await send_raw(raw, shown)

            elif action == "auto_start":
                if writer is None:
                    await ws.send_json({"type": "error", "message": "pas connecté"})
                    continue
                rules = [r for r in _legacy_rules(msg) if r.get("enabled", True)]
                usable = [r for r in rules if r.get("mode") == "scraper"
                          or (r.get("mode") == "script" and (r.get("script") or "").strip())
                          or (r.get("mode") not in ("script", "scraper") and (r.get("formula") or "").strip())]
                if not usable:
                    await ws.send_json({"type": "error", "message": "il faut au moins une règle avec une formule, un script ou un scraper"})
                    continue
                try:
                    for r in usable:
                        if r.get("trigger"):
                            re.compile(r["trigger"])
                        for v in r.get("vars") or []:
                            if v.get("regex"):
                                re.compile(v["regex"])
                    if msg.get("stop"):
                        re.compile(msg["stop"])
                except re.error as e:
                    await ws.send_json({"type": "error", "message": f"regex invalide : {e}"})
                    continue
                s["auto"] = {
                    "rules": usable,
                    "stop": msg.get("stop", DEFAULT_STOP),
                    "max": max(1, min(int(msg.get("max", 1000)), 1_000_000)),
                    "debounce": max(0.0, min(float(msg.get("debounce", 0.08)), 5.0)),
                    "stall": max(1.0, min(float(msg.get("stall", 6)), 600.0)),
                }
                s["iter"] = 0
                await ws.send_json({"type": "auto", "state": "running", "iter": 0, "rules": len(usable)})
                s["watch"] = asyncio.create_task(watchdog())
                initial = msg.get("initial") or ""
                if initial:
                    await send_raw(initial.encode("latin1", errors="replace") + b"\n", initial)
                elif s["buf"]:  # la question est peut-être déjà là (reçue avant le clic)
                    s["check"] = asyncio.create_task(auto_check())

            elif action == "auto_stop":
                await stop_auto("arrêté à la main")

            elif action == "close":
                await stop_auto("connexion fermée")
                if writer:
                    writer.close()
                if reader_task:
                    reader_task.cancel()
                writer = reader = None
                await ws.send_json({"type": "status", "connected": False, "reason": "closed by user"})

    except WebSocketDisconnect:
        pass
    finally:
        for t in (reader_task, s["check"], s["watch"]):
            if t:
                t.cancel()
        runner.kill()
        if writer:
            try:
                writer.close()
            except Exception:
                pass
