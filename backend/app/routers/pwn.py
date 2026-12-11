"""Pont TCP brut pour les challenges pwn/prog : la page web se connecte au
socket du challenge (host:port fourni par l'énoncé) via ce proxy WebSocket,
peut lire/filtrer ce qui revient et renvoyer des octets, sans quitter le
navigateur. Quand l'outil atteint ses limites, un clic ouvre solve.py (déjà
pointé sur le binaire) dans l'éditeur local pour continuer à la main avec
pwntools.

Prog : des variables (une regex chacune) sont extraites de ce que le
serveur a envoyé depuis la dernière réponse, une formule les combine
(calc.py, précision entière illimitée) et le résultat est renvoyé. Le mode
automatique répète ça à chaque nouvelle question, côté serveur (pas
d'aller-retour navigateur : tient les challenges chronométrés), jusqu'au
flag, à la fermeture du socket ou au nombre maximal de tours.
"""
from __future__ import annotations

import asyncio
import base64
import re
import time

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from ..calc import CalcError, evaluate, format_result

router = APIRouter(prefix="/api/pwn", tags=["pwn"])

DEFAULT_STOP = r"[A-Za-z0-9_]{2,}\{[^}\n]+\}"


def _encode(data: bytes, encoding: str) -> str:
    if encoding == "hex":
        return data.hex()
    if encoding == "base64":
        return base64.b64encode(data).decode()
    return data.decode("latin1")


def _decode(data: str, encoding: str) -> bytes:
    if encoding == "hex":
        return bytes.fromhex(data)
    if encoding == "base64":
        return base64.b64decode(data)
    return data.encode("latin1")


def extract_vars(text: str, specs: list[dict]) -> tuple[dict, list[str]]:
    """Applique chaque regex sur `text` et garde la DERNIÈRE correspondance
    (la question en cours, pas une ancienne). Renvoie (valeurs, manquantes)."""
    values, missing = {}, []
    for v in specs:
        name, rx = v.get("name"), v.get("regex") or ""
        if not name:
            continue
        try:
            matches = list(re.finditer(rx, text))
        except re.error as e:
            raise CalcError(f"regex de {name} invalide : {e}") from None
        if not matches:
            missing.append(name)
            continue
        m = matches[-1]
        values[name] = m.group(1) if m.groups() else m.group(0)
    return values, missing


class EvalRequest(BaseModel):
    formula: str
    text: str = ""
    vars: list[dict] = []


@router.post("/eval")
def eval_formula(req: EvalRequest):
    """Aperçu : valeurs extraites de `text` + résultat de la formule."""
    try:
        values, missing = extract_vars(req.text, req.vars)
    except CalcError as e:
        raise HTTPException(400, str(e)) from None
    if missing:
        return {"ok": False, "values": values, "missing": missing,
                "error": "pas de correspondance pour : " + ", ".join(missing)}
    if not req.formula.strip():
        return {"ok": False, "values": values, "missing": [], "error": "formule vide"}
    try:
        result = format_result(evaluate(req.formula, values))
    except CalcError as e:
        return {"ok": False, "values": values, "missing": [], "error": str(e)}
    return {"ok": True, "values": values, "missing": [], "result": result}


@router.websocket("/ws")
async def pwn_ws(ws: WebSocket):
    await ws.accept()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    reader_task: asyncio.Task | None = None
    # texte reçu depuis le dernier envoi -- les regex ne voient que ça
    s = {"buf": "", "auto": None, "iter": 0, "last_data": 0.0, "last_send": 0.0,
         "check": None, "watch": None}
    check_lock = asyncio.Lock()

    async def send_raw(raw: bytes, shown: str, auto: bool = False):
        assert writer is not None
        writer.write(raw)
        await writer.drain()
        s["buf"] = ""
        s["last_send"] = time.monotonic()
        await ws.send_json({"type": "sent", "bytes": len(raw), "text": shown, "auto": auto})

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
            await _do_check_locked()

    async def _do_check_locked():
        cfg = s["auto"]
        if cfg is None or writer is None:
            return
        text = s["buf"]
        try:
            stop = re.search(cfg["stop"], text) if cfg["stop"] else None
        except re.error:
            stop = None
        if stop:
            await stop_auto("flag trouvé", match=stop.group(0))
            return
        try:
            values, missing = extract_vars(text, cfg["vars"])
            if missing:
                return  # question pas encore complète : le chien de garde surveille
            result = format_result(evaluate(cfg["formula"], values))
        except CalcError as e:
            await stop_auto(f"erreur : {e}")
            return
        out = result + ("\n" if cfg["newline"] else "")
        s["iter"] += 1
        await send_raw(out.encode("latin1", errors="replace"), result, auto=True)
        await ws.send_json({"type": "auto", "state": "sent", "iter": s["iter"], "values": values, "result": result})
        if s["iter"] >= cfg["max"]:
            await stop_auto(f"{cfg['max']} tours atteints")

    async def watchdog():
        # Plus rien d'envoyé depuis `stall` s alors que des données sont
        # arrivées : une regex ne correspond plus (format qui change, ou
        # question finale différente). On s'arrête en le disant.
        while s["auto"] is not None:
            await asyncio.sleep(0.5)
            cfg = s["auto"]
            if cfg is None:
                return
            now = time.monotonic()
            if s["buf"].strip() and s["last_data"] > s["last_send"] and now - s["last_data"] > cfg["stall"]:
                try:
                    _, missing = extract_vars(s["buf"], cfg["vars"])
                except CalcError:
                    missing = []
                await stop_auto("bloqué : plus de correspondance pour " + (", ".join(missing) or "la formule"),
                                 tail=s["buf"][-300:])
                return

    async def pump_reader():
        assert reader is not None
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    cfg = s["auto"]
                    flag = None
                    if cfg and cfg["stop"]:
                        try:
                            flag = re.search(cfg["stop"], s["buf"])
                        except re.error:
                            flag = None
                    if flag:  # flag envoyé juste avant de raccrocher
                        await stop_auto("flag trouvé", match=flag.group(0))
                    else:
                        await stop_auto("connexion fermée par le serveur")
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
                except ValueError as e:
                    await ws.send_json({"type": "error", "message": f"données {encoding} invalides : {e}"})
                    continue
                if msg.get("newline", True):
                    raw += b"\n"
                await send_raw(raw, msg.get("data", ""))

            elif action == "auto_start":
                if writer is None:
                    await ws.send_json({"type": "error", "message": "pas connecté"})
                    continue
                specs = [v for v in msg.get("vars", []) if v.get("name") and v.get("regex")]
                if not specs or not (msg.get("formula") or "").strip():
                    await ws.send_json({"type": "error", "message": "il faut au moins une variable et une formule"})
                    continue
                try:
                    for v in specs:
                        re.compile(v["regex"])
                    if msg.get("stop"):
                        re.compile(msg["stop"])
                except re.error as e:
                    await ws.send_json({"type": "error", "message": f"regex invalide : {e}"})
                    continue
                s["auto"] = {
                    "vars": specs, "formula": msg["formula"],
                    "stop": msg.get("stop", DEFAULT_STOP),
                    "max": max(1, min(int(msg.get("max", 1000)), 100_000)),
                    "newline": bool(msg.get("newline", True)),
                    "debounce": max(0.0, min(float(msg.get("debounce", 0.08)), 5.0)),
                    "stall": max(1.0, min(float(msg.get("stall", 6)), 120.0)),
                }
                s["iter"] = 0
                await ws.send_json({"type": "auto", "state": "running", "iter": 0})
                s["watch"] = asyncio.create_task(watchdog())
                # la question est peut-être déjà là (reçue avant le clic)
                if s["buf"]:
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
        if writer:
            try:
                writer.close()
            except Exception:
                pass
