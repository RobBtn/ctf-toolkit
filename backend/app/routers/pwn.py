"""Pont TCP brut pour les challenges pwn/prog : la page web se connecte au
socket du challenge (host:port fourni par l'énoncé) via ce proxy WebSocket,
peut lire/filtrer ce qui revient et renvoyer des octets, sans quitter le
navigateur. Quand l'outil atteint ses limites, un clic ouvre solve.py (déjà
pointé sur le binaire) dans l'éditeur local pour continuer à la main avec
pwntools.
"""
from __future__ import annotations

import asyncio
import base64

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter(prefix="/api/pwn", tags=["pwn"])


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


@router.websocket("/ws")
async def pwn_ws(ws: WebSocket):
    await ws.accept()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    reader_task: asyncio.Task | None = None

    async def pump_reader():
        assert reader is not None
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    await ws.send_json({"type": "status", "connected": False, "reason": "closed by remote"})
                    break
                await ws.send_json({"type": "recv", "data": _encode(chunk, "hex"), "encoding": "hex"})
        except Exception as e:  # noqa: BLE001
            try:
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
                    reader_task = asyncio.create_task(pump_reader())
                    await ws.send_json({"type": "status", "connected": True, "host": host, "port": port})
                except Exception as e:  # noqa: BLE001
                    await ws.send_json({"type": "status", "connected": False, "reason": str(e)})

            elif action == "send":
                if writer is None:
                    await ws.send_json({"type": "error", "message": "pas connecté"})
                    continue
                encoding = msg.get("encoding", "utf8")
                raw = _decode(msg.get("data", ""), encoding)
                append_nl = msg.get("newline", True)
                if append_nl:
                    raw += b"\n"
                writer.write(raw)
                await writer.drain()
                await ws.send_json({"type": "sent", "bytes": len(raw)})

            elif action == "close":
                if writer:
                    writer.close()
                if reader_task:
                    reader_task.cancel()
                writer = reader = None
                await ws.send_json({"type": "status", "connected": False, "reason": "closed by user"})

    except WebSocketDisconnect:
        pass
    finally:
        if reader_task:
            reader_task.cancel()
        if writer:
            try:
                writer.close()
            except Exception:
                pass
