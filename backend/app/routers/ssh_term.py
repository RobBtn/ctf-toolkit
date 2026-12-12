"""Terminal SSH intégré (WebSocket) pour les catégories App - Script et
App - Système : on se connecte à la machine du challenge et on travaille
dedans, comme le terminal nc de Programmation mais en SSH (paramiko).

paramiko est importé au moment de la connexion : si la lib manque, l'onglet
renvoie une erreur lisible au lieu d'empêcher tout le serveur de démarrer.
"""
from __future__ import annotations

import asyncio
import base64

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter(prefix="/api/ssh", tags=["ssh"])


@router.websocket("/ws")
async def ssh_ws(ws: WebSocket):
    await ws.accept()
    loop = asyncio.get_event_loop()
    client = None
    chan = None
    pump: asyncio.Task | None = None

    async def cleanup():
        nonlocal pump, chan, client
        if pump:
            pump.cancel()
            pump = None
        for obj in (chan, client):
            try:
                if obj:
                    obj.close()
            except Exception:  # noqa: BLE001
                pass
        chan = client = None

    def _recv():
        try:
            data = chan.recv(65536)
        except Exception:  # noqa: BLE001 — timeout/fermeture = fin de flux
            return None
        return data if data else None

    async def pump_reader():
        try:
            while True:
                data = await loop.run_in_executor(None, _recv)
                if data is None:
                    await ws.send_json({"type": "status", "connected": False, "reason": "session fermée"})
                    break
                await ws.send_json({"type": "recv", "data": base64.b64encode(data).decode()})
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            try:
                await ws.send_json({"type": "status", "connected": False, "reason": str(e)})
            except Exception:  # noqa: BLE001
                pass

    try:
        while True:
            msg = await ws.receive_json()
            action = msg.get("action")

            if action == "connect":
                try:
                    import paramiko
                except ImportError:
                    await ws.send_json({"type": "status", "connected": False,
                                        "reason": "paramiko non installé (pip install paramiko)"})
                    continue
                host = msg.get("host", ""); port = int(msg.get("port", 22) or 22)
                user = msg.get("user", ""); password = msg.get("password", "")
                cols = int(msg.get("cols", 120) or 120); rows = int(msg.get("rows", 32) or 32)
                try:
                    client = paramiko.SSHClient()
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    await loop.run_in_executor(None, lambda: client.connect(
                        host, port=port, username=user, password=password, timeout=12,
                        allow_agent=False, look_for_keys=False, banner_timeout=15, auth_timeout=15))
                    chan = client.invoke_shell(term="xterm", width=cols, height=rows)
                    chan.settimeout(None)
                    pump = asyncio.create_task(pump_reader())
                    await ws.send_json({"type": "status", "connected": True, "host": host, "port": port})
                except Exception as e:  # noqa: BLE001
                    await cleanup()
                    await ws.send_json({"type": "status", "connected": False, "reason": str(e)})

            elif action == "data":
                if chan is None:
                    await ws.send_json({"type": "error", "message": "pas connecté"})
                    continue
                data = msg.get("data", "")
                try:
                    await loop.run_in_executor(None, lambda: chan.send(data))
                except Exception as e:  # noqa: BLE001
                    await ws.send_json({"type": "error", "message": str(e)})

            elif action == "resize":
                if chan is not None:
                    try:
                        chan.resize_pty(width=int(msg.get("cols", 120)), height=int(msg.get("rows", 32)))
                    except Exception:  # noqa: BLE001
                        pass

            elif action == "close":
                await cleanup()
                await ws.send_json({"type": "status", "connected": False, "reason": "fermé"})

    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001
        pass
    finally:
        await cleanup()
