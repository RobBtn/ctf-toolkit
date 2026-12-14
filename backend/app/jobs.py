"""Jobs longs en arrière-plan avec progression en direct.

Certains outils (hashcat en masque/force brute, un gros ffuf...) tournent
bien au-delà du timeout synchrone raisonnable d'une requête HTTP. Ce petit
gestionnaire lance la commande dans un thread, capture sa sortie au fil de
l'eau, et laisse le navigateur interroger l'avancement (`/api/jobs/{id}`)
sans bloquer le serveur. Un job peut être annulé proprement.

Règles de sécurité identiques à process_utils : jamais shell=True, toujours
une liste d'arguments ; la commande est construite côté routeur, jamais
assemblée depuis une entrée distante.
"""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Callable

MAX_LINES = 5000  # on garde au plus les N dernières lignes en mémoire


@dataclass
class Job:
    id: str
    cmd: list[str]
    label: str = ""
    status: str = "running"          # running | done | error | canceled
    returncode: int | None = None
    started_at: float = field(default_factory=time.time)
    ended_at: float | None = None
    # progression libre, remplie par le parseur fourni au lancement
    progress: dict = field(default_factory=dict)
    # résultat final (ex: hash cassé), rempli à la fin par un finaliseur
    result: dict = field(default_factory=dict)
    error: str | None = None
    _lines: deque = field(default_factory=lambda: deque(maxlen=MAX_LINES))
    _proc: subprocess.Popen | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _total_lines: int = 0

    def add_line(self, line: str) -> None:
        with self._lock:
            self._lines.append(line)
            self._total_lines += 1

    def lines_since(self, offset: int) -> tuple[list[str], int]:
        """Renvoie les lignes à partir d'un offset global, et le nouvel
        offset. Si l'offset est plus vieux que ce qu'on garde en mémoire,
        on repart du plus ancien disponible."""
        with self._lock:
            total = self._total_lines
            buffered = len(self._lines)
            first_buffered = total - buffered
            start = max(offset, first_buffered)
            if start >= total:
                return [], total
            out = list(self._lines)[start - first_buffered:]
            return out, total

    def snapshot(self, offset: int = 0) -> dict:
        lines, new_offset = self.lines_since(offset)
        return {
            "id": self.id,
            "label": self.label,
            "status": self.status,
            "returncode": self.returncode,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "elapsed": round((self.ended_at or time.time()) - self.started_at, 1),
            "progress": dict(self.progress),
            "result": dict(self.result),
            "error": self.error,
            "lines": lines,
            "offset": new_offset,
            "cmd": self.cmd,
        }


class JobManager:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def _gc(self) -> None:
        """Oublie les vieux jobs terminés (plus de 30 min) pour ne pas
        fuir de la mémoire sur une longue session."""
        now = time.time()
        with self._lock:
            stale = [jid for jid, j in self._jobs.items()
                     if j.ended_at and now - j.ended_at > 1800]
            for jid in stale:
                self._jobs.pop(jid, None)

    def start(
        self,
        cmd: list[str],
        *,
        label: str = "",
        cwd: str | None = None,
        env: dict | None = None,
        on_line: Callable[[Job, str], None] | None = None,
        finalize: Callable[[Job], None] | None = None,
    ) -> Job:
        """Lance `cmd` dans un thread. `on_line(job, line)` est appelé pour
        chaque ligne de sortie (pour mettre à jour job.progress). `finalize`
        est appelé une fois le process terminé (pour parser le résultat)."""
        self._gc()
        job = Job(id=uuid.uuid4().hex[:12], cmd=cmd, label=label)
        with self._lock:
            self._jobs[job.id] = job

        def run() -> None:
            full_env = {**os.environ, **(env or {})}
            try:
                proc = subprocess.Popen(
                    cmd, cwd=cwd, env=full_env,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, errors="replace", bufsize=1,
                    start_new_session=True,  # pour pouvoir tuer tout le groupe
                )
            except FileNotFoundError:
                job.status = "error"
                job.error = f"outil absent : {cmd[0]}"
                job.ended_at = time.time()
                return
            except Exception as e:  # noqa: BLE001
                job.status = "error"
                job.error = str(e)
                job.ended_at = time.time()
                return
            job._proc = proc
            try:
                assert proc.stdout is not None
                for raw in proc.stdout:
                    line = raw.rstrip("\n")
                    job.add_line(line)
                    if on_line:
                        try:
                            on_line(job, line)
                        except Exception:  # noqa: BLE001
                            pass
                proc.wait()
                job.returncode = proc.returncode
                if job.status != "canceled":
                    job.status = "done" if proc.returncode in (0, None) else "done"
                    # NB: hashcat renvoie des codes non nuls "normaux" (1 =
                    # épuisé sans trouver). On ne traite donc pas returncode!=0
                    # comme une erreur ; le finaliseur décide du verdict.
            except Exception as e:  # noqa: BLE001
                job.status = "error"
                job.error = str(e)
            finally:
                job.ended_at = time.time()
                if finalize:
                    try:
                        finalize(job)
                    except Exception as e:  # noqa: BLE001
                        job.error = (job.error or "") + f" [finalize: {e}]"

        threading.Thread(target=run, daemon=True).start()
        return job

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def cancel(self, job_id: str) -> bool:
        job = self._jobs.get(job_id)
        if not job or not job._proc:
            return False
        job.status = "canceled"
        try:
            os.killpg(os.getpgid(job._proc.pid), signal.SIGTERM)
        except Exception:  # noqa: BLE001
            try:
                job._proc.terminate()
            except Exception:  # noqa: BLE001
                return False
        return True

    def list(self) -> list[dict]:
        with self._lock:
            jobs = list(self._jobs.values())
        jobs.sort(key=lambda j: j.started_at, reverse=True)
        return [{
            "id": j.id, "label": j.label, "status": j.status,
            "elapsed": round((j.ended_at or time.time()) - j.started_at, 1),
            "progress": dict(j.progress),
        } for j in jobs]


# instance unique partagée par les routeurs
manager = JobManager()
