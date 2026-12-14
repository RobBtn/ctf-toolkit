"""Suivi des jobs longs lancés en arrière-plan (hashcat, etc.).

Le navigateur interroge /api/jobs/{id}?offset=N pour récupérer l'avancement
et les nouvelles lignes de sortie depuis le dernier appel, sans bloquer.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..jobs import manager

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


@router.get("")
def list_jobs():
    return {"jobs": manager.list()}


@router.get("/{job_id}")
def get_job(job_id: str, offset: int = 0):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(404, "job inconnu (expiré ou jamais lancé)")
    return job.snapshot(offset)


@router.post("/{job_id}/cancel")
def cancel_job(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(404, "job inconnu")
    ok = manager.cancel(job_id)
    return {"canceled": ok, "status": job.status}
