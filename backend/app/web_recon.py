"""Recon du JavaScript d'une cible : récupère la page et ses scripts, puis
en extrait les points d'entrée (endpoints/routes) et les secrets qui
traînent en dur (clés d'API, jetons, identifiants). Très courant en CTF web
pour trouver une route cachée ou une clé laissée dans le front.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from . import web_tools

_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
_INLINE_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.I | re.S)

# Endpoints : chemins et URLs qui ressemblent à des routes d'API.
_ENDPOINT_RES = [
    re.compile(r"""[\"'`](/[a-zA-Z0-9_\-./]{2,}(?:\?[a-zA-Z0-9_\-=&%]*)?)[\"'`]"""),
    re.compile(r"""(?:fetch|axios|open|\.get|\.post|\.put|\.delete|url)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]""", re.I),
    re.compile(r"""[\"'`](https?://[^\"'`\s]+)[\"'`]"""),
]

# Secrets : motifs d'identifiants/clés qui ne devraient jamais être côté client.
_SECRET_RES = {
    "clé AWS": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "clé Google API": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "token Slack": re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    "token GitHub": re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    "clé privée": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "mot de passe en dur": re.compile(
        r"""(?i)(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|auth)\s*[:=]\s*[\"'`]([^\"'`\s]{4,})[\"'`]"""),
    "Authorization Bearer": re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-.=]{10,}"),
    "flag": re.compile(r"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}"),
}

_STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")


def _find_endpoints(text: str, base: str) -> set[str]:
    out: set[str] = set()
    for rx in _ENDPOINT_RES:
        for m in rx.findall(text):
            v = m if isinstance(m, str) else m[0]
            v = v.strip()
            if not v or len(v) > 300:
                continue
            if v.lower().endswith(_STATIC_EXT):
                continue
            if v.startswith(("data:", "javascript:", "#", "mailto:", "tel:")):
                continue
            # bruit courant : types MIME, versions, etc.
            if v.count("/") == 0 and "." in v and not v.startswith("http"):
                continue
            out.add(v)
    return out


def _find_secrets(text: str) -> list[dict]:
    hits = []
    seen = set()
    for label, rx in _SECRET_RES.items():
        for m in rx.findall(text):
            val = m if isinstance(m, str) else (m[0] if m else "")
            full = next((mm.group(0) for mm in rx.finditer(text)), val) if not val else val
            key = (label, val or full)
            if key in seen:
                continue
            seen.add(key)
            hits.append({"type": label, "valeur": (val or full)[:200]})
    return hits


async def recon(url: str, via_caido: bool = False, max_scripts: int = 25) -> dict:
    url = url.strip()
    if not urlparse(url).scheme:
        url = "http://" + url
    sources: list[tuple[str, str]] = []  # (étiquette, contenu)
    errors: list[str] = []

    async with web_tools.make_client(via_caido, timeout=15) as client:
        try:
            resp = await client.get(url)
        except Exception as e:  # noqa: BLE001
            return {"verdict": f"Impossible de charger la page : {e}", "ok": False}
        html = resp.text
        sources.append(("(page)", html))

        srcs = _SCRIPT_SRC_RE.findall(html)
        fetched = 0
        for src in srcs:
            if fetched >= max_scripts:
                break
            full = urljoin(url, src)
            if full.lower().split("?")[0].endswith(_STATIC_EXT) and not full.lower().split("?")[0].endswith(".map"):
                pass
            try:
                r = await client.get(full)
                if r.status_code == 200 and r.text:
                    sources.append((src, r.text))
                    fetched += 1
            except Exception as e:  # noqa: BLE001
                errors.append(f"{src}: {e}")
        for inline in _INLINE_SCRIPT_RE.findall(html):
            if inline.strip():
                sources.append(("(script inline)", inline))

    endpoints: set[str] = set()
    secrets: list[dict] = []
    secret_seen = set()
    for _label, content in sources:
        endpoints |= _find_endpoints(content, url)
        for h in _find_secrets(content):
            k = (h["type"], h["valeur"])
            if k not in secret_seen:
                secret_seen.add(k)
                secrets.append(h)

    eps = sorted(endpoints)
    verdict_bits = [f"{len(eps)} endpoint(s)", f"{len(secrets)} secret(s) potentiel(s)",
                    f"{len(sources) - 1} script(s) analysé(s)"]
    return {
        "ok": True,
        "verdict": " · ".join(verdict_bits) + ". Les « secrets » sont des motifs suspects à vérifier "
                   "(beaucoup de faux positifs possibles).",
        "endpoints": eps[:500],
        "secrets": secrets[:200],
        "scripts_analyses": [lbl for lbl, _ in sources if lbl not in ("(page)",)][:max_scripts],
        "erreurs": errors[:20],
    }
