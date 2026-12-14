"""Hashcat « sans ligne de commande » : on choisit en cliquant le type de
hash (auto-détecté), le mode d'attaque, la wordlist/les règles ou le masque,
et hashcat tourne en job de fond avec progression en direct (vitesse, ETA,
pourcentage) — cf. routers/jobs.py pour le suivi.

Rien n'est assemblé depuis une entrée distante : la commande est construite
ici à partir de champs validés, jamais via un shell.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..config import WORDLISTS_DIR, find_rockyou
from ..jobs import manager
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/hashcat", tags=["hashcat"])


# ── Catalogue des types de hash les plus courants en CTF ────────────────
# (mode hashcat -m, libellé lisible, exemple). Volontairement court : la
# liste complète de hashcat fait des centaines d'entrées, on garde celles
# qu'on croise vraiment, et l'auto-détection propose le bon numéro.
HASH_MODES: list[dict] = [
    {"mode": "0", "name": "MD5", "example": "8743b52063cd84097a65d1633f5c74f5"},
    {"mode": "100", "name": "SHA1", "example": "b89eaac7e61417341b710b727768294d0e6a277b"},
    {"mode": "1400", "name": "SHA-256", "example": "127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935"},
    {"mode": "1700", "name": "SHA-512", "example": "..."},
    {"mode": "1000", "name": "NTLM (Windows)", "example": "b4b9b02e6f09a9bd760f388b67351e2b"},
    {"mode": "3000", "name": "LM (Windows ancien)", "example": "299bd128c1101fd6"},
    {"mode": "1800", "name": "sha512crypt $6$ (Linux /etc/shadow)", "example": "$6$..."},
    {"mode": "500", "name": "md5crypt $1$ (Linux ancien)", "example": "$1$..."},
    {"mode": "7400", "name": "sha256crypt $5$", "example": "$5$..."},
    {"mode": "3200", "name": "bcrypt $2*$ (Blowfish)", "example": "$2a$..."},
    {"mode": "1500", "name": "descrypt (crypt classique)", "example": "48c/R8JAv757A"},
    {"mode": "10", "name": "md5($pass.$salt)", "example": "hash:sel"},
    {"mode": "20", "name": "md5($salt.$pass)", "example": "hash:sel"},
    {"mode": "110", "name": "sha1($pass.$salt)", "example": "hash:sel"},
    {"mode": "160", "name": "HMAC-SHA1 (clé = $salt)", "example": "hash:sel"},
    {"mode": "900", "name": "MD4", "example": "..."},
    {"mode": "1100", "name": "Domain Cached Credentials (DCC)", "example": "..."},
    {"mode": "2100", "name": "DCC2 / mscash2", "example": "$DCC2$..."},
    {"mode": "5500", "name": "NetNTLMv1", "example": "..."},
    {"mode": "5600", "name": "NetNTLMv2", "example": "..."},
    {"mode": "13100", "name": "Kerberos TGS-REP (Kerberoast)", "example": "$krb5tgs$..."},
    {"mode": "18200", "name": "Kerberos AS-REP (ASREProast)", "example": "$krb5asrep$..."},
    {"mode": "2500", "name": "WPA/WPA2 (ancien .hccapx)", "example": "..."},
    {"mode": "22000", "name": "WPA-PBKDF2/PMKID (.hc22000)", "example": "..."},
    {"mode": "16800", "name": "WPA-PMKID-PBKDF2", "example": "..."},
    {"mode": "11600", "name": "7-Zip", "example": "$7z$..."},
    {"mode": "13600", "name": "WinZip (ZIP AES)", "example": "$zip2$..."},
    {"mode": "17200", "name": "PKZIP (ZipCrypto)", "example": "$pkzip2$..."},
    {"mode": "12500", "name": "RAR3-hp", "example": "$RAR3$..."},
    {"mode": "13000", "name": "RAR5", "example": "$rar5$..."},
    {"mode": "10500", "name": "PDF 1.4-1.6 (Acrobat 5-8)", "example": "$pdf$..."},
    {"mode": "9400", "name": "Office 2007", "example": "$office$..."},
    {"mode": "9500", "name": "Office 2010", "example": "$office$..."},
    {"mode": "9600", "name": "Office 2013", "example": "$office$..."},
    {"mode": "16900", "name": "Ansible Vault", "example": "$ansible$..."},
    {"mode": "22911", "name": "JWT (HS256/384/512)", "example": "eyJ...header.payload.sig"},
    {"mode": "400", "name": "phpass (WordPress/Drupal/phpBB)", "example": "$P$..."},
    {"mode": "2611", "name": "vBulletin < 3.8.5 (md5(md5($pass).$salt))", "example": "hash:sel"},
    {"mode": "7900", "name": "Drupal 7", "example": "$S$..."},
    {"mode": "3710", "name": "md5($salt.md5($pass))", "example": "hash:sel"},
    {"mode": "99999", "name": "Autre — je saisis le numéro à la main", "example": ""},
]


# ── Mapping de secours : regex d'un hash nu → modes probables ───────────
# utilisé quand `hashcat --identify` n'est pas disponible.
_FALLBACK_PATTERNS: list[tuple[str, list[str]]] = [
    (r"^[a-f0-9]{32}$", ["0", "1000", "900"]),  # MD5 / NTLM / MD4
    (r"^[a-f0-9]{40}$", ["100"]),                                  # SHA1
    (r"^[a-f0-9]{64}$", ["1400"]),                                 # SHA256
    (r"^[a-f0-9]{128}$", ["1700"]),                                # SHA512
    (r"^[a-f0-9]{16}$", ["3000"]),                                 # LM
    (r"^\$1\$", ["500"]),
    (r"^\$2[aby]\$", ["3200"]),
    (r"^\$5\$", ["7400"]),
    (r"^\$6\$", ["1800"]),
    (r"^\$P\$", ["400"]),
    (r"^\$H\$", ["400"]),
    (r"^\$S\$", ["7900"]),
    (r"^\$apr1\$", ["1600"]),
    (r"^\$krb5tgs\$", ["13100"]),
    (r"^\$krb5asrep\$", ["18200"]),
    (r"^\$7z\$", ["11600"]),
    (r"^\$zip2\$", ["13600"]),
    (r"^\$pkzip2\$", ["17200"]),
    (r"^\$RAR3\$", ["12500"]),
    (r"^\$rar5\$", ["13000"]),
    (r"^\$office\$", ["9400", "9500", "9600"]),
    (r"^\$pdf\$", ["10500", "10600", "10700"]),
    (r"^eyJ[\w-]+\.eyJ[\w-]+\.", ["22911"]),  # JWT
]


def _hashcat_dir() -> Path | None:
    """Trouve le dossier d'installation de hashcat (pour ses règles)."""
    exe = shutil.which("hashcat")
    candidates = []
    if exe:
        real = Path(exe).resolve()
        candidates += [real.parent.parent / "share" / "hashcat", real.parent]
    candidates += [Path("/usr/share/hashcat"), Path("/usr/local/share/hashcat"),
                   Path("/opt/hashcat")]
    for c in candidates:
        if (c / "rules").is_dir():
            return c
    return None


_available_cache: dict | None = None


@router.get("/available")
def available(refresh: bool = False):
    """hashcat installé ? quels backends (GPU/CPU) ? (met en cache : `hashcat
    -I` prend une poignée de secondes)."""
    global _available_cache
    if _available_cache is not None and not refresh:
        return _available_cache
    if not tool_available("hashcat"):
        _available_cache = {"available": False,
                            "hint": "hashcat non installé — lance scripts/setup.sh "
                                    "ou installe le paquet hashcat."}
        return _available_cache
    ver = run_cmd(["hashcat", "--version"], timeout=10)
    info = run_cmd(["hashcat", "-I"], timeout=25)
    devices: list[dict] = []
    cur: dict = {}
    has_gpu = False
    for line in (info.stdout or "").splitlines():
        line = line.strip()
        m = re.match(r"Type\.*:\s*(\w+)", line)
        n = re.match(r"Name\.*:\s*(.+)", line)
        if n:
            cur["name"] = n.group(1).strip()
        if m:
            cur["type"] = m.group(1).strip()
            if cur.get("name"):
                devices.append(cur)
                if cur["type"].upper() == "GPU":
                    has_gpu = True
                cur = {}
    _available_cache = {
        "available": True,
        "version": (ver.stdout or "").strip(),
        "devices": devices,
        "has_gpu": has_gpu,
        "needs_force": not has_gpu,  # pas de GPU -> --force souvent requis (WSL/VM/CPU)
    }
    return _available_cache


@router.get("/modes")
def modes():
    return {"modes": HASH_MODES}


class IdentifyBody(BaseModel):
    hash_value: str


@router.post("/identify")
def identify(body: IdentifyBody):
    """Propose les modes -m probables pour un hash. Utilise `hashcat
    --identify` si dispo (le plus fiable), sinon un mapping regex."""
    h = (body.hash_value or "").strip().splitlines()[0].strip() if body.hash_value.strip() else ""
    if not h:
        raise HTTPException(400, "hash vide")

    name_by_mode = {m["mode"]: m["name"] for m in HASH_MODES}
    candidates: list[dict] = []

    # 1) hashcat --identify (fiable, mais présent seulement sur hashcat récent)
    if tool_available("hashcat"):
        with tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False) as f:
            f.write(h + "\n")
            hf = f.name
        r = run_cmd(["hashcat", "--identify", hf, "--machine-readable"], timeout=15)
        if r.ok and r.stdout.strip():
            for line in r.stdout.splitlines():
                mm = re.match(r"\s*(\d+)\s*\|\s*(.+?)\s*\|", line)
                if mm:
                    mode = mm.group(1)
                    candidates.append({"mode": mode,
                                       "name": mm.group(2).strip() or name_by_mode.get(mode, "?")})
        elif r.stdout.strip():
            # format non-machine : "   0 | MD5 | Raw Hash"
            for line in r.stdout.splitlines():
                mm = re.match(r"\s*(\d+)\s*\|\s*(.+)", line)
                if mm:
                    candidates.append({"mode": mm.group(1),
                                       "name": mm.group(2).split("|")[0].strip()})

    # 2) repli regex si --identify a échoué ou n'existe pas
    if not candidates:
        for pat, modes_ in _FALLBACK_PATTERNS:
            if re.match(pat, h, re.I):
                for mode in modes_:
                    base = mode.split()[0]
                    candidates.append({"mode": base,
                                       "name": name_by_mode.get(base, mode)})
                break

    # dédoublonne en gardant l'ordre
    seen = set()
    uniq = []
    for c in candidates:
        if c["mode"] not in seen:
            seen.add(c["mode"])
            uniq.append(c)

    return {
        "candidates": uniq,
        "method": "hashcat --identify" if uniq and tool_available("hashcat") else "regex",
        "note": "" if uniq else "Type non reconnu automatiquement — choisis le mode à la main dans la liste.",
    }


@router.get("/wordlists")
def wordlists():
    """Wordlists disponibles sur la machine, pour le menu déroulant."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(path: str, label: str):
        p = Path(path)
        if p.exists() and str(p) not in seen:
            seen.add(str(p))
            try:
                size = p.stat().st_size
            except OSError:
                size = 0
            out.append({"path": str(p), "label": label, "size": size})

    ry = find_rockyou()
    if ry:
        add(ry, "rockyou.txt (le grand classique)")
    common = {
        "SecLists — 10 millions top 1000000": WORDLISTS_DIR / "Passwords" / "Common-Credentials" / "10-million-password-list-top-1000000.txt",
        "SecLists — top 100000": WORDLISTS_DIR / "Passwords" / "Common-Credentials" / "10-million-password-list-top-100000.txt",
        "SecLists — top 10000": WORDLISTS_DIR / "Passwords" / "Common-Credentials" / "10-million-password-list-top-10000.txt",
        "SecLists — mots de passe les plus utilisés 2024": WORDLISTS_DIR / "Passwords" / "Common-Credentials" / "2024-197_most_used_passwords.txt",
        "SecLists — darkweb2017 top 10000": WORDLISTS_DIR / "Passwords" / "darkweb2017-top10000.txt",
    }
    for label, p in common.items():
        add(str(p), label)
    for extra in ("/usr/share/wordlists/fasttrack.txt",
                  "/usr/share/wordlists/nmap.lst"):
        add(extra, Path(extra).name)
    return {"wordlists": out, "has_any": bool(out)}


@router.get("/rules")
def rules():
    """Fichiers de règles hashcat détectés (best64, dive...)."""
    d = _hashcat_dir()
    out: list[dict] = []
    if d:
        rdir = d / "rules"
        preferred = ["best64.rule", "rockyou-30000.rule", "d3ad0ne.rule",
                     "dive.rule", "T0XlC.rule", "generated2.rule", "leetspeak.rule",
                     "toggles1.rule", "toggles2.rule", "InsidePro-PasswordsPro.rule"]
        files = {p.name: p for p in rdir.glob("*.rule")}
        for name in preferred:
            if name in files:
                out.append({"path": str(files[name]), "name": name})
        for name, p in sorted(files.items()):
            if name not in preferred:
                out.append({"path": str(p), "name": name})
    return {"rules": out, "dir": str(d / "rules") if d else None, "has_any": bool(out)}


# ── Lancement d'une attaque en job de fond ───────────────────────────────
MASK_CHARSETS = {  # pour la légende côté UI
    "?l": "a-z", "?u": "A-Z", "?d": "0-9", "?s": "symboles !\"#$…",
    "?a": "tout imprimable (?l?u?d?s)", "?h": "0-9a-f", "?H": "0-9A-F", "?b": "0x00-0xff",
}


class StartBody(BaseModel):
    hashes: str                       # un ou plusieurs hashs, un par ligne
    mode: str                         # -m
    attack: str = "0"                 # -a : 0 dict, 3 masque, 1 combinateur, 6 dict+masque, 7 masque+dict
    wordlist: str | None = None       # chemin (attaques 0/1/6/7)
    wordlist2: str | None = None      # 2e wordlist (attaque 1 combinateur)
    rules: str | None = None          # chemin fichier .rule (attaque 0)
    mask: str | None = None           # masque (attaques 3/6/7)
    increment: bool = False           # --increment (masque)
    increment_min: int | None = None
    increment_max: int | None = None
    optimized: bool = False           # -O (noyau optimisé, limite la longueur)
    workload: int = 2                 # -w
    force: bool | None = None         # --force (CPU/VM/WSL) ; None = auto


def _parse_status_line(job, line: str) -> None:
    """hashcat --status-json émet un objet JSON par mise à jour : on en tire
    pourcentage, vitesse, ETA, et nb de hashs récupérés."""
    line = line.strip()
    if not line.startswith("{"):
        return
    try:
        s = json.loads(line)
    except ValueError:
        return
    if not isinstance(s, dict) or "progress" not in s:
        return
    prog = s.get("progress") or [0, 0]
    done, total = (prog + [0, 0])[:2]
    percent = round(done / total * 100, 2) if total else 0.0
    speed = 0
    for dev in s.get("devices", []) or []:
        speed += dev.get("speed", 0) or 0
    rec = s.get("recovered_hashes") or [0, 0]
    rec_done, rec_total = (rec + [0, 0])[:2]
    est_stop = s.get("estimated_stop") or 0
    eta = max(0, int(est_stop - time.time())) if est_stop else None
    job.progress.update({
        "percent": percent,
        "done": done, "total": total,
        "speed": speed,                       # hashs/s (somme devices)
        "recovered": rec_done, "recovered_total": rec_total,
        "eta_seconds": eta,
        "status_code": s.get("status"),
        "elapsed": round(time.time() - job.started_at, 1),
    })


def _make_finalize(outfile: str, hashfile: str):
    def finalize(job) -> None:
        cracked: list[dict] = []
        try:
            for line in Path(outfile).read_text(errors="replace").splitlines():
                if not line:
                    continue
                # --outfile-format 3 : hash[:sel]:plain — le mot de passe est
                # le dernier champ après ':'
                parts = line.split(":")
                plain = parts[-1]
                cracked.append({"line": line, "plain": plain})
        except OSError:
            pass
        job.result["cracked"] = cracked
        if cracked:
            job.result["verdict"] = "Mot de passe trouvé : " + ", ".join(
                c["plain"] for c in cracked)
            job.result["found"] = True
        else:
            sc = job.progress.get("status_code")
            if job.status == "canceled":
                job.result["verdict"] = "Annulé."
            elif sc == 5 or job.progress.get("percent", 0) >= 100:
                job.result["verdict"] = ("Espace de recherche épuisé sans trouver — "
                                         "essaie une autre wordlist, des règles, ou un masque plus large.")
            else:
                job.result["verdict"] = "Terminé sans résultat trouvé."
            job.result["found"] = False
    return finalize


@router.post("/start")
def start(body: StartBody):
    if not tool_available("hashcat"):
        raise HTTPException(409, "hashcat non installé")
    hashes = (body.hashes or "").strip()
    if not hashes:
        raise HTTPException(400, "aucun hash fourni")
    mode = (body.mode or "").strip()
    if not re.fullmatch(r"\d{1,6}", mode):
        raise HTTPException(400, "mode -m invalide")

    # fichiers temporaires : hashs en entrée, résultat en sortie
    hf = tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False)
    hf.write(hashes.replace("\r\n", "\n").rstrip("\n") + "\n")
    hf.close()
    of = tempfile.NamedTemporaryFile("w", suffix=".out", delete=False)
    of.close()

    cmd = ["hashcat", "-m", mode, "-a", body.attack,
           "--status", "--status-json", "--status-timer", "2",
           "--potfile-disable", "--outfile-format", "3", "-o", of.name,
           "-w", str(max(1, min(4, body.workload)))]

    info = available()
    force = body.force
    if force is None:
        force = bool(info.get("needs_force"))
    if force:
        cmd.append("--force")
    if body.optimized:
        cmd.append("-O")

    attack = body.attack
    if attack == "0":  # dictionnaire (+ règles)
        wl = body.wordlist or find_rockyou()
        if not wl:
            raise HTTPException(409, "aucune wordlist (choisis-en une ou installe rockyou.txt)")
        cmd += [hf.name, wl]
        if body.rules:
            cmd += ["-r", body.rules]
    elif attack == "3":  # masque / force brute
        mask = (body.mask or "").strip()
        if not mask:
            raise HTTPException(400, "masque vide (ex: ?d?d?d?d pour 4 chiffres)")
        if body.increment:
            cmd.append("--increment")
            if body.increment_min:
                cmd += ["--increment-min", str(body.increment_min)]
            if body.increment_max:
                cmd += ["--increment-max", str(body.increment_max)]
        cmd += [hf.name, mask]
    elif attack == "1":  # combinateur : deux wordlists
        wl = body.wordlist or find_rockyou()
        wl2 = body.wordlist2 or wl
        if not wl:
            raise HTTPException(409, "aucune wordlist")
        cmd += [hf.name, wl, wl2]
    elif attack in ("6", "7"):  # hybride dict+masque / masque+dict
        wl = body.wordlist or find_rockyou()
        mask = (body.mask or "").strip()
        if not wl or not mask:
            raise HTTPException(400, "l'hybride demande une wordlist ET un masque")
        cmd += ([hf.name, wl, mask] if attack == "6" else [hf.name, mask, wl])
    else:
        raise HTTPException(400, f"mode d'attaque -a {attack} non géré")

    label = f"hashcat -m {mode} -a {attack}"
    job = manager.start(cmd, label=label,
                        on_line=_parse_status_line,
                        finalize=_make_finalize(of.name, hf.name))
    return {"job_id": job.id, "label": label, "cmd": cmd}
