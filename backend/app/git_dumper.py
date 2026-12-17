"""Récupère un dépôt .git exposé sur un serveur web et reconstruit les
fichiers source, en Python pur (pas besoin du binaire git).

Classique du web CTF : un `.git/` laissé accessible permet de retrouver tout
le code source (et souvent des secrets dans l'historique). On télécharge les
fichiers connus du dossier, on lit l'index et on remonte les commits/arbres
pour rapatrier chaque blob, qu'on décompresse (zlib) et qu'on réécrit.

Objets « packés » (.pack) : on les télécharge et, si le binaire git est
présent localement, on les déballe avec `git unpack-objects` ; sinon on les
garde tels quels dans le .git reconstruit.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import zlib

from . import web_tools

# Fichiers « statiques » du .git qu'on tente toujours.
_KNOWN = [
    "HEAD", "ORIG_HEAD", "FETCH_HEAD", "config", "description", "packed-refs",
    "COMMIT_EDITMSG", "index",
    "info/refs", "info/exclude",
    "logs/HEAD",
    "refs/heads/main", "refs/heads/master", "refs/heads/develop",
    "objects/info/packs",
]

_SHA_RE = re.compile(rb"\b[0-9a-f]{40}\b")


def _obj_path(sha: str) -> str:
    return f"objects/{sha[:2]}/{sha[2:]}"


def _parse_index(data: bytes) -> list[tuple[str, str]]:
    """Index git (DIRC). Renvoie [(sha_hex, chemin), ...]."""
    out: list[tuple[str, str]] = []
    if data[:4] != b"DIRC":
        return out
    version, count = struct.unpack(">II", data[4:12])
    pos = 12
    for _ in range(count):
        if pos + 62 > len(data):
            break
        # 40 octets de stats, puis sha(20), puis flags(2)
        sha = data[pos + 40:pos + 60].hex()
        flags = struct.unpack(">H", data[pos + 60:pos + 62])[0]
        name_len = flags & 0x0FFF
        start = pos + 62
        if version >= 3 and (flags & 0x4000):
            start += 2  # flags étendus
        if name_len < 0x0FFF:
            name = data[start:start + name_len]
            end = start + name_len
        else:
            nul = data.index(b"\x00", start)
            name = data[start:nul]
            end = nul
        out.append((sha, name.decode("utf-8", "replace")))
        # padding jusqu'au prochain multiple de 8 (au moins 1 NUL)
        entry_len = end - pos
        pad = 8 - (entry_len % 8) if entry_len % 8 else 8
        pos = end + pad
    return out


def _parse_tree(content: bytes) -> list[tuple[str, str, str]]:
    """Objet tree. Renvoie [(mode, nom, sha_hex), ...]."""
    out = []
    i = 0
    while i < len(content):
        sp = content.index(b" ", i)
        mode = content[i:sp].decode()
        nul = content.index(b"\x00", sp)
        name = content[sp + 1:nul].decode("utf-8", "replace")
        sha = content[nul + 1:nul + 21].hex()
        out.append((mode, name, sha))
        i = nul + 21
    return out


def _unwrap(raw: bytes) -> tuple[str, bytes]:
    """Décompresse un objet loose et sépare type/contenu."""
    dec = zlib.decompress(raw)
    sp = dec.index(b" ")
    nul = dec.index(b"\x00", sp)
    return dec[:sp].decode(), dec[nul + 1:]


async def dump(base_url: str, out_dir: str, via_caido: bool = False,
               max_objects: int = 5000) -> dict:
    """Télécharge le .git exposé à base_url et reconstruit les fichiers.

    base_url : racine du site ou URL finissant par /.git/ (on normalise).
    out_dir  : dossier de sortie (créé). Les sources vont dans out_dir/,
               le dépôt brut dans out_dir/.git/.
    """
    base = base_url.strip()
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    base = base.rstrip("/")
    if base.endswith("/.git"):
        git_base = base
    else:
        git_base = base + "/.git"

    os.makedirs(out_dir, exist_ok=True)
    git_out = os.path.join(out_dir, ".git")
    log: list[str] = []
    fetched_objs: set[str] = set()
    failed_objs: set[str] = set()
    pending: set[str] = set()
    file_blobs: dict[str, str] = {}   # chemin -> sha du blob
    packs: list[str] = []

    async with web_tools.make_client(via_caido, timeout=15) as client:

        async def get(rel: str) -> bytes | None:
            url = f"{git_base}/{rel}"
            try:
                r = await client.get(url)
            except Exception as e:  # noqa: BLE001
                log.append(f"erreur réseau {rel} : {e}")
                return None
            if r.status_code != 200 or not r.content:
                return None
            # Une page HTML renvoyée à la place d'un fichier = pas de .git ici.
            ct = r.headers.get("content-type", "")
            if "text/html" in ct and rel not in ("info/exclude",):
                return None
            return r.content

        def save_raw(rel: str, content: bytes):
            dest = os.path.join(git_out, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(content)

        # 1. Fichiers connus
        for rel in _KNOWN:
            c = await get(rel)
            if c is None:
                continue
            save_raw(rel, c)
            log.append(f"ok {rel} ({len(c)} o)")
            # Récupère les sha qui traînent (refs, logs, HEAD indirect)
            if rel == "index":
                for sha, path in _parse_index(c):
                    pending.add(sha)
                    file_blobs[path] = sha
            elif rel == "objects/info/packs":
                for m in re.findall(rb"pack-[0-9a-f]{40}\.pack", c):
                    packs.append(m.decode())
            else:
                for m in _SHA_RE.findall(c):
                    pending.add(m.decode())

        if not any(os.path.exists(os.path.join(git_out, k)) for k in ("HEAD", "index", "config")):
            return {"ok": False,
                    "erreur": f"Aucun fichier .git récupéré à {git_base}/ — "
                              "le dossier n'est probablement pas exposé, ou l'URL est fausse.",
                    "journal": log}

        # 2. Télécharge les objets loose en BFS (commits -> trees -> blobs)
        while pending and len(fetched_objs) < max_objects:
            sha = pending.pop()
            if sha in fetched_objs or sha in failed_objs or len(sha) != 40:
                continue
            raw = await get(_obj_path(sha))
            if raw is None:
                failed_objs.add(sha)
                continue
            save_raw(_obj_path(sha), raw)
            fetched_objs.add(sha)
            try:
                typ, content = _unwrap(raw)
            except Exception:  # noqa: BLE001
                continue
            if typ == "commit":
                for m in _SHA_RE.findall(content):
                    pending.add(m.decode())
            elif typ == "tree":
                for mode, name, csha in _parse_tree(content):
                    pending.add(csha)

        # 3. Packs (si présents)
        for pk in packs:
            for suffix in (".pack", ".idx"):
                rel = f"objects/pack/{pk[:-5]}{suffix}"
                c = await get(rel)
                if c:
                    save_raw(rel, c)
                    log.append(f"ok {rel} ({len(c)} o)")

    # 4. Reconstruit les fichiers depuis les blobs connus (index + arbres)
    #    On relit les objets loose déjà sauvés sur disque.
    def read_obj(sha: str) -> tuple[str, bytes] | None:
        p = os.path.join(git_out, _obj_path(sha))
        if not os.path.exists(p):
            return None
        try:
            with open(p, "rb") as f:
                return _unwrap(f.read())
        except Exception:  # noqa: BLE001
            return None

    # Complète file_blobs en remontant les arbres depuis HEAD (fichiers hors index).
    def walk_tree(tree_sha: str, prefix: str):
        obj = read_obj(tree_sha)
        if not obj or obj[0] != "tree":
            return
        for mode, name, csha in _parse_tree(obj[1]):
            path = f"{prefix}{name}"
            if mode.startswith("4"):  # sous-dossier
                walk_tree(csha, path + "/")
            else:
                file_blobs.setdefault(path, csha)

    # 4a. Si des packs ont été récupérés et que git est dispo, déballe-les en
    #     objets loose AVANT de reconstruire, pour sortir aussi leurs fichiers.
    pack_note = ""
    if packs:
        pack_dir = os.path.join(git_out, "objects", "pack")
        git_bin = _which_git()
        if git_bin and os.path.isdir(pack_dir):
            try:
                subprocess.run([git_bin, "init", "-q"], cwd=out_dir, check=False,
                               capture_output=True, timeout=30)
                pack_files = [p for p in os.listdir(pack_dir) if p.endswith(".pack")]
                for pf in pack_files:
                    # unpack-objects ignore un pack déjà « installé » (son .idx
                    # présent). On déplace le pack hors du dépôt pour forcer le
                    # dé-packing en objets loose.
                    src = os.path.join(pack_dir, pf)
                    tmp = os.path.join(out_dir, pf)
                    os.replace(src, tmp)
                    idx = os.path.join(pack_dir, pf[:-5] + ".idx")
                    if os.path.exists(idx):
                        os.remove(idx)
                    with open(tmp, "rb") as f:
                        subprocess.run([git_bin, "unpack-objects", "-q"],
                                       cwd=out_dir, stdin=f, check=False,
                                       capture_output=True, timeout=60)
                    os.remove(tmp)
                pack_note = "Packs déballés avec git en objets loose."
            except Exception as e:  # noqa: BLE001
                pack_note = f"Packs présents mais déballage échoué : {e}"
        else:
            pack_note = (f"{len(packs)} pack(s) téléchargé(s) dans {pack_dir}. "
                         "git non trouvé : utilise `git unpack-objects` manuellement.")

    head = os.path.join(git_out, "HEAD")
    if os.path.exists(head):
        try:
            ref = open(head).read().strip()
            ref_sha = None
            if ref.startswith("ref:"):
                rp = os.path.join(git_out, ref.split(" ", 1)[1].strip())
                if os.path.exists(rp):
                    ref_sha = open(rp).read().strip()
            elif re.fullmatch(r"[0-9a-f]{40}", ref):
                ref_sha = ref
            if ref_sha:
                commit = read_obj(ref_sha)
                if commit and commit[0] == "commit":
                    m = re.search(rb"tree ([0-9a-f]{40})", commit[1])
                    if m:
                        walk_tree(m.group(1).decode(), "")
        except Exception:  # noqa: BLE001
            pass

    written = []
    for path, sha in sorted(file_blobs.items()):
        obj = read_obj(sha)
        if not obj or obj[0] != "blob":
            continue
        safe = os.path.normpath(path).lstrip("/")
        if safe.startswith(".."):
            continue
        dest = os.path.join(out_dir, safe)
        os.makedirs(os.path.dirname(dest) or out_dir, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(obj[1])
        written.append(safe)

    verdict = (f"{len(written)} fichier(s) reconstruit(s) dans {out_dir}. "
               f"{len(fetched_objs)} objet(s) loose récupéré(s).")
    if not written and packs:
        verdict += (" Objets packés : lance "
                    f"`cd {out_dir} && git checkout -- .` pour sortir le reste.")
    elif not written:
        verdict = (".git accessible mais aucun blob reconstruit. L'historique est "
                   "peut-être entièrement packé : vérifie objects/pack/.")
    return {
        "ok": True,
        "git_base": git_base,
        "dossier_sortie": out_dir,
        "fichiers_reconstruits": written[:500],
        "nb_fichiers": len(written),
        "objets_recuperes": len(fetched_objs),
        "objets_manquants": len(failed_objs),
        "packs": packs,
        "note_packs": pack_note,
        "verdict": verdict,
        "journal": log[:60],
    }


def _which_git() -> str | None:
    from shutil import which
    return which("git")
