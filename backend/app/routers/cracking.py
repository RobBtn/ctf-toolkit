"""Catégorie « Cracking » : casser un mot de passe.

Casse un ZIP protégé (ZipCrypto) par liste intégrée + wordlist optionnelle,
en Python pur. L'identification et le cassage de hash restent servis par le
routeur crypto (hashid / crack), que l'onglet Cracking réutilise côté front.
"""
from __future__ import annotations

import zipfile

from fastapi import APIRouter, HTTPException

from .. import challenges_core as core

router = APIRouter(prefix="/api/cracking", tags=["cracking"])

# petite liste de secours (triée du plus probable au moins), suffisante pour
# beaucoup de ZIP de CTF ; l'utilisateur ajoute une vraie wordlist au besoin.
_COMMON = [
    "password", "123456", "12345678", "123456789", "12345", "1234", "qwerty",
    "admin", "root", "toor", "letmein", "secret", "flag", "ctf", "password1",
    "abc123", "111111", "000000", "iloveyou", "monkey", "dragon", "sunshine",
    "princess", "football", "welcome", "login", "passw0rd", "hunter2", "azerty",
    "motdepasse", "soleil", "test", "test123", "changeme", "superman", "batman",
    "master", "hello", "whatever", "zxcvbn", "qwertyuiop", "1q2w3e4r", "pass",
    "p@ssw0rd", "administrator", "guest", "user", "demo", "12341234",
]


def _resolve(ctf, cat, chall, relpath):
    try:
        return core.resolve_in_challenge(ctf, cat, chall, "files", relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/{ctf}/{cat}/{chall}/zip-crack")
def zip_crack(ctf: str, cat: str, chall: str, relpath: str,
              wordlist: str | None = None, max_words: int = 200000):
    """Essaie de trouver le mot de passe d'un ZIP chiffré : wordlist fournie
    (un fichier de `files/`, un mot par ligne) puis liste intégrée."""
    src = _resolve(ctf, cat, chall, relpath)
    if not src.exists() or not src.is_file():
        raise HTTPException(404, "fichier introuvable")
    try:
        zf = zipfile.ZipFile(src)
    except zipfile.BadZipFile:
        raise HTTPException(400, "ce fichier n'est pas un ZIP valide")

    encrypted = [i for i in zf.infolist() if i.flag_bits & 0x1]
    if not encrypted:
        return {"verdict": "ZIP non chiffré : aucun mot de passe à casser (extrais-le directement).",
                "chiffre": False, "fichiers": [i.filename for i in zf.infolist()]}
    target = min(encrypted, key=lambda i: i.file_size or 1)  # le plus petit = test le plus rapide

    words: list[str] = []
    seen: set[str] = set()
    if wordlist:
        wl = _resolve(ctf, cat, chall, wordlist)
        if wl.exists():
            for line in wl.read_text(encoding="utf-8", errors="replace").splitlines():
                w = line.rstrip("\r\n")
                if w and w not in seen:
                    seen.add(w); words.append(w)
    for w in _COMMON:
        if w not in seen:
            seen.add(w); words.append(w)
    words = words[:max_words]

    tested = 0
    for w in words:
        tested += 1
        try:
            zf.read(target.filename, pwd=w.encode("utf-8", "ignore"))
        except (RuntimeError, zipfile.BadZipFile):
            continue  # mauvais mot de passe
        except NotImplementedError:
            raise HTTPException(409, "ZIP en AES (WinZip) : non géré par le casseur intégré, utilise `7z`/`john`.")
        except Exception:  # noqa: BLE001
            continue
        return {"verdict": f"Mot de passe trouvé : {w}", "mot_de_passe": w,
                "cible": target.filename, "essais": tested}
    return {"verdict": f"Aucun des {tested} mot(s) de passe testé(s) ne marche. "
                       "Ajoute une vraie wordlist (fichier dans files/, un mot par ligne).",
            "mot_de_passe": None, "cible": target.filename, "essais": tested}
