"""Gestion de l'arborescence des challenges — mêmes conventions que la
commande shell `ctf` (fish) : CTF_DIR/<ctf>/<catégorie>/<challenge>/
  files/   fichiers du challenge (archives extraites, binaires +x)
  loot/    ce qu'on récupère pendant l'exploitation
  scans/   recon.txt + *.exif/*.strings/*.binwalk/*.spectro.png/*.qr.txt
  notes.md carnet de bord (catégorie, fichiers, ligne "- Flag :")
  solve.py script d'exploitation (template pwntools/requests selon la catégorie)

Un challenge créé depuis le terminal (`ctf`) ou depuis l'appli web a donc
exactement la même forme : les deux sont interchangeables.
"""
from __future__ import annotations

import json
import re
import shutil
import stat
import tarfile
import zipfile
from datetime import date
from pathlib import Path

from .config import CTF_DIR, CHALLENGE_SUBDIRS, CURRENT_WORKSPACE_FILE, DOWNLOADS_DIR, STATE_DIR
from .process_utils import run_cmd, tool_available

SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def slugify(name: str, default: str = "misc") -> str:
    name = SLUG_RE.sub("-", name.strip()).strip("-")
    return name or default


def list_ctfs() -> list[str]:
    if not CTF_DIR.exists():
        return []
    return sorted(
        p.name for p in CTF_DIR.iterdir()
        if p.is_dir() and p.name != "vpn"
    )


def list_categories(ctf: str) -> list[str]:
    d = CTF_DIR / ctf
    if not d.exists():
        return []
    return sorted(p.name for p in d.iterdir() if p.is_dir())


def list_challenges(ctf: str, cat: str) -> list[str]:
    d = CTF_DIR / ctf / cat
    if not d.exists():
        return []
    return sorted(p.name for p in d.iterdir() if p.is_dir())


def list_challenges_summary(ctf: str, cat: str) -> list[dict]:
    """Comme list_challenges, mais avec de quoi reconnaître un challenge dans
    l'écran "reprendre" (flag déjà trouvé ou non, dernière activité) -- sans
    ça, l'écran ne montre qu'un nom nu et on ne sait plus lequel reprendre
    quand il y en a plusieurs dans la même catégorie."""
    d = CTF_DIR / ctf / cat
    if not d.exists():
        return []
    out = []
    for p in d.iterdir():
        if not p.is_dir():
            continue
        flag = None
        notes = p / "notes.md"
        if notes.exists():
            try:
                text = notes.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                text = ""
            # [ \t]* et non \s* après ":" : \s inclut les retours à la ligne,
            # donc une ligne "- Flag : " (vide) suivie d'une ligne blanche
            # laissait le groupe sauter jusqu'au prochain texte non-vide du
            # fichier (ex: "## Fichiers") et le signalait à tort comme résolu
            # -- bug vérifié : TOUS les challenges remontaient "solved" ici.
            m = re.search(r"^- Flag[ \t]*:[ \t]*(.+)$", text, re.M)
            if m and m.group(1).strip():
                flag = m.group(1).strip()
        try:
            mtime = p.stat().st_mtime
        except OSError:
            mtime = 0.0
        out.append({"name": p.name, "mtime": mtime, "solved": bool(flag), "flag": flag})
    out.sort(key=lambda e: e["mtime"], reverse=True)
    return out


def list_recent_downloads(limit: int = 40) -> list[dict]:
    """Fichiers de ~/Téléchargements (ou équivalent), les plus récents
    d'abord -- pour choisir directement dans l'appli au lieu de chercher le
    chemin à la main, comme le fait `ctf` avec fzf dans le terminal."""
    if not DOWNLOADS_DIR.is_dir():
        return []
    entries = []
    for p in DOWNLOADS_DIR.iterdir():
        if not p.is_file() or p.name.startswith("."):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        entries.append({"name": p.name, "size": st.st_size, "mtime": st.st_mtime})
    entries.sort(key=lambda e: e["mtime"], reverse=True)
    return entries[:limit]


def last_used_ctf() -> str | None:
    """Le CTF le plus récemment modifié sous CTF_DIR -- proposé par défaut,
    comme le fait `ctf` dans le terminal (Entrée = reprendre)."""
    if not CTF_DIR.exists():
        return None
    dirs = [p for p in CTF_DIR.iterdir() if p.is_dir() and p.name != "vpn"]
    if not dirs:
        return None
    return max(dirs, key=lambda p: p.stat().st_mtime).name


def recent_categories() -> list[str]:
    """Catégories triées par usage récent (challenges les plus récemment
    modifiés en premier), connues-mais-jamais-utilisées ensuite."""
    from .config import KNOWN_CATEGORIES
    seen: dict[str, float] = {}
    if CTF_DIR.exists():
        for ctf_dir in CTF_DIR.iterdir():
            if not ctf_dir.is_dir() or ctf_dir.name == "vpn":
                continue
            for cat_dir in ctf_dir.iterdir():
                if not cat_dir.is_dir():
                    continue
                mtime = cat_dir.stat().st_mtime
                if mtime > seen.get(cat_dir.name, 0):
                    seen[cat_dir.name] = mtime
    ordered = sorted(seen, key=lambda c: seen[c], reverse=True)
    for k in KNOWN_CATEGORIES:
        if k not in ordered:
            ordered.append(k)
    return ordered


def get_current_workspace() -> dict | None:
    if not CURRENT_WORKSPACE_FILE.exists():
        return None
    try:
        data = json.loads(CURRENT_WORKSPACE_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    ctf, cat, chall = data.get("ctf"), data.get("cat"), data.get("chall")
    if not (ctf and cat and chall):
        return None
    try:
        d = challenge_dir(ctf, cat, chall)
    except ValueError:
        return None
    if not d.exists():
        return None
    data["dir"] = str(d)
    return data


def set_current_workspace(ctf: str, cat: str, chall: str) -> dict:
    d = challenge_dir(ctf, cat, chall)  # valide + lève si invalide
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    data = {"ctf": ctf, "cat": cat, "chall": chall, "dir": str(d)}
    CURRENT_WORKSPACE_FILE.write_text(json.dumps(data), encoding="utf-8")
    return data


CTF_META_FILE = ".ctf.json"
FLAG_FORMAT_MAX = 64


def ctf_dir(ctf: str) -> Path:
    """Dossier d'un CTF, après vérification qu'il reste sous CTF_DIR."""
    p = (CTF_DIR / slugify(ctf)).resolve()
    if CTF_DIR.resolve() not in p.parents:
        raise ValueError("chemin hors de CTF_DIR")
    return p


def get_ctf_meta(ctf: str) -> dict:
    """Métadonnées d'un CTF (CTF_DIR/<ctf>/.ctf.json), {} si absentes ou
    illisibles -- un fichier abîmé ne doit jamais bloquer l'appli."""
    f = ctf_dir(ctf) / CTF_META_FILE
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def set_ctf_meta(ctf: str, **fields) -> dict:
    """Fusionne `fields` dans les métadonnées du CTF (None = supprimer la
    clé) et crée le dossier du CTF au besoin."""
    d = ctf_dir(ctf)
    d.mkdir(parents=True, exist_ok=True)
    meta = get_ctf_meta(ctf)
    for k, v in fields.items():
        if v is None:
            meta.pop(k, None)
        else:
            meta[k] = v
    (d / CTF_META_FILE).write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta


def normalize_flag_format(fmt: str) -> str:
    """« RM », « RM{ » , « RM{} », « RM{...} » -> « RM{} ». Chaîne vide =
    pas de format. Lève ValueError si le préfixe n'est pas plausible."""
    fmt = (fmt or "").strip()
    if not fmt:
        return ""
    prefix = fmt.split("{", 1)[0].strip()
    if len(prefix) > FLAG_FORMAT_MAX or not re.fullmatch(r"[A-Za-z0-9_\-.]*", prefix):
        raise ValueError("format de flag invalide (attendu : PREFIXE{} , ex. RM{})")
    return prefix + "{}"


def challenge_dir(ctf: str, cat: str, chall: str) -> Path:
    """Chemin du challenge, après vérification qu'il reste sous CTF_DIR."""
    ctf, cat, chall = slugify(ctf), slugify(cat), slugify(chall)
    p = (CTF_DIR / ctf / cat / chall).resolve()
    if CTF_DIR.resolve() not in p.parents and p != CTF_DIR.resolve():
        raise ValueError("chemin hors de CTF_DIR")
    return p


def _extract_archive(path: Path, dest: Path) -> None:
    name = path.name.lower()
    try:
        if name.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                z.extractall(dest)
        elif name.endswith((".tar.gz", ".tgz", ".tar", ".tar.xz", ".tar.bz2", ".tbz2")):
            with tarfile.open(path) as t:
                t.extractall(dest, filter="data")
        elif name.endswith(".gz") and not name.endswith(".tar.gz"):
            import gzip
            out = dest / path.with_suffix("").name
            with gzip.open(path, "rb") as fin, open(out, "wb") as fout:
                shutil.copyfileobj(fin, fout)
        elif name.endswith(".7z") and tool_available("7z"):
            run_cmd(["7z", "x", "-y", f"-o{dest}", str(path)], timeout=60)
        elif name.endswith(".rar") and tool_available("unrar"):
            run_cmd(["unrar", "x", "-o+", str(path), str(dest)], timeout=60)
    except Exception:
        pass  # une archive corrompue/chiffrée ne doit pas bloquer la création


def _run_recon(files_dir: Path, scans_dir: Path) -> tuple[str, Path | None]:
    """file + checksec sur chaque fichier -> scans/recon.txt. Renvoie le
    texte du recon et le chemin du binaire ELF principal détecté (ou None)."""
    lines = [f"# Recon ({date.today().isoformat()})", ""]
    elf_candidates: list[tuple[Path, str]] = []  # (fichier, type) dans l'ordre de parcours
    for f in sorted(files_dir.rglob("*")):
        if not f.is_file():
            continue
        lines.append(f"── {f.relative_to(files_dir)} ──")
        ft = run_cmd(["file", "-b", str(f)], timeout=15)
        file_type = ft.stdout.strip() if ft.ok else "(file indisponible)"
        lines.append(file_type)
        if "ELF" in file_type:
            try:
                f.chmod(f.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
            except Exception:
                pass
            elf_candidates.append((f, file_type))
            if tool_available("checksec"):
                cs = run_cmd(["checksec", "--no-banner", "--no-warnings", "file", str(f)], timeout=15)
                lines.append(cs.stdout.strip())
        lines.append("")
    text = "\n".join(lines)
    (scans_dir / "recon.txt").write_text(text, encoding="utf-8")
    # Le binaire PRINCIPAL est l'exécutable, pas une libc fournie pour
    # matcher l'offline (`libc.so.6`, `ld-linux...`) -- sinon, sur un
    # challenge ret2libc classique (binaire + sa libc), le premier fichier
    # dans l'ordre alphabétique gagnait souvent à tort (ex: "libc.so.6"
    # avant "vuln") et le solve.py généré pointait sur la mauvaise cible.
    main_bin = next((f for f, t in elf_candidates if "shared object" not in t), None)
    if main_bin is None and elf_candidates:
        main_bin = elf_candidates[0][0]
    return text, main_bin


# ── Templates par catégorie (mêmes idées que la fonction fish `ctf`) ────

def _notes_header(ctf: str, cat: str, chall: str, files: list[Path], files_dir: Path) -> str:
    lines = [
        f"# {chall} — {ctf} / {cat}", "",
        f"- Date : {date.today().isoformat()}",
        f"- Catégorie : {cat}",
        "- Flag :", "",
        "## Fichiers", "",
    ]
    for f in files:
        ft = run_cmd(["file", "-b", str(f)], timeout=10)
        desc = ft.stdout.strip() if ft.ok else "?"
        lines.append(f"- `{f.relative_to(files_dir)}` — {desc}")
    lines.append("")
    return "\n".join(lines)


_CATEGORY_NOTES = {
    "pwn": """## Pistes pwn

- checksec : voir scans/recon.txt (NX, PIE, canary, RELRO)
- cyclic 200 / cyclic -l 0x... pour l'offset ; gdb ./files/<bin> (pwndbg)
- ROPgadget --binary ./files/<bin> | grep ...   ;   one_gadget ./files/libc.so.6
- ./solve.py        (local)
- ./solve.py REMOTE (serveur)
""",
    "rev": """## Pistes reverse (pas de distant)

- strings → scans/strings.txt
- ghidra &                         # décompilation
- r2 -AA ./files/<bin>             # aaa ; pdf @ main
- objdump -d -M intel ./files/<bin> | less
- gdb ./files/<bin>                # pwndbg
""",
    "web": """## Pistes web

URL = (à remplir)

- curl -sS -I <url>                      # en-têtes / techno
- ffuf -u <url>/FUZZ -w <wordlist>       # fuzzing de chemins
- gobuster dir -u <url> -w <wordlist>    # (ou feroxbuster -u <url>)
- sqlmap -u '<url>?id=1' --batch         # injection SQL
- onglet Web de l'appli : recon auto + sqlmap/ffuf en un clic
""",
    "crypto": """## Pistes crypto

Certains chall crypto sont distants (netcat) → décommente REMOTE dans solve.py.

- python solve.py        (local)   ;   python solve.py REMOTE (serveur)
- RSA : factordb / RsaCtfTool   ;   openssl pour (dé)chiffrer, base64
- hash : hashid <h> puis john / hashcat
- onglet Crypto de l'appli : hashid, XOR brute-force, CyberChef intégré
""",
    "forensics": """## Pistes forensics (pas de distant)

Auto dans scans/ : <fichier>.exif / .strings / .binwalk.

- binwalk -e <f>                     # carving (fichiers imbriqués)
- pcap    : tshark -r <f> -q -z io,phs   ;   wireshark <f>
- mémoire : vol -f <f> windows.info      # Volatility3
- disque  : monter en lecture seule et parcourir
""",
    "stegano": """## Pistes stegano (pas de distant)

Auto dans scans/ : exif / strings / binwalk (+ QR / spectrogramme selon le média).

- binwalk -e <f>                                  # extraire fichiers imbriqués
- steghide extract -sf <f>                        # passphrase (vide = Entrée)
- stegseek <f> rockyou.txt                        # bruteforce passphrase steghide
- onglet Stego de l'appli : plans de bits LSB, split de canaux, split stéréo audio
""",
}

_SOLVE_TEMPLATES = {
    "pwn": """#!/usr/bin/env python3
from pwn import *

{binline}
{libcline}
context.binary = exe if 'exe' in dir() else None
context.log_level = 'info'

def conn():
    if args.REMOTE:
        return remote('HOST', 1337)
    return exe.process() if 'exe' in dir() else process()

io = conn()
io.interactive()
""",
    "rev": """#!/usr/bin/env python3
from pwn import *   # analyse dynamique locale (pas de distant)

{binline}
# io = exe.process()
# io = gdb.debug(exe.path)
""",
    "web": """#!/usr/bin/env python3
import requests

URL = 'http://CIBLE'
s = requests.Session()
r = s.get(URL)
print(r.status_code)
print(r.text[:800])
""",
    "crypto": """#!/usr/bin/env python3
from pwn import *   # remote(), xor(), base64 helpers...
# from Crypto.Util.number import long_to_bytes, bytes_to_long  # pycryptodome

context.log_level = 'info'

def conn():
    return remote('HOST', 1337)

# io = conn()
# io.interactive()
""",
    "forensics": """#!/usr/bin/env python3
# Script libre d'analyse forensique (fichiers dans ./files, sorties dans ./scans)
""",
    "stegano": """#!/usr/bin/env python3
# Script libre de stéganalyse (fichiers dans ./files, sorties dans ./scans)
""",
}

_DEFAULT_SOLVE = """#!/usr/bin/env python3
from pwn import *  # dispo si besoin

# à toi de jouer
"""

_PROG_SOLVE = """#!/usr/bin/env python3
from pwn import *

HOST, PORT = 'HOST', 1337
context.log_level = 'info'

io = remote(HOST, PORT)
while True:
    try:
        q = io.recvuntil(b'?', timeout=5).decode(errors='replace')   # adapte le délimiteur
    except EOFError:
        break
    if not q:
        break
    print(q)
    # à toi de jouer : calcule la réponse à partir de q
    rep = ''
    io.sendline(str(rep).encode())
print(io.recvall(timeout=3).decode(errors='replace'))
"""
_SOLVE_TEMPLATES["prog"] = _PROG_SOLVE
_SOLVE_TEMPLATES["misc"] = _PROG_SOLVE


def render_solve(ctf: str, cat: str, chall: str, binline: str = "# exe = ELF('./files/CHALL')",
                 libcline: str = "") -> str:
    """solve.py prêt à l'emploi : en-tête (usage), chdir dans le dossier du
    challenge (les chemins ./files/... marchent d'où qu'on le lance, F5 de
    l'IDE compris), puis le modèle de la catégorie."""
    tmpl = _SOLVE_TEMPLATES.get(cat, _DEFAULT_SOLVE)
    try:
        body = tmpl.format(binline=binline, libcline=libcline)
    except (KeyError, IndexError):
        body = tmpl
    body = body.split("\n", 1)[1] if body.startswith("#!") else body
    head = (
        "#!/usr/bin/env python3\n"
        f"# {ctf} / {cat} / {chall}\n"
        + ("#   python solve.py            -> en local\n"
           "#   python solve.py REMOTE     -> contre le serveur\n"
           "#   python solve.py DEBUG      -> logs pwntools détaillés\n"
           if cat not in ("forensics", "stegano", "rev", "osint") else
           "#   python solve.py            (F5 dans VS Code)\n")
        + "import os as _os\n"
        "_os.chdir(_os.path.dirname(_os.path.abspath(__file__)))  # ./files, ./loot valables partout\n"
    )
    return head + body


def find_main_binary(files_dir: Path) -> Path | None:
    for f in sorted(files_dir.rglob("*")) if files_dir.exists() else []:
        if f.is_file() and not f.name.lower().startswith(("libc", "ld-")):
            try:
                with f.open("rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        return f
            except OSError:
                pass
    return None


def ensure_solve(ctf: str, cat: str, chall: str) -> tuple[Path, bool]:
    """Crée solve.py s'il manque. -> (chemin, créé ?)"""
    d = challenge_dir(ctf, cat, chall)
    solve_path = d / "solve.py"
    if solve_path.exists():
        return solve_path, False
    files_dir = d / "files"
    main_bin = find_main_binary(files_dir)
    libc = next((f for f in files_dir.rglob("libc*") if f.is_file()), None) if files_dir.exists() else None
    binline = f"exe = ELF('./files/{main_bin.relative_to(files_dir).as_posix()}')" if main_bin else "# exe = ELF('./files/CHALL')"
    libcline = f"libc = ELF('./files/{libc.relative_to(files_dir).as_posix()}')" if libc else ""
    solve_path.write_text(render_solve(ctf, cat, chall, binline, libcline), encoding="utf-8")
    try:
        solve_path.chmod(solve_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    return solve_path, True


def create_challenge(ctf: str, cat: str, chall: str, saved_files: list[Path]) -> dict:
    """saved_files: fichiers déjà copiés par le routeur dans <dir>/files/."""
    d = challenge_dir(ctf, cat, chall)
    files_dir, loot_dir, scans_dir = (d / s for s in CHALLENGE_SUBDIRS)
    for sub in (files_dir, loot_dir, scans_dir):
        sub.mkdir(parents=True, exist_ok=True)

    # extraction des archives
    for f in list(saved_files):
        _extract_archive(f, files_dir)

    all_files = [f for f in sorted(files_dir.rglob("*")) if f.is_file()]
    recon_text, main_bin = _run_recon(files_dir, scans_dir)

    # notes.md
    notes_path = d / "notes.md"
    if not notes_path.exists():
        notes = _notes_header(ctf, cat, chall, all_files, files_dir)
        notes += "\n" + _CATEGORY_NOTES.get(cat, "## Pistes\n\n- file / binwalk / strings / exiftool → voir scans/recon.txt\n")
        notes_path.write_text(notes, encoding="utf-8")

    # scans spécifiques forensics/stegano (comme la fonction fish)
    if cat in ("forensics", "stegano"):
        for f in all_files:
            base = f.name
            if tool_available("exiftool"):
                r = run_cmd(["exiftool", str(f)], timeout=20)
                (scans_dir / f"{base}.exif.txt").write_text(r.stdout, encoding="utf-8")
            r = run_cmd(["strings", "-n", "8", str(f)], timeout=20)
            if r.ok:
                (scans_dir / f"{base}.strings.txt").write_text(r.stdout, encoding="utf-8")
            if tool_available("binwalk"):
                r = run_cmd(["binwalk", str(f)], timeout=30)
                (scans_dir / f"{base}.binwalk.txt").write_text(r.stdout, encoding="utf-8")
            mime = run_cmd(["file", "-b", "--mime-type", str(f)], timeout=10).stdout.strip()
            if mime.startswith("image/") and tool_available("zbarimg"):
                r = run_cmd(["zbarimg", "-q", str(f)], timeout=15)
                (scans_dir / f"{base}.qr.txt").write_text(r.stdout, encoding="utf-8")
            elif mime.startswith("audio/") and tool_available("ffmpeg"):
                run_cmd(["ffmpeg", "-nostdin", "-y", "-i", str(f), "-lavfi",
                         "showspectrumpic=s=1200x600", str(scans_dir / f"{base}.spectro.png")], timeout=30)

    # solve.py (ne pas écraser un script existant)
    solve_path = d / "solve.py"
    if not solve_path.exists():
        libc = next((f for f in all_files if f.name.lower().startswith("libc")), None)
        binline = f"exe = ELF('./files/{main_bin.relative_to(files_dir)}')" if main_bin else "# exe = ELF('./files/CHALL')"
        libcline = f"libc = ELF('./files/{libc.relative_to(files_dir)}')" if libc else ""
        solve_path.write_text(render_solve(ctf, cat, chall, binline, libcline), encoding="utf-8")
        solve_path.chmod(solve_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    # recon.sh pour le web (identique à la fonction fish)
    if cat == "web" and not (d / "recon.sh").exists():
        recon_sh = '''#!/usr/bin/env bash
set -euo pipefail
URL="${1:?usage: ./recon.sh http://cible}"
WL="/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
echo "[*] en-têtes"; curl -sS -I "$URL" || true
echo "[*] fuzzing -> scans/ffuf.json"
ffuf -u "$URL/FUZZ" -w "$WL" -mc 200,204,301,302,307,401,403 -o scans/ffuf.json 2>/dev/null || true
'''
        p = d / "recon.sh"
        p.write_text(recon_sh, encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    return {
        "dir": str(d),
        "main_binary": str(main_bin.relative_to(d)) if main_bin else None,
        "files": [str(f.relative_to(d)) for f in all_files],
        "recon": recon_text,
    }


def get_challenge_detail(ctf: str, cat: str, chall: str) -> dict:
    d = challenge_dir(ctf, cat, chall)
    if not d.exists():
        raise FileNotFoundError(str(d))
    files_dir, loot_dir, scans_dir = (d / s for s in CHALLENGE_SUBDIRS)

    def listing(dirp: Path) -> list[dict]:
        if not dirp.exists():
            return []
        out = []
        for f in sorted(dirp.rglob("*")):
            if f.is_file():
                out.append({
                    "path": str(f.relative_to(dirp)),
                    "size": f.stat().st_size,
                })
        return out

    notes = (d / "notes.md").read_text(encoding="utf-8", errors="replace") if (d / "notes.md").exists() else ""
    journal = (d / "journal.md").read_text(encoding="utf-8", errors="replace") if (d / "journal.md").exists() else ""
    solve_exists = (d / "solve.py").exists()
    return {
        "ctf": ctf, "category": cat, "challenge": chall, "dir": str(d),
        "notes": notes,
        "journal": journal,
        "files": listing(files_dir),
        "loot": listing(loot_dir),
        "scans": listing(scans_dir),
        "solve_py": solve_exists,
    }


def update_notes(ctf: str, cat: str, chall: str, content: str) -> None:
    d = challenge_dir(ctf, cat, chall)
    (d / "notes.md").write_text(content, encoding="utf-8")


def resolve_in_challenge(ctf: str, cat: str, chall: str, subdir: str, relpath: str) -> Path:
    """Résout un chemin relatif à l'intérieur de files/loot/scans d'un
    challenge, en interdisant toute évasion (../, lien symbolique externe...)."""
    if subdir not in CHALLENGE_SUBDIRS:
        raise ValueError("sous-dossier invalide")
    base = (challenge_dir(ctf, cat, chall) / subdir).resolve()
    target = (base / relpath).resolve()
    if base not in target.parents and target != base:
        raise ValueError("chemin hors du dossier autorisé")
    return target


def log_action(ctf: str, cat: str, chall: str, module: str, action: str, detail: str = "") -> None:
    """Journal d'actions : une ligne par action menée sur le challenge
    (quel outil, quand), dans journal.md à côté de notes.md. Ça sert de
    mémoire de ce qui a déjà été tenté quand on revient sur un challenge."""
    try:
        d = challenge_dir(ctf, cat, chall)
    except ValueError:
        return
    if not d.exists():
        return
    journal = d / "journal.md"
    from datetime import datetime
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"- `{ts}` **{module}** {action}"
    if detail:
        line += f" — {detail}"
    with journal.open("a", encoding="utf-8") as f:
        if journal.stat().st_size == 0:
            f.write(f"# Journal — {ctf} / {cat} / {chall}\n\n")
        f.write(line + "\n")


def set_flag(ctf: str, cat: str, chall: str, flag: str) -> None:
    d = challenge_dir(ctf, cat, chall)
    notes_path = d / "notes.md"
    text = notes_path.read_text(encoding="utf-8", errors="replace") if notes_path.exists() else ""
    if re.search(r"^- Flag\s*:.*$", text, flags=re.M):
        text = re.sub(r"^- Flag\s*:.*$", f"- Flag : {flag}", text, flags=re.M)
    else:
        text += f"\n- Flag : {flag}\n"
    notes_path.write_text(text, encoding="utf-8")
