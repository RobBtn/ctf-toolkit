from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import challenges_core as core
from .. import crypto_tools
from .. import rsa_tools
from ..config import find_rockyou
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/crypto", tags=["crypto"])


class TextBody(BaseModel):
    text: str


@router.post("/decode-attempts")
def decode_attempts(body: TextBody):
    """base64/hex/base32/rot13/césar/binaire en un clic."""
    return crypto_tools.multi_decode_attempts(body.text)


class HashTextBody(BaseModel):
    text: str
    encoding: str = "utf-8"  # pour hasher des octets précis, pas que du texte


@router.post("/hash")
def hash_text(body: HashTextBody):
    """Calcule le hash d'une valeur (pas l'inverse -- /hashid identifie,
    /crack casse). Utile partout où un paramètre doit porter un hash de sa
    propre valeur pour être accepté (ex: root-me web-serveur ch52 : chaque
    lien a `?url=X&h=MD5(X)`, changer X suffit si on recalcule h soi-même --
    sans ce calculateur il fallait sortir de l'appli pour un simple md5)."""
    import binascii
    import hashlib
    data = body.text.encode(body.encoding, errors="replace")
    out = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "crc32": format(binascii.crc32(data) & 0xFFFFFFFF, "08x"),
    }
    try:
        out["md4"] = hashlib.new("md4", data).hexdigest()
    except ValueError:
        pass  # md4 absent de ce build d'OpenSSL -- rare, pas bloquant
    return out


@router.post("/xor-bruteforce")
def xor_bruteforce(body: TextBody):
    """XOR mono-octet brute-force sur un texte hex ou base64 (détection auto)."""
    data = None
    t = body.text.strip()
    try:
        data = bytes.fromhex(t)
    except ValueError:
        import base64
        try:
            data = base64.b64decode(t + "=" * (-len(t) % 4))
        except Exception:
            data = t.encode()
    return crypto_tools.xor_single_byte_bruteforce(data)


class XorKeyBody(BaseModel):
    hex_data: str
    key: str


@router.post("/xor-repeating")
def xor_repeating(body: XorKeyBody):
    data = bytes.fromhex(body.hex_data)
    out = crypto_tools.xor_repeating_key(data, body.key)
    return {"result_hex": out.hex(), "preview": out.decode("latin1")}


@router.post("/xor-keylen-guess")
def xor_keylen_guess(body: TextBody):
    try:
        data = bytes.fromhex(body.text.strip())
    except ValueError:
        raise HTTPException(400, "attendu : données en hexadécimal")
    return {"candidates": crypto_tools.guess_repeating_xor_keylen(data)}


@router.post("/freq-analysis")
def freq_analysis(body: TextBody):
    return {"freq": crypto_tools.freq_analysis(body.text)}


@router.post("/hashid")
def hashid(body: TextBody):
    if tool_available("hashid"):
        r = run_cmd(["hashid", body.text.strip()], timeout=15)
        return {"stdout": r.stdout, "tool": "hashid"}
    # repli : regex connues si hashid absent
    import re
    h = body.text.strip()
    guesses = []
    if re.fullmatch(r"[a-f0-9]{32}", h, re.I):
        guesses.append("MD5 / NTLM")
    if re.fullmatch(r"[a-f0-9]{40}", h, re.I):
        guesses.append("SHA1")
    if re.fullmatch(r"[a-f0-9]{64}", h, re.I):
        guesses.append("SHA256")
    if h.startswith("$2y$") or h.startswith("$2b$"):
        guesses.append("bcrypt")
    if h.startswith("$1$"):
        guesses.append("MD5 crypt")
    return {"stdout": "\n".join(guesses) or "inconnu (installe hashid pour mieux détecter)", "tool": "fallback"}


class CrackBody(BaseModel):
    hash_value: str
    hash_mode: str | None = None  # mode hashcat (ex: 0=MD5, 1800=sha512crypt...)
    wordlist: str | None = None


def _guess_john_format(h: str) -> str | None:
    """Un hash hexadécimal nu (MD5/SHA1/SHA256/NTLM...) est ambigu pour la
    détection automatique de john -- il retombe souvent sur un format sans
    rapport (ex: LM) qui ne matchera jamais, et `john` termine "en silence"
    sans rien avoir cassé alors que le mot de passe est bien dans la
    wordlist. Les formats avec préfixe ($2y$, $1$...) n'ont pas ce problème,
    john les détecte déjà correctement tout seul -- on ne les touche pas."""
    import re
    if re.fullmatch(r"[a-f0-9]{32}", h, re.I):
        return "Raw-MD5"
    if re.fullmatch(r"[a-f0-9]{40}", h, re.I):
        return "Raw-SHA1"
    if re.fullmatch(r"[a-f0-9]{64}", h, re.I):
        return "Raw-SHA256"
    if re.fullmatch(r"[a-f0-9]{128}", h, re.I):
        return "Raw-SHA512"
    return None


@router.post("/crack")
def crack(body: CrackBody):
    """Casse un hash avec john (pot simple) en priorité, hashcat sinon."""
    wl = body.wordlist or find_rockyou()
    if not wl:
        raise HTTPException(409, "aucune wordlist trouvée (rockyou.txt absent)")
    import tempfile
    hash_value = body.hash_value.strip()
    with tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False) as f:
        f.write(hash_value + "\n")
        hash_file = f.name
    if tool_available("john"):
        fmt = _guess_john_format(hash_value)
        john_args = [f"--format={fmt}"] if fmt else []
        run_cmd(["john", *john_args, f"--wordlist={wl}", hash_file], timeout=120)
        r = run_cmd(["john", *john_args, "--show", hash_file], timeout=15)
        if "0 password hash" not in r.stdout and r.stdout.strip():
            return {"tool": "john", "stdout": r.stdout, "format_used": fmt}
        # le format deviné (ou l'auto-détection) n'a rien donné -- si on a un
        # mode hashcat explicite, on retente avec un outil qui ne devine pas
        if body.hash_mode and tool_available("hashcat"):
            r = run_cmd(["hashcat", "-m", body.hash_mode, "-a", "0", hash_file, wl,
                         "--potfile-disable", "-o", "/dev/stdout"], timeout=120)
            return {"tool": "hashcat", "stdout": r.stdout}
        return {"tool": "john", "stdout": r.stdout, "format_used": fmt}
    if body.hash_mode and tool_available("hashcat"):
        r = run_cmd(["hashcat", "-m", body.hash_mode, "-a", "0", hash_file, wl,
                     "--potfile-disable", "-o", "/dev/stdout"], timeout=120)
        return {"tool": "hashcat", "stdout": r.stdout}
    raise HTTPException(409, "ni john ni hashcat disponibles")


@router.post("/{ctf}/{cat}/{chall}/crack-archive")
def crack_archive(ctf: str, cat: str, chall: str, relpath: str, subdir: str = "files", wordlist: str | None = None):
    """Casse le mot de passe d'une archive protégée (zip/rar/7z) avec john
    -- très courant en stego/forensics quand binwalk/foremost en extrait une
    sans le mot de passe. Détecte le format par extension, génère le hash
    john avec *2john, puis bruteforce sur rockyou (ou la wordlist fournie)."""
    try:
        src = core.resolve_in_challenge(ctf, cat, chall, subdir, relpath)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not src.exists():
        raise HTTPException(404, "fichier introuvable")
    if not tool_available("john"):
        raise HTTPException(409, "john non installé")
    wl = wordlist or find_rockyou()
    if not wl:
        raise HTTPException(409, "aucune wordlist trouvée (rockyou.txt absent)")

    ext = src.suffix.lower()
    helper = {".zip": "zip2john", ".rar": "rar2john", ".7z": "7z2john"}.get(ext)
    if helper is None:
        raise HTTPException(400, f"extension {ext} non reconnue (zip/rar/7z attendus)")
    if not tool_available(helper):
        raise HTTPException(409, f"{helper} non installé")

    import tempfile
    hash_r = run_cmd([helper, str(src)], timeout=30)
    if not hash_r.stdout.strip():
        # distingue "pas de hash parce que pas protégée" de "l'outil a planté"
        # (ex: dépendance Perl manquante) -- sans ça le second cas ressemble
        # à tort au premier et égare complètement sur la vraie cause.
        if hash_r.stderr.strip():
            raise HTTPException(409, f"{helper} a échoué : {hash_r.stderr.strip()[:300]}")
        raise HTTPException(400, f"{helper} n'a produit aucun hash -- l'archive n'est peut-être "
                                  "pas protégée par mot de passe, ou le format n'est pas standard")
    with tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False) as f:
        f.write(hash_r.stdout)
        hash_file = f.name
    run_cmd(["john", f"--wordlist={wl}", hash_file], timeout=180)
    r = run_cmd(["john", "--show", hash_file], timeout=15)
    found = bool(r.stdout.strip()) and ":" in r.stdout
    password = r.stdout.split(":", 2)[1] if found else None
    return {
        "verdict": (f"Mot de passe trouvé : {password}" if found else
                    "Mot de passe non trouvé dans cette wordlist -- essaie une autre liste, "
                    "ou si le mot de passe est court, une attaque par force brute pure."),
        "tool": helper, "password": password, "stdout": r.stdout,
    }


# ── Attaques RSA classiques ──────────────────────────────────────────
def _parse_int(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def _stringify_big_ints(d: dict) -> dict:
    """JS perd en précision sur les grands entiers en JSON -> on renvoie
    les champs numériques potentiellement énormes en chaîne."""
    out = {}
    for k, v in d.items():
        out[k] = str(v) if isinstance(v, int) else v
    return out


class RsaWienerBody(BaseModel):
    n: str
    e: str


@router.post("/rsa/wiener")
def rsa_wiener(body: RsaWienerBody):
    return _stringify_big_ints(rsa_tools.wiener_attack(_parse_int(body.e), _parse_int(body.n)))


class RsaFermatBody(BaseModel):
    n: str
    max_steps: int = 2_000_000


@router.post("/rsa/fermat")
def rsa_fermat(body: RsaFermatBody):
    return _stringify_big_ints(rsa_tools.fermat_factor(_parse_int(body.n), body.max_steps))


class RsaCommonModulusBody(BaseModel):
    n: str
    e1: str
    c1: str
    e2: str
    c2: str


@router.post("/rsa/common-modulus")
def rsa_common_modulus(body: RsaCommonModulusBody):
    r = rsa_tools.common_modulus_attack(
        _parse_int(body.n), _parse_int(body.e1), _parse_int(body.c1),
        _parse_int(body.e2), _parse_int(body.c2),
    )
    return _stringify_big_ints(r)


class RsaBatchGcdBody(BaseModel):
    ns: list[str]


@router.post("/rsa/batch-gcd")
def rsa_batch_gcd(body: RsaBatchGcdBody):
    r = rsa_tools.batch_gcd([_parse_int(n) for n in body.ns])
    r["pairs_sharing_a_factor"] = [_stringify_big_ints(p) for p in r["pairs_sharing_a_factor"]]
    return r


class RsaHastadBody(BaseModel):
    ns: list[str]
    cs: list[str]
    e: int


@router.post("/rsa/hastad")
def rsa_hastad(body: RsaHastadBody):
    r = rsa_tools.hastad_broadcast([_parse_int(n) for n in body.ns], [_parse_int(c) for c in body.cs], body.e)
    return _stringify_big_ints(r)


class RsaSmallEBody(BaseModel):
    n: str
    e: int
    c: str


@router.post("/rsa/small-e")
def rsa_small_e(body: RsaSmallEBody):
    r = rsa_tools.small_e_no_padding(_parse_int(body.n), body.e, _parse_int(body.c))
    return _stringify_big_ints(r)


class RsaFactorWithDBody(BaseModel):
    n: str
    e: str = "65537"
    d: str
    c: str | None = None


@router.post("/rsa/factor-with-d")
def rsa_factor_with_d(body: RsaFactorWithDBody):
    r = rsa_tools.factor_with_d(_parse_int(body.n), _parse_int(body.e), _parse_int(body.d),
                                _parse_int(body.c) if body.c else None)
    return _stringify_big_ints(r)


class RsaKnownFactorBody(BaseModel):
    n: str
    e: str = "65537"
    p: str
    c: str | None = None


@router.post("/rsa/known-factor")
def rsa_known_factor(body: RsaKnownFactorBody):
    r = rsa_tools.decrypt_with_factor(_parse_int(body.n), _parse_int(body.e), _parse_int(body.p),
                                      _parse_int(body.c) if body.c else None)
    return _stringify_big_ints(r)


@router.post("/rsactftool")
def rsactftool(n: str, e: str = "65537", c: str | None = None):
    if not tool_available("RsaCtfTool.py") and not tool_available("rsactftool"):
        raise HTTPException(409, "RsaCtfTool non installé (voir setup.sh)")
    binary = "RsaCtfTool.py" if tool_available("RsaCtfTool.py") else "rsactftool"
    cmd = [binary, "-n", n, "-e", e, "--private"]
    if c:
        cmd += ["--uncipher", c]
    r = run_cmd(cmd, timeout=120)
    return {"stdout": r.stdout, "stderr": r.stderr}


# ── chiffres & encodages classiques (Python pur, aucun binaire requis) ─────
from .. import classic_ciphers as cc  # noqa: E402


def _wrap(result, text: str):
    """Emballe une simple chaîne avec sa détection de flag ; laisse passer un
    dict déjà structuré."""
    if isinstance(result, dict):
        return result
    return {"result": result, "flags": cc._flags(result)}


@router.post("/classic-sweep")
def classic_sweep(body: TextBody):
    """Teste d'un coup Atbash, ROT47, A1Z26, Bacon, Morse et rail fence, et
    classe par lisibilité. Complète /decode-attempts."""
    return cc.classic_sweep(body.text)


@router.post("/atbash")
def atbash(body: TextBody):
    return _wrap(cc.atbash(body.text), body.text)


@router.post("/rot47")
def rot47(body: TextBody):
    return _wrap(cc.rot47(body.text), body.text)


@router.post("/a1z26")
def a1z26(body: TextBody):
    return _wrap(cc.a1z26_decode(body.text), body.text)


@router.post("/railfence")
def railfence(body: TextBody):
    return {"candidats": cc.rail_fence_all(body.text)}


@router.post("/morse")
def morse(body: TextBody):
    return _wrap(cc.morse(body.text, "auto"), body.text)


@router.post("/basex")
def basex(body: TextBody):
    return cc.base_exotic(body.text)


@router.post("/web-encodings")
def web_encodings(body: TextBody):
    return cc.web_encodings(body.text)


@router.post("/vigenere-break")
def vigenere_break(body: TextBody):
    return cc.vigenere_break(body.text)


class VigenereBody(BaseModel):
    text: str
    key: str
    decode: bool = True


@router.post("/vigenere")
def vigenere(body: VigenereBody):
    out = cc.vigenere(body.text, body.key, body.decode)
    return {"result": out, "flags": cc._flags(out)}
