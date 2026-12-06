from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import challenges_core as core
from .. import crypto_tools
from ..config import find_rockyou
from ..process_utils import run_cmd, tool_available

router = APIRouter(prefix="/api/crypto", tags=["crypto"])


class TextBody(BaseModel):
    text: str


@router.post("/decode-attempts")
def decode_attempts(body: TextBody):
    """base64/hex/base32/rot13/césar/binaire en un clic."""
    return crypto_tools.multi_decode_attempts(body.text)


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
    return {"results": crypto_tools.xor_single_byte_bruteforce(data)}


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


@router.post("/crack")
def crack(body: CrackBody):
    """Casse un hash avec john (pot simple) en priorité, hashcat sinon."""
    wl = body.wordlist or find_rockyou()
    if not wl:
        raise HTTPException(409, "aucune wordlist trouvée (rockyou.txt absent)")
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False) as f:
        f.write(body.hash_value.strip() + "\n")
        hash_file = f.name
    if tool_available("john"):
        run_cmd(["john", f"--wordlist={wl}", hash_file], timeout=120)
        r = run_cmd(["john", "--show", hash_file], timeout=15)
        return {"tool": "john", "stdout": r.stdout}
    if body.hash_mode and tool_available("hashcat"):
        r = run_cmd(["hashcat", "-m", body.hash_mode, "-a", "0", hash_file, wl,
                     "--potfile-disable", "-o", "/dev/stdout"], timeout=120)
        return {"tool": "hashcat", "stdout": r.stdout}
    raise HTTPException(409, "ni john ni hashcat disponibles")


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
