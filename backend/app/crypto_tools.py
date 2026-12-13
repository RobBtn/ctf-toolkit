"""Aides crypto pures Python — pas de dépendance externe, pour un retour
instantané depuis l'UI avant de passer aux outils plus lourds (john,
hashcat, RsaCtfTool...)."""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import string

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}")
HASH_SHAPE_RE = re.compile(r"\A(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})\Z")
# Un décodage peut très bien produire du base64/hex valide qui n'est PAS la
# couche finale (chaînes classiques en crypto CTF : hex(base64(rot13(flag))))
# -- aucun mot reconnaissable (_text_score à 0) ne veut pas dire "bruit", ça
# veut dire "encore une couche à décoder". Vérifié en pratique : sans ce
# repère, le verdict dit "rien ne ressemble à du texte lisible, essaie XOR"
# sur une chaîne base64 parfaitement valide en plein milieu d'une chaîne de
# décodage à 3 niveaux -- ça détourne l'utilisateur de la bonne piste.
STILL_ENCODED_RE = re.compile(r"\A[A-Za-z0-9+/]{8,}={0,2}\Z")


def _printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(data)


# Mots anglais/français très courants : un décodage au hasard (ex: rot13
# d'une chaîne base64) reste souvent 100% "imprimable" sans être du texte
# réel -- chercher ces mots distingue le vrai texte du bruit qui a juste
# la bonne forme.
_COMMON_WORDS = {
    "the", "is", "a", "to", "and", "of", "in", "for", "you", "that", "it",
    "with", "are", "this", "was", "on", "as", "be", "at", "by", "an", "or",
    "we", "have", "has", "not", "flag", "password", "secret", "key",
    "message", "test", "le", "la", "les", "de", "un", "une", "et", "est",
    "pour", "que", "dans", "ce", "mot", "cle", "secret",
}


def _text_score(preview: str) -> float:
    words = re.findall(r"[A-Za-z]{2,}", preview)
    if not words:
        return 0.0
    hits = sum(1 for w in words if w.lower() in _COMMON_WORDS)
    return hits / len(words)


def xor_single_byte_bruteforce(data: bytes, top: int = 8) -> dict:
    """Essaie les 256 clés possibles. Le piège : avec un texte imprimable,
    plusieurs clés produisent toutes un score de "caractères imprimables"
    de 1.0 (ex: XOR par un octet qui reste dans la plage ASCII) -- se fier
    au seul printable_score peut classer la bonne clé hors du top 5. On
    classe d'abord par présence de mots courants (_text_score), le
    printable_score ne sert qu'à départager le reste."""
    results = []
    for key in range(256):
        out = bytes(b ^ key for b in data)
        preview = out[:200].decode("latin1")
        results.append({
            "key": key, "key_hex": f"{key:02x}",
            "text_score": round(_text_score(preview), 2),
            "printable_score": round(_printable_score(out), 2),
            "preview": preview,
            "flags": [m.decode("latin1") for m in FLAG_RE.findall(out)],
        })
    results.sort(key=lambda r: (-len(r["flags"]), -r["text_score"], -r["printable_score"]))
    top_results = results[:top]
    best = top_results[0]
    if best["flags"]:
        verdict = f"Flag trouvé avec la clé 0x{best['key_hex']} : {best['flags'][0]}"
    elif best["text_score"] > 0:
        verdict = f"Piste la plus probable : clé 0x{best['key_hex']} -> {best['preview'][:120]}"
    else:
        verdict = ("Aucune clé ne donne du texte reconnaissable parmi les 256 essayées -- "
                   "ce n'est probablement pas un simple XOR mono-octet sur ces données.")
    return {"verdict": verdict, "results": top_results}


def xor_repeating_key(data: bytes, key: str) -> bytes:
    kb = key.encode()
    return bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data))


def guess_repeating_xor_keylen(data: bytes, max_len: int = 32) -> list[dict]:
    """Indice de coïncidence par longueur de clé supposée (classique XOR
    à clé répétée) -- plus le score (edit distance moyenne normalisée) est
    bas, plus la longueur est probable."""

    def hamming(a: bytes, b: bytes) -> int:
        return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")

    out = []
    for klen in range(1, min(max_len, len(data) // 4) + 1):
        chunks = [data[i:i + klen] for i in range(0, min(len(data), klen * 8), klen)]
        chunks = [c for c in chunks if len(c) == klen]
        if len(chunks) < 2:
            continue
        dists = []
        for i in range(len(chunks) - 1):
            dists.append(hamming(chunks[i], chunks[i + 1]) / klen)
        out.append({"keylen": klen, "score": sum(dists) / len(dists)})
    out.sort(key=lambda r: r["score"])
    return out[:10]


def multi_decode_attempts(text: str) -> dict:
    """Essaie base64/hex/base32/rot13/caesar/binaire sur un texte et renvoie
    ce qui ressemble à du texte lisible ou contient un flag."""
    results = {}
    t = text.strip()

    def record(name, data_bytes):
        if data_bytes is None:
            return
        try:
            preview = data_bytes.decode("utf-8")
        except UnicodeDecodeError:
            preview = data_bytes.decode("latin1")
        flags = [m.decode("latin1") for m in FLAG_RE.findall(data_bytes)]
        results[name] = {"preview": preview[:500], "flags": flags,
                          "printable_score": _printable_score(data_bytes)}

    try:
        record("base64", base64.b64decode(t + "=" * (-len(t) % 4), validate=False))
    except Exception:
        pass
    try:
        record("hex", bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", t)))
    except Exception:
        pass
    try:
        record("base32", base64.b32decode(t.upper() + "=" * (-len(t.upper()) % 8)))
    except Exception:
        pass
    try:
        record("rot13", codecs.encode(t, "rot_13").encode())
    except Exception:
        pass
    try:
        bits = re.sub(r"[^01]", "", t)
        if len(bits) >= 8:
            record("binary", bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)))
    except Exception:
        pass
    for shift in range(1, 26):
        table = str.maketrans(
            string.ascii_lowercase + string.ascii_uppercase,
            string.ascii_lowercase[shift:] + string.ascii_lowercase[:shift]
            + string.ascii_uppercase[shift:] + string.ascii_uppercase[:shift],
        )
        out = t.translate(table)
        flags = FLAG_RE.findall(out.encode())
        if flags:
            results[f"caesar_shift_{shift}"] = {"preview": out[:500],
                                                 "flags": [f.decode() for f in flags],
                                                 "printable_score": 1.0}

    if not results:
        return {"verdict": "Aucun décodage n'a pu être tenté -- ce texte ne ressemble "
                            "à aucun des formats reconnus (base64/hex/base32/rot13/binaire).",
                "attempts": {}}

    best_name, best_score = None, 0.0
    hash_name = None
    encoded_name = None
    for name, r in results.items():
        score = 3.0 if r["flags"] else _text_score(r["preview"])
        if score > best_score:
            best_name, best_score = name, score
        preview_stripped = r["preview"].strip()
        # Un hash hexadécimal nu ("d5c0607301ad5d5c...") n'a aucun mot
        # reconnaissable -- _text_score le note 0 et le classe comme "bruit"
        # alors que c'est une piste exploitable (direction : Casser le hash).
        if hash_name is None and HASH_SHAPE_RE.match(preview_stripped):
            hash_name = name
        elif (encoded_name is None and r["printable_score"] == 1.0
                and STILL_ENCODED_RE.match(preview_stripped)):
            encoded_name = name
    if best_name and best_score > 0:
        verdict = f"Piste la plus probable : {best_name} -> {results[best_name]['preview'][:200]}"
    elif hash_name:
        verdict = (f"Le décodage {hash_name} donne un hash ({results[hash_name]['preview'].strip()}) "
                   "-- pas du texte, mais une piste exploitable : essaie \"Casser le hash\" juste en dessous.")
    elif encoded_name:
        verdict = (f"Le décodage {encoded_name} donne {results[encoded_name]['preview'].strip()[:200]} "
                   "-- a l'air d'être encore encodé (pas du texte final) : recolle ce résultat ici et "
                   "relance le décodage, c'est probablement une chaîne à plusieurs couches.")
    else:
        verdict = ("Rien ne ressemble à du texte lisible -- les décodages ci-dessous ont "
                   "réussi techniquement mais sont probablement du bruit (coïncidence de "
                   "format, pas le bon décodage). Essaie XOR ou une autre piste.")
    return {"verdict": verdict, "attempts": results}


def freq_analysis(text: str) -> list[dict]:
    letters = [c for c in text.lower() if c.isalpha()]
    total = len(letters) or 1
    counts = {c: letters.count(c) for c in set(letters)}
    return sorted(
        [{"char": c, "count": n, "pct": round(n / total * 100, 2)} for c, n in counts.items()],
        key=lambda r: -r["count"],
    )


_COMMON_CRIBS = [" the ", "the ", " and ", "flag{", "CTF{", "ctf{", " flag", "http", " a ", " to "]


def _looks_text(b: bytes) -> float:
    if not b:
        return 0.0
    good = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return good / len(b)


def xor_crib_drag(cipher_hexes: list[str], cribs: list[str]) -> dict:
    """Clé réutilisée (two-time pad) : deux chiffrés XORés avec LA MÊME clé.
    c1 ⊕ c2 = m1 ⊕ m2 (la clé disparaît). On « drague » chaque mot probable
    (crib) le long de ce XOR : là où ça donne du texte lisible, le résultat
    EST un morceau de l'autre message en clair."""
    cts = []
    for h in cipher_hexes:
        hh = re.sub(r"[^0-9a-fA-F]", "", h)
        if len(hh) % 2:
            hh = hh[:-1]
        try:
            cts.append(bytes.fromhex(hh))
        except ValueError:
            continue
    if len(cts) < 2:
        return {"verdict": "Donne au moins deux chiffrés en hexadécimal (un par ligne), chiffrés "
                           "avec la même clé.", "ok": False}

    all_cribs = []
    seen = set()
    for c in (cribs or []) + _COMMON_CRIBS:
        c = c.strip() if c.strip() else c  # garde les espaces internes/latéraux voulus
        if c and c.lower() not in seen:
            seen.add(c.lower())
            all_cribs.append(c)

    # On travaille sur la première paire (la plus courante) ; les autres paires
    # sont signalées pour info.
    a, b = cts[0], cts[1]
    x = bytes(p ^ q for p, q in zip(a, b))
    hits = []
    for crib in all_cribs:
        cb = crib.encode("latin1", "ignore")
        if not cb or len(cb) > len(x):
            continue
        for pos in range(len(x) - len(cb) + 1):
            frag = bytes(x[pos + i] ^ cb[i] for i in range(len(cb)))
            if _looks_text(frag) == 1.0 and any(65 <= ch <= 90 or 97 <= ch <= 122 or ch == 0x20 for ch in frag):
                hits.append({
                    "crib": crib, "position": pos,
                    "revele_dans_autre": frag.decode("latin1"),
                    "score": round(_text_score(frag.decode("latin1")), 2),
                })
    # garde les plus plausibles d'abord (mots courants révélés), dédoublonne
    hits.sort(key=lambda h: (-h["score"], h["position"]))
    strong = [h for h in hits if h["score"] > 0]
    # les fragments lisibles mais sans mot reconnu restent des pistes faibles :
    # on ne les montre que s'il n'y a rien de mieux.
    hits = strong[:40] if strong else hits[:15]
    if hits:
        verdict = (f"{len(hits)} position(s) où un mot probable révèle du texte lisible dans l'autre "
                   "message. Chaque ligne « revele_dans_autre » est un morceau de l'autre clair : "
                   "prolonge-le à la main (devine la suite, re-XORe) pour étendre le déchiffrement.")
    else:
        verdict = ("Aucun mot probable n'a révélé de texte lisible. Essaie un crib adapté au "
                   "contenu (ajoute une ligne « crib: TON_MOT »), ou vérifie que les deux chiffrés "
                   "partagent bien la même clé et sont alignés au même offset.")
    return {"ok": True, "verdict": verdict, "c1_xor_c2_hex": x.hex(),
            "longueur_commune": len(x), "paires_fournies": len(cts), "resultats": hits}
