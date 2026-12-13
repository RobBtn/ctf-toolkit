"""Lecture de QR code en Python pur (Pillow seulement), pensée pour les
challenges : QR dont on a effacé les repères (les trois carrés des coins),
image agrandie, pas de marge blanche...

Plutôt que de chercher les repères (ce que font zbar/zxing, et qui échoue
quand ils manquent), on lit directement la grille :
  1. seuillage, cadre des pixels sombres, essai de chaque taille possible
     (21, 25, ... 177 modules) -> grille de modules la plus « propre » ;
  2. on redessine repères, séparateurs et lignes de synchro (image réparée,
     affichable et relisible par zbarimg) ;
  3. décodage complet de la matrice : infos de format (avec correction, ou
     les 32 combinaisons en dernier recours), démasquage, lecture en zigzag,
     désentrelacement, correction Reed-Solomon, modes numérique /
     alphanumérique / octets / kanji / ECI.

decode_image(bytes) -> {"ok", "text", "version", "ecl", "mask", "repaired_png", "tries"}.
"""
from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
from pathlib import Path

from PIL import Image

# ── tables de la norme (ISO 18004), index = version ─────────────────────
_ECC_PER_BLOCK = {
    "L": [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    "M": [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    "Q": [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    "H": [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
}
_NUM_BLOCKS = {
    "L": [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    "M": [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    "Q": [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    "H": [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
}
_ECL_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}
_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


class QRError(Exception):
    pass


# ── champ de Galois GF(256), polynôme 0x11D (Reed-Solomon des QR) ───────
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _div(a, b):
    if b == 0:
        raise ZeroDivisionError
    return 0 if a == 0 else _EXP[(_LOG[a] + 255 - _LOG[b]) % 255]


def _pow(x, p):
    return _EXP[(_LOG[x] * p) % 255]


def _inv(x):
    return _EXP[255 - _LOG[x]]


def _p_scale(p, x):
    return [_mul(c, x) for c in p]


def _p_add(p, q):
    r = [0] * max(len(p), len(q))
    for i, c in enumerate(p):
        r[i + len(r) - len(p)] = c
    for i, c in enumerate(q):
        r[i + len(r) - len(q)] ^= c
    return r


def _p_mul(p, q):
    r = [0] * (len(p) + len(q) - 1)
    for j, b in enumerate(q):
        for i, a in enumerate(p):
            r[i + j] ^= _mul(a, b)
    return r


def _p_eval(p, x):
    y = p[0]
    for c in p[1:]:
        y = _mul(y, x) ^ c
    return y


def _p_divmod(dividend, divisor):
    out = list(dividend)
    for i in range(len(dividend) - (len(divisor) - 1)):
        coef = out[i]
        if coef:
            for j in range(1, len(divisor)):
                if divisor[j]:
                    out[i + j] ^= _mul(divisor[j], coef)
    sep = -(len(divisor) - 1)
    return out[:sep], out[sep:]


def rs_correct(msg: list[int], nsym: int) -> tuple[list[int], int]:
    """Corrige un bloc (données + nsym octets de correction). -> (bloc, nb d'erreurs)."""
    synd = [0] + [_p_eval(msg, _pow(2, i)) for i in range(nsym)]
    if not any(synd):
        return list(msg), 0
    # Berlekamp-Massey
    err_loc, old_loc = [1], [1]
    for i in range(nsym):
        k = i + 1
        delta = synd[k]
        for j in range(1, len(err_loc)):
            delta ^= _mul(err_loc[-(j + 1)], synd[k - j])
        old_loc = old_loc + [0]
        if delta:
            if len(old_loc) > len(err_loc):
                new_loc = _p_scale(old_loc, delta)
                old_loc = _p_scale(err_loc, _inv(delta))
                err_loc = new_loc
            err_loc = _p_add(err_loc, _p_scale(old_loc, delta))
    while err_loc and err_loc[0] == 0:
        del err_loc[0]
    errs = len(err_loc) - 1
    if errs * 2 > nsym:
        raise QRError("trop d'erreurs")
    # Chien : positions des erreurs
    rev = err_loc[::-1]
    n = len(msg)
    err_pos = [n - 1 - i for i in range(n) if _p_eval(rev, _pow(2, i)) == 0]
    if len(err_pos) != errs:
        raise QRError("positions d'erreurs introuvables")
    # Forney : valeurs des erreurs
    coef_pos = [n - 1 - p for p in err_pos]
    e_loc = [1]
    for c in coef_pos:
        e_loc = _p_mul(e_loc, _p_add([1], [_pow(2, c), 0]))
    _, rem = _p_divmod(_p_mul(synd[::-1], e_loc), [1] + [0] * len(e_loc))
    err_eval = rem[::-1]
    X = [_pow(2, c) for c in coef_pos]
    out = list(msg)
    for i, xi in enumerate(X):
        xi_inv = _inv(xi)
        prime = 1
        for j, xj in enumerate(X):
            if j != i:
                prime = _mul(prime, 1 ^ _mul(xi_inv, xj))
        y = _mul(xi, _p_eval(err_eval[::-1], xi_inv))
        out[err_pos[i]] ^= _div(y, prime)
    if any(_p_eval(out, _pow(2, i)) for i in range(nsym)):
        raise QRError("correction impossible")
    return out, errs


# ── géométrie ───────────────────────────────────────────────────────────
def _align_positions(ver: int) -> list[int]:
    if ver == 1:
        return []
    na = ver // 7 + 2
    size = ver * 4 + 17
    step = 26 if ver == 32 else (ver * 4 + na * 2 + 1) // (na * 2 - 2) * 2
    return [6] + sorted(size - 7 - i * step for i in range(na - 1))


def _function_mask(ver: int) -> list[list[bool]]:
    size = ver * 4 + 17
    f = [[False] * size for _ in range(size)]

    def mark(x, y):
        if 0 <= x < size and 0 <= y < size:
            f[y][x] = True

    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):       # repères + séparateurs
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                mark(cx + dx, cy + dy)
    for i in range(size):                                        # synchro
        mark(6, i)
        mark(i, 6)
    al = _align_positions(ver)
    for i, ay in enumerate(al):
        for j, ax in enumerate(al):
            if (i == 0 and j == 0) or (i == 0 and j == len(al) - 1) or (i == len(al) - 1 and j == 0):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    mark(ax + dx, ay + dy)
    for i in range(9):                                           # format
        mark(8, i)
        mark(i, 8)
    for i in range(8):
        mark(size - 1 - i, 8)
        mark(8, size - 1 - i)
    if ver >= 7:                                                 # version
        for i in range(6):
            for j in range(3):
                mark(size - 11 + j, i)
                mark(i, size - 11 + j)
    return f


def _raw_modules(ver: int) -> int:
    r = (16 * ver + 128) * ver + 64
    if ver >= 2:
        na = ver // 7 + 2
        r -= (25 * na - 10) * na - 55
        if ver >= 7:
            r -= 36
    return r


_MASKS = [
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
]


def _format_code(ecl: str, mask: int) -> int:
    data = _ECL_BITS[ecl] << 3 | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return (data << 10 | rem) ^ 0x5412


_FORMATS = [(ecl, m, _format_code(ecl, m)) for ecl in "LMQH" for m in range(8)]


def _read_format(g: list[list[bool]]) -> list[tuple[int, str, int]]:
    """Les 32 (ecl, masque) triés du plus probable au moins probable."""
    size = len(g)
    get = lambda x, y: int(g[y][x])
    a = 0
    for i in range(6):
        a |= get(8, i) << i
    a |= get(8, 7) << 6
    a |= get(8, 8) << 7
    a |= get(7, 8) << 8
    for i in range(9, 15):
        a |= get(14 - i, 8) << i
    b = 0
    for i in range(8):
        b |= get(size - 1 - i, 8) << i
    for i in range(8, 15):
        b |= get(8, size - 15 + i) << i
    scored = []
    for ecl, m, code in _FORMATS:
        d = min(bin(a ^ code).count("1"), bin(b ^ code).count("1"))
        scored.append((d, ecl, m))
    scored.sort()
    return scored


def _codewords(g, ver, mask):
    size = len(g)
    fn = _function_mask(ver)
    mf = _MASKS[mask]
    bits = []
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                upward = ((right + 1) & 2) == 0
                y = size - 1 - vert if upward else vert
                if not fn[y][x]:
                    bits.append(int(g[y][x]) ^ int(mf(x, y)))
        right -= 2
    n = _raw_modules(ver) // 8
    return [int("".join(map(str, bits[i * 8:i * 8 + 8])), 2) for i in range(n)]


def _deinterleave(cw, ver, ecl):
    nb = _NUM_BLOCKS[ecl][ver]
    ecc = _ECC_PER_BLOCK[ecl][ver]
    raw = _raw_modules(ver) // 8
    short = nb - raw % nb
    short_len = raw // nb
    blocks = [[0] * (short_len + 1) for _ in range(nb)]
    k = 0
    for i in range(short_len + 1):
        for j in range(nb):
            if i != short_len - ecc or j >= short:
                blocks[j][i] = cw[k]
                k += 1
    data, fixed = [], 0
    for j, blk in enumerate(blocks):
        if j < short:
            blk = blk[:short_len - ecc] + blk[short_len - ecc + 1:]
        corrected, n = rs_correct(blk, ecc)
        fixed += n
        data += corrected[:len(blk) - ecc]
    return data, fixed


def _parse_data(data: list[int], ver: int) -> str:
    bits = "".join(f"{b:08b}" for b in data)
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(bits):
            raise QRError("données tronquées")
        v = int(bits[pos:pos + n], 2)
        pos += n
        return v

    grp = 0 if ver <= 9 else 1 if ver <= 26 else 2
    out: list[str] = []
    charset = "utf-8"
    while len(bits) - pos >= 4:
        mode = take(4)
        if mode == 0:
            break
        if mode == 7:                                   # ECI
            first = take(8)
            if first & 0x80 == 0:
                eci = first
            elif first & 0xC0 == 0x80:
                eci = (first & 0x3F) << 8 | take(8)
            else:
                eci = (first & 0x1F) << 16 | take(16)
            charset = {26: "utf-8", 3: "latin-1", 1: "latin-1", 20: "shift_jis", 4: "iso-8859-2"}.get(eci, "utf-8")
        elif mode == 1:                                 # numérique
            n = take((10, 12, 14)[grp])
            s = []
            while n >= 3:
                s.append(f"{take(10):03d}")
                n -= 3
            if n == 2:
                s.append(f"{take(7):02d}")
            elif n == 1:
                s.append(str(take(4)))
            out.append("".join(s))
        elif mode == 2:                                 # alphanumérique
            n = take((9, 11, 13)[grp])
            s = []
            while n >= 2:
                v = take(11)
                s.append(_ALNUM[v // 45] + _ALNUM[v % 45])
                n -= 2
            if n:
                s.append(_ALNUM[take(6)])
            out.append("".join(s))
        elif mode == 4:                                 # octets
            n = take((8, 16, 16)[grp])
            raw = bytes(take(8) for _ in range(n))
            try:
                out.append(raw.decode(charset))
            except UnicodeDecodeError:
                out.append(raw.decode("latin-1"))
        elif mode == 8:                                 # kanji
            n = take((8, 10, 12)[grp])
            raw = bytearray()
            for _ in range(n):
                v = take(13)
                v = (v // 0xC0) << 8 | v % 0xC0
                v += 0x8140 if v < 0x1F00 else 0xC140
                raw += bytes((v >> 8, v & 0xFF))
            out.append(raw.decode("shift_jis", errors="replace"))
        else:
            break
    return "".join(out)


def decode_matrix(g: list[list[bool]], max_dist: int = 15) -> dict:
    """Décode une matrice carrée de modules (True = sombre). Essaie les
    combinaisons format/masque de la plus proche de ce qui est lu à la plus
    lointaine (jusqu'à max_dist bits de différence)."""
    size = len(g)
    if size < 21 or (size - 17) % 4:
        raise QRError(f"taille {size} impossible pour un QR")
    ver = (size - 17) // 4
    last = None
    for dist, ecl, mask in _read_format(g):
        if dist > max_dist:
            break
        try:
            data, fixed = _deinterleave(_codewords(g, ver, mask), ver, ecl)
            text = _parse_data(data, ver)
            return {"text": text, "version": ver, "ecl": ecl, "mask": mask,
                    "format_distance": dist, "corrected": fixed}
        except (QRError, ZeroDivisionError, IndexError, ValueError) as e:
            last = e
    raise QRError(f"aucune combinaison format/masque ne se décode ({last})")


# ── image -> grille ─────────────────────────────────────────────────────
def _binarize(img: Image.Image) -> tuple[list[list[bool]], int, int]:
    img = img.convert("RGBA")
    bg = Image.new("RGBA", img.size, (255, 255, 255, 255))
    img = Image.alpha_composite(bg, img).convert("L")
    if max(img.size) > 1600:
        img.thumbnail((1600, 1600))
    w, h = img.size
    px = img.load()
    hist = img.histogram()
    total = w * h
    # seuil d'Otsu
    sum_all = sum(i * c for i, c in enumerate(hist))
    wb = sb = 0
    best, thr = -1.0, 128
    for t in range(256):
        wb += hist[t]
        if wb == 0:
            continue
        wf = total - wb
        if wf == 0:
            break
        sb += t * hist[t]
        mb, mf = sb / wb, (sum_all - sb) / wf
        between = wb * wf * (mb - mf) ** 2
        if between > best:
            best, thr = between, t
    dark = [[px[x, y] <= thr for x in range(w)] for y in range(h)]
    return dark, w, h


def _sample(dark, x0, y0, m, n):
    """Grille n×n échantillonnée (3×3 points par module) + pureté moyenne."""
    h, w = len(dark), len(dark[0])
    g, purity = [], 0.0
    offs = (0.3, 0.5, 0.7)
    for r in range(n):
        row = []
        for c in range(n):
            votes = cnt = 0
            for oy in offs:
                for ox in offs:
                    x = int(x0 + (c + ox) * m)
                    y = int(y0 + (r + oy) * m)
                    if 0 <= x < w and 0 <= y < h:
                        votes += dark[y][x]
                    cnt += 1
            row.append(votes * 2 > cnt)
            purity += max(votes, cnt - votes) / cnt
        g.append(row)
    return g, purity / (n * n)


def _timing_score(g):
    n = len(g)
    ok = tot = 0
    for i in range(8, n - 8):
        exp = i % 2 == 0
        ok += (g[6][i] == exp) + (g[i][6] == exp)
        tot += 2
    return ok / tot if tot else 0


def _repair(g):
    """Redessine repères, séparateurs et synchro (sur une copie)."""
    n = len(g)
    g = [row[:] for row in g]
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < n and 0 <= y < n:
                    d = max(abs(dx), abs(dy))
                    g[y][x] = d not in (2, 4)
    for i in range(8, n - 8):
        g[6][i] = g[i][6] = i % 2 == 0
    g[n - 8][8] = True                                   # module toujours sombre
    return g


def matrix_png(g, scale: int = 8, quiet: int = 4) -> bytes:
    n = len(g)
    img = Image.new("L", ((n + 2 * quiet) * scale,) * 2, 255)
    px = img.load()
    for y in range(n):
        for x in range(n):
            if g[y][x]:
                for dy in range(scale):
                    for dx in range(scale):
                        px[(x + quiet) * scale + dx, (y + quiet) * scale + dy] = 0
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _module_size(dark) -> float:
    """Taille de module estimée : longueur de plage (même couleur) la plus fréquente."""
    from collections import Counter
    runs = Counter()
    for row in dark[:: max(1, len(dark) // 120)]:
        r = 1
        for a, b in zip(row, row[1:]):
            if a == b:
                r += 1
            else:
                runs[r] += 1
                r = 1
    if not runs:
        return 0
    best = runs.most_common(1)[0][0]
    # moyenne pondérée autour du pic (module de 9,1 px -> plages de 9 et 10)
    near = [(k, c) for k, c in runs.items() if abs(k - best) <= 1]
    return sum(k * c for k, c in near) / sum(c for _, c in near)


def _candidates(dark, w, h):
    """Grilles possibles (n, x0, y0, m), de la plus plausible à la moins.
    Les tailles proches de celle estimée d'après les plages passent d'abord."""
    ys = [y for y in range(h) if any(dark[y])]
    if not ys:
        return []
    xs = [x for x in range(w) if any(dark[y][x] for y in ys)]
    x0, x1, y0, y1 = xs[0], xs[-1] + 1, ys[0], ys[-1] + 1
    side = max(x1 - x0, y1 - y0)
    ms = _module_size(dark)
    sizes = list(range(21, 178, 4))
    if ms >= 1.5:
        guess = side / ms
        near = sorted(sizes, key=lambda n: abs(n - guess))[:3]
        sizes = near + [n for n in sizes if n not in near]
    anchors = ((x0, y0), (x1 - side, y1 - side), (x0, y1 - side), (x1 - side, y0))
    batch = []
    for rank, n in enumerate(sizes):
        m = side / n
        if m < 1.5:
            continue
        for ax, ay in anchors:
            g, purity = _sample(dark, ax, ay, m, n)
            batch.append((purity + 0.6 * _timing_score(g), n, ax, ay, m, g))
        if rank == 2 or rank == len(sizes) - 1:
            # les 3 tailles estimées d'abord ; le reste seulement si elles échouent
            yield from sorted(batch, key=lambda t: -t[0])
            batch = []
    yield from sorted(batch, key=lambda t: -t[0])


def _orientations(g):
    """Les 8 orientations (le QR peut être tourné ou en miroir : sans repères,
    rien ne dit où est le haut). Triées par qualité des infos de format."""
    T = lambda m: [list(r) for r in zip(*m)]
    R = lambda m: [list(r) for r in zip(*m[::-1])]
    outs, cur = [], g
    for _ in range(4):
        outs += [cur, T(cur)]
        cur = R(cur)
    scored = []
    for o in outs:
        rep = _repair(o)
        scored.append((_read_format(rep)[0][0], rep))
    scored.sort(key=lambda t: t[0])
    return [rep for _, rep in scored]


def _zbar(png: bytes) -> str:
    if not shutil.which("zbarimg"):
        return ""
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "qr.png"
        p.write_bytes(png)
        try:
            r = subprocess.run(["zbarimg", "-q", "--raw", str(p)], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return ""
        return r.stdout.strip()


def decode_image(data: bytes, max_grids: int = 16) -> dict:
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"image illisible : {e}"}
    grids = 0
    errors = []
    base, w, h = _binarize(img)
    for invert in (False, True):
        dark = [[not v for v in row] for row in base] if invert else base
        seen = set()
        grids = 0
        for score, n, ax, ay, m, g in _candidates(dark, w, h):
            key = (n, round(ax), round(ay))
            if key in seen:
                continue
            seen.add(key)
            grids += 1
            if grids > max_grids:
                break
            reps = _orientations(g)
            # 1) chaque orientation, formats lisibles ; 2) la meilleure, en forçant les 32
            for rep, md in [(r, 3) for r in reps] + [(reps[0], 15)]:
                try:
                    res = decode_matrix(rep, md)
                except QRError as e:
                    errors.append(f"{n}×{n} : {e}")
                    continue
                return {"ok": True, **res, "size": n, "inverted": invert, "grids": grids,
                        "repaired_png": matrix_png(rep)}
    # dernier recours : zbar sur l'image d'origine
    z = _zbar(data)
    if z:
        return {"ok": True, "text": z, "via": "zbarimg", "grids": grids}
    return {"ok": False, "error": "QR non décodé (" + "; ".join(errors[:3]) + ")", "grids": grids}
