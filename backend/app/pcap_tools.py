"""Analyse de capture réseau en Python pur — aucun tshark/scapy requis.

Lit les captures au format pcap classique et pcapng, décode Ethernet /
Linux-SLL / IP brut, IPv4 et IPv6, TCP et UDP, puis en tire : un résumé
(paquets, durée, protocoles, ports), les conversations, la réassemblage des
flux TCP, l'extraction d'identifiants en clair (FTP, HTTP Basic, formulaires
POST, telnet) et la recherche de flag. Prévu pour les challenges « Réseau ».
"""
from __future__ import annotations

import base64
import re
import struct

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^{}\r\n]{2,120}\}")

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_RAW_ALT = 12
LINKTYPE_LINUX_SLL = 113


# ── lecture du conteneur (pcap classique / pcapng) ────────────────────────
def parse_container(data: bytes) -> tuple[int, list[tuple[float, bytes]]]:
    """(linktype, [(timestamp, octets du paquet)...])."""
    # Capture compressée (.pcap.gz / .pcapng.gz) : on décompresse à la volée.
    if data[:2] == b"\x1f\x8b":
        import gzip
        try:
            data = gzip.decompress(data)
        except OSError as e:
            raise ValueError(f"capture gzip illisible : {e}") from e
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return _parse_classic(data, little=(magic == b"\xd4\xc3\xb2\xa1"))
    if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):  # nanoseconde
        return _parse_classic(data, little=(magic == b"\x4d\x3c\xb2\xa1"), nano=True)
    if magic == b"\x0a\x0d\x0d\x0a":
        return _parse_pcapng(data)
    seen = data[:4].hex() if data else "(vide)"
    raise ValueError(
        f"format non reconnu (4 premiers octets : {seen}) : ni pcap classique, ni "
        "pcapng, ni gzip. Rouvre la capture dans Wireshark et « Enregistrer sous » "
        "au format pcap/pcapng si elle vient d'un autre outil.")


def _parse_classic(data: bytes, little: bool, nano: bool = False) -> tuple[int, list]:
    e = "<" if little else ">"
    (network,) = struct.unpack_from(e + "I", data, 20)
    off, pkts = 24, []
    div = 1e9 if nano else 1e6
    while off + 16 <= len(data):
        ts_sec, ts_frac, incl, _orig = struct.unpack_from(e + "IIII", data, off)
        off += 16
        if incl > len(data) - off or incl > 10_000_000:
            break
        pkts.append((ts_sec + ts_frac / div, data[off:off + incl]))
        off += incl
    return network, pkts


def _parse_pcapng(data: bytes) -> tuple[int, list]:
    off, pkts, linktype = 0, [], LINKTYPE_ETHERNET
    e = "<"
    tsresol = 1e6
    while off + 12 <= len(data):
        btype = struct.unpack_from("<I", data, off)[0]
        # longueur du bloc : lire dans les deux sens, l'octet-ordre vient du SHB
        blen = struct.unpack_from(e + "I", data, off + 4)[0]
        if btype == 0x0A0D0D0A:  # Section Header Block -> fixe l'octet-ordre
            bom = struct.unpack_from("<I", data, off + 8)[0]
            e = "<" if bom == 0x1A2B3C4D else ">"
            blen = struct.unpack_from(e + "I", data, off + 4)[0]
        elif btype == 0x00000001:  # Interface Description Block
            linktype = struct.unpack_from(e + "H", data, off + 8)[0]
        elif btype in (0x00000006, 0x00000003):  # Enhanced / Simple Packet Block
            if btype == 0x00000006:
                ts_hi, ts_lo, caplen = struct.unpack_from(e + "III", data, off + 12)
                ts = ((ts_hi << 32) | ts_lo) / tsresol
                pstart = off + 28
            else:
                caplen = struct.unpack_from(e + "I", data, off + 8)[0]
                ts, pstart = 0.0, off + 12
            if 0 < caplen <= len(data) - pstart:
                pkts.append((ts, data[pstart:pstart + caplen]))
        if blen < 12 or blen > len(data) - off:
            break
        off += blen + (blen % 4 and 4 - blen % 4 or 0) if False else blen  # blen déjà aligné sur 4
    return linktype, pkts


# ── décodage d'un paquet -> (src, sport, dst, dport, proto, payload) ───────
def _decode(linktype: int, pkt: bytes):
    ip = None
    if linktype == LINKTYPE_ETHERNET:
        if len(pkt) < 14:
            return None
        etype = struct.unpack_from(">H", pkt, 12)[0]
        p = 14
        while etype == 0x8100 and len(pkt) >= p + 4:  # VLAN 802.1Q
            etype = struct.unpack_from(">H", pkt, p + 2)[0]
            p += 4
        ip = (etype, pkt[p:])
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(pkt) < 16:
            return None
        etype = struct.unpack_from(">H", pkt, 14)[0]
        ip = (etype, pkt[16:])
    elif linktype in (LINKTYPE_RAW, LINKTYPE_RAW_ALT):
        ver = (pkt[0] >> 4) if pkt else 0
        ip = (0x0800 if ver == 4 else 0x86DD, pkt)
    elif linktype == LINKTYPE_NULL:
        if len(pkt) < 4:
            return None
        fam = struct.unpack_from("<I", pkt, 0)[0]
        ip = (0x0800 if fam in (2,) else 0x86DD, pkt[4:])
    else:
        return None

    etype, rest = ip
    if etype == 0x0800:
        return _decode_ipv4(rest)
    if etype == 0x86DD:
        return _decode_ipv6(rest)
    return None


def _decode_ipv4(d: bytes):
    if len(d) < 20:
        return None
    ihl = (d[0] & 0x0F) * 4
    proto = d[9]
    src = ".".join(str(b) for b in d[12:16])
    dst = ".".join(str(b) for b in d[16:20])
    return _decode_l4(proto, src, dst, d[ihl:])


def _decode_ipv6(d: bytes):
    if len(d) < 40:
        return None
    proto = d[6]
    src = ":".join(f"{d[i]:02x}{d[i+1]:02x}" for i in range(8, 24, 2))
    dst = ":".join(f"{d[i]:02x}{d[i+1]:02x}" for i in range(24, 40, 2))
    return _decode_l4(proto, src, dst, d[40:])


def _decode_l4(proto: int, src: str, dst: str, d: bytes):
    if proto == 6 and len(d) >= 20:  # TCP
        sport, dport = struct.unpack_from(">HH", d, 0)
        off = ((d[12] >> 4) & 0xF) * 4
        seq = struct.unpack_from(">I", d, 4)[0]
        return {"proto": "TCP", "src": src, "sport": sport, "dst": dst, "dport": dport,
                "seq": seq, "payload": d[off:]}
    if proto == 17 and len(d) >= 8:  # UDP
        sport, dport = struct.unpack_from(">HH", d, 0)
        return {"proto": "UDP", "src": src, "sport": sport, "dst": dst, "dport": dport,
                "seq": 0, "payload": d[8:]}
    if proto == 1:
        return {"proto": "ICMP", "src": src, "sport": 0, "dst": dst, "dport": 0, "seq": 0, "payload": d}
    if proto == 89:  # OSPF (routage, directement sur IP)
        return {"proto": "OSPF", "src": src, "sport": 0, "dst": dst, "dport": 0, "seq": 0, "payload": d}
    return None


_PORT_NAMES = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
               80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
               3389: "rdp", 8080: "http-alt", 6667: "irc"}


def analyze(data: bytes) -> dict:
    linktype, pkts = parse_container(data)
    if not pkts:
        return {"verdict": "Aucun paquet lisible dans la capture.", "paquets": 0}
    protos: dict[str, int] = {}
    ports: dict[int, int] = {}
    convs: dict[tuple, dict] = {}
    flags: set[bytes] = set()
    ts0, ts1 = None, None
    for ts, pkt in pkts:
        if ts:
            ts0 = ts if ts0 is None else min(ts0, ts)
            ts1 = ts if ts1 is None else max(ts1, ts)
        dec = _decode(linktype, pkt)
        if not dec:
            protos["autre"] = protos.get("autre", 0) + 1
            continue
        protos[dec["proto"]] = protos.get(dec["proto"], 0) + 1
        for pr in (dec["sport"], dec["dport"]):
            if pr in _PORT_NAMES:
                ports[pr] = ports.get(pr, 0) + 1
        key = tuple(sorted([(dec["src"], dec["sport"]), (dec["dst"], dec["dport"])])) + (dec["proto"],)
        c = convs.setdefault(key, {"paquets": 0, "octets": 0})
        c["paquets"] += 1
        c["octets"] += len(dec["payload"])
        if dec["payload"]:
            for m in FLAG_RE.findall(dec["payload"]):
                flags.add(m)
    top = sorted(convs.items(), key=lambda kv: kv[1]["octets"], reverse=True)[:15]
    conversations = [{
        "a": f"{k[0][0]}:{k[0][1]}", "b": f"{k[1][0]}:{k[1][1]}", "proto": k[2],
        "paquets": v["paquets"], "octets": v["octets"],
    } for k, v in top]
    dur = round((ts1 - ts0), 3) if (ts0 is not None and ts1 is not None) else 0
    flist = sorted(f.decode("latin1") for f in flags)
    return {
        "verdict": (f"Flag dans la capture : {flist[0]}" if flist
                    else f"{len(pkts)} paquets, {len(convs)} conversations. Suis un flux TCP ou cherche les identifiants."),
        "paquets": len(pkts), "duree_s": dur, "linktype": linktype,
        "protocoles": dict(sorted(protos.items(), key=lambda kv: kv[1], reverse=True)),
        "ports": {f"{p} ({_PORT_NAMES.get(p, '?')})": n for p, n in sorted(ports.items(), key=lambda kv: kv[1], reverse=True)},
        "conversations": conversations,
        "flag_candidates": flist,
    }


def tcp_streams(data: bytes) -> list[dict]:
    """Liste les flux TCP (couples d'extrémités) avec volume. L'`index` suit
    l'ordre de capture (premier paquet vu) pour coller exactement à
    follow_stream ; la liste est ensuite triée par taille pour l'affichage,
    chaque entrée gardant son index réel."""
    linktype, pkts = parse_container(data)
    order: list[tuple] = []
    seen: dict[tuple, int] = {}
    agg: dict[tuple, dict] = {}
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or dec["proto"] != "TCP":
            continue
        key = tuple(sorted([(dec["src"], dec["sport"]), (dec["dst"], dec["dport"])]))
        if key not in seen:
            seen[key] = len(order)
            order.append(key)
            agg[key] = {"paquets": 0, "octets": 0}
        agg[key]["paquets"] += 1
        agg[key]["octets"] += len(dec["payload"])
    out = [{"index": i, "a": f"{k[0][0]}:{k[0][1]}", "b": f"{k[1][0]}:{k[1][1]}",
            "paquets": agg[k]["paquets"], "octets": agg[k]["octets"]}
           for i, k in enumerate(order)]
    out.sort(key=lambda d: d["octets"], reverse=True)
    return out


def follow_stream(data: bytes, index: int) -> dict:
    """Réassemble le flux TCP n°`index` (ordre de capture) et le rend en texte,
    chaque sens préfixé. Cherche aussi un flag dans le flux complet."""
    linktype, pkts = parse_container(data)
    order: list[tuple] = []
    seen: dict[tuple, int] = {}
    collected: dict[tuple, list] = {}
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or dec["proto"] != "TCP":
            continue
        key = tuple(sorted([(dec["src"], dec["sport"]), (dec["dst"], dec["dport"])]))
        if key not in seen:
            seen[key] = len(order)
            order.append(key)
            collected[key] = []
        collected[key].append((dec["src"], dec["sport"], dec["payload"]))
    if index < 0 or index >= len(order):
        raise ValueError(f"flux {index} inexistant (0..{len(order) - 1})")
    key = order[index]
    a = key[0]  # (ip, port) de l'extrémité « A »
    chunks, full = [], bytearray()
    for src, sport, payload in collected[key]:
        if not payload:
            continue
        full += payload
        side = "→" if (src, sport) == a else "←"
        text = payload.decode("latin1")
        chunks.append(f"{side} {text}")
    flags = sorted({m.decode("latin1") for m in FLAG_RE.findall(bytes(full))})
    return {
        "index": index, "a": f"{a[0]}:{a[1]}", "b": f"{key[1][0]}:{key[1][1]}",
        "octets": len(full),
        "texte": "".join(chunks)[:20000],
        "flag_candidates": flags,
        "verdict": (f"Flag dans le flux : {flags[0]}" if flags else f"{len(full)} octets réassemblés."),
    }


# ── identifiants en clair ──────────────────────────────────────────────────
_RE_FTP_USER = re.compile(rb"USER\s+([^\r\n]+)", re.I)
_RE_FTP_PASS = re.compile(rb"PASS\s+([^\r\n]+)", re.I)
_RE_HTTP_BASIC = re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)
_RE_POST_LOGIN = re.compile(rb"(?:user|login|username|email|pass|passwd|password|pwd)=[^&\s]+", re.I)


def extract_creds(data: bytes) -> dict:
    """Identifiants lisibles en clair dans les charges TCP/UDP : FTP USER/PASS,
    HTTP Basic (décodé), champs de formulaire POST, et lignes de login telnet."""
    linktype, pkts = parse_container(data)
    found: list[dict] = []
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or not dec["payload"]:
            continue
        pl = dec["payload"]
        where = f"{dec['src']}:{dec['sport']} → {dec['dst']}:{dec['dport']}"
        for m in _RE_FTP_USER.findall(pl):
            found.append({"type": "FTP USER", "valeur": m.decode("latin1").strip(), "où": where})
        for m in _RE_FTP_PASS.findall(pl):
            found.append({"type": "FTP PASS", "valeur": m.decode("latin1").strip(), "où": where})
        for m in _RE_HTTP_BASIC.findall(pl):
            try:
                dec_b = base64.b64decode(m).decode("latin1")
            except Exception:  # noqa: BLE001
                dec_b = m.decode("latin1")
            found.append({"type": "HTTP Basic", "valeur": dec_b, "où": where})
        for m in _RE_POST_LOGIN.findall(pl):
            found.append({"type": "champ POST", "valeur": m.decode("latin1"), "où": where})
    # dédoublonnage en gardant l'ordre
    seen, uniq = set(), []
    for f in found:
        k = (f["type"], f["valeur"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    hashes = extract_ntlm(data)
    parts = []
    if uniq:
        parts.append(f"{len(uniq)} identifiant(s) en clair")
    if hashes:
        crackables = [h for h in hashes if h["complete"]]
        parts.append(f"{len(hashes)} hash NTLM" + (f" ({len(crackables)} crackable(s))" if crackables else ""))
    return {
        "verdict": (", ".join(parts) + " trouvé(s). " +
                    ("Un hash NetNTLMv2 se casse avec hashcat -m 5600 (bouton « Cracker »)."
                     if hashes else "") if parts
                    else "Aucun identifiant en clair ni hash NTLM repéré."),
        "identifiants": uniq,
        "hashes": hashes,
    }


# ── NTLMSSP : NetNTLMv1 (-m 5500) / NetNTLMv2 (-m 5600) ─────────────────────
# Les messages NTLMSSP (SMB2 Session Setup, HTTP/LDAP Negotiate…) portent la
# signature « NTLMSSP\0 » suivie du type (1 négociation, 2 défi, 3 réponse).
# On reconstitue chaque flux TCP, on repère le défi du serveur (type 2) puis la
# réponse du client (type 3) et on en tire la ligne crackable par hashcat.
_NTLM_SIG = b"NTLMSSP\x00"


def _sec_buf(msg: bytes, off: int) -> bytes:
    """Champ « security buffer » (len u16, maxlen u16, offset u32) à `off` ;
    renvoie les octets pointés, relatifs au début du message NTLMSSP."""
    if off + 8 > len(msg):
        return b""
    ln, _mx, po = struct.unpack_from("<HHI", msg, off)
    return msg[po:po + ln] if 0 <= po and po + ln <= len(msg) else b""


def _ntlm_text(raw: bytes, unicode_: bool) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-16-le" if unicode_ else "latin1", "replace")
    except Exception:  # noqa: BLE001
        return raw.decode("latin1", "replace")


def _ntlm_type3(msg: bytes, server_chal: bytes | None) -> dict | None:
    """Décode un message AUTHENTICATE (type 3) en enregistrement crackable."""
    try:
        flags = struct.unpack_from("<I", msg, 60)[0]
    except struct.error:
        flags = 0x1  # on suppose Unicode par défaut
    uni = bool(flags & 0x1)
    lm = _sec_buf(msg, 12)
    nt = _sec_buf(msg, 20)
    domain = _ntlm_text(_sec_buf(msg, 28), uni)
    user = _ntlm_text(_sec_buf(msg, 36), uni)
    host = _ntlm_text(_sec_buf(msg, 44), uni)
    if not user or len(nt) < 24:
        return None
    sc = server_chal.hex() if server_chal else ""
    if len(nt) > 24:  # NTLMv2 : NTProofStr (16 o) + blob
        line = f"{user}::{domain}:{sc}:{nt[:16].hex()}:{nt[16:].hex()}"
        kind, mode = "NetNTLMv2", "5600"
    else:            # NTLMv1 : 24 o
        line = f"{user}::{domain}:{lm.hex()}:{nt.hex()}:{sc}"
        kind, mode = "NetNTLMv1", "5500"
    return {"type": kind, "mode": mode, "user": user, "domain": domain, "host": host,
            "server_challenge": sc, "hashcat": line, "complete": bool(server_chal)}


def extract_ntlm(data: bytes) -> list[dict]:
    """Lignes NTLM crackables trouvées dans la capture (flux TCP réassemblés)."""
    try:
        linktype, pkts = parse_container(data)
    except ValueError:
        return []
    streams: dict[tuple, bytearray] = {}
    order: list[tuple] = []
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or dec["proto"] != "TCP" or not dec["payload"]:
            continue
        key = tuple(sorted([(dec["src"], dec["sport"]), (dec["dst"], dec["dport"])]))
        if key not in streams:
            streams[key] = bytearray()
            order.append(key)
        streams[key] += dec["payload"]
    out: list[dict] = []
    seen: set[str] = set()
    for key in order:
        buf = bytes(streams[key])
        server_chal = None
        pos = 0
        while True:
            i = buf.find(_NTLM_SIG, pos)
            if i < 0:
                break
            pos = i + 8
            msg = buf[i:]
            if len(msg) < 12:
                break
            mtype = struct.unpack_from("<I", msg, 8)[0]
            if mtype == 2 and len(msg) >= 32:
                server_chal = msg[24:32]
            elif mtype == 3:
                rec = _ntlm_type3(msg, server_chal)
                if rec and rec["hashcat"] not in seen:
                    seen.add(rec["hashcat"])
                    rec["où"] = f"{key[0][0]}:{key[0][1]} ↔ {key[1][0]}:{key[1][1]}"
                    out.append(rec)
    return out
