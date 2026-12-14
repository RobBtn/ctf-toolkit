"""Analyse multi-protocoles d'une capture réseau, en Python pur.

Décode les protocoles qui reviennent le plus souvent dans les CTF à partir des
primitives bas-niveau de pcap_tools (lecture du conteneur + décodage
Ethernet/IP/TCP/UDP) : DNS, HTTP, e-mail (SMTP/POP3/IMAP), IRC, SNMP, TLS
(SNI) et détection Kerberos. Pensé pour répondre « plein de protocoles » sans
dépendre de tshark/scapy.
"""
from __future__ import annotations

import base64
import re
import struct

from .pcap_tools import FLAG_RE, _decode, parse_container


# ── réassemblage simple des flux TCP (ordre de capture) ────────────────────
def _tcp_streams(linktype, pkts):
    """{clé: {"cli": bytes client→serveur, "srv": bytes serveur→client,
    "a": (ip,port), "b": (ip,port), "ports": {p1,p2}}} ."""
    streams: dict = {}
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or dec["proto"] != "TCP" or not dec["payload"]:
            continue
        ends = sorted([(dec["src"], dec["sport"]), (dec["dst"], dec["dport"])])
        key = tuple(ends)
        st = streams.get(key)
        if st is None:
            st = streams[key] = {"a": ends[0], "b": ends[1], "cli": bytearray(),
                                 "srv": bytearray(), "ports": {ends[0][1], ends[1][1]}}
        # « serveur » = extrémité au port le plus bas (heuristique habituelle)
        server_port = min(ends[0][1], ends[1][1])
        to_server = (dec["dport"] == server_port)
        st["cli" if to_server else "srv"] += dec["payload"]
    return streams


def _udp_payloads(linktype, pkts):
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if dec and dec["proto"] == "UDP" and dec["payload"]:
            yield dec


# ── DNS ────────────────────────────────────────────────────────────────────
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
              16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}


def _dns_name(buf, off):
    """Lit un nom DNS (avec compression). Renvoie (nom, offset_suivant)."""
    labels = []
    jumped = False
    nxt = off
    hops = 0
    while 0 <= off < len(buf) and hops < 128:
        ln = buf[off]
        if ln == 0:
            off += 1
            if not jumped:
                nxt = off
            break
        if ln & 0xC0 == 0xC0:  # pointeur
            if off + 1 >= len(buf):
                break
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                nxt = off + 2
            off = ptr
            jumped = True
            hops += 1
            continue
        off += 1
        labels.append(buf[off:off + ln].decode("latin1", "replace"))
        off += ln
    return ".".join(labels), (nxt if jumped else off)


def _dns_parse(payload):
    if len(payload) < 12:
        return None
    hid, flags, qd, an, _ns, _ar = struct.unpack_from(">HHHHHH", payload, 0)
    is_resp = bool(flags & 0x8000)
    off = 12
    questions, answers = [], []
    try:
        for _ in range(min(qd, 20)):
            name, off = _dns_name(payload, off)
            qtype, _qcls = struct.unpack_from(">HH", payload, off)
            off += 4
            questions.append({"name": name, "type": _DNS_TYPES.get(qtype, str(qtype))})
        for _ in range(min(an, 40)):
            name, off = _dns_name(payload, off)
            atype, _cls, _ttl, rdlen = struct.unpack_from(">HHIH", payload, off)
            off += 10
            rdata = payload[off:off + rdlen]
            off += rdlen
            val = _dns_rdata(atype, rdata, payload)
            answers.append({"name": name, "type": _DNS_TYPES.get(atype, str(atype)), "data": val})
    except struct.error:
        pass
    return {"id": hid, "response": is_resp, "questions": questions, "answers": answers}


def _dns_rdata(atype, rdata, full):
    if atype == 1 and len(rdata) == 4:
        return ".".join(str(b) for b in rdata)
    if atype == 28 and len(rdata) == 16:
        return ":".join(f"{rdata[i]:02x}{rdata[i+1]:02x}" for i in range(0, 16, 2))
    if atype in (2, 5, 12):  # NS/CNAME/PTR
        return _dns_name(full, full.find(rdata) if rdata else 0)[0] if rdata else ""
    if atype == 16:  # TXT
        out, i = [], 0
        while i < len(rdata):
            ln = rdata[i]; i += 1
            out.append(rdata[i:i + ln].decode("latin1", "replace")); i += ln
        return " ".join(out)
    return rdata.hex()


def dns_records(linktype, pkts):
    seen_q, seen_a, out_q, out_a, flags = set(), set(), [], [], set()
    for dec in _udp_payloads(linktype, pkts):
        if 53 not in (dec["sport"], dec["dport"]):
            continue
        rec = _dns_parse(dec["payload"])
        if not rec:
            continue
        for q in rec["questions"]:
            k = (q["name"], q["type"])
            if k not in seen_q:
                seen_q.add(k); out_q.append(q)
            for m in FLAG_RE.findall(q["name"].encode("latin1", "replace")):
                flags.add(m.decode("latin1"))
        for a in rec["answers"]:
            k = (a["name"], a["type"], a["data"])
            if k not in seen_a:
                seen_a.add(k); out_a.append(a)
            for m in FLAG_RE.findall(str(a["data"]).encode("latin1", "replace")):
                flags.add(m.decode("latin1"))
    return {"questions": out_q[:200], "answers": out_a[:200], "flags": sorted(flags)}


# ── HTTP ─────────────────────────────────────────────────────────────────
_HTTP_REQ = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH) (\S+) HTTP/1\.[01]", re.M)
_HTTP_RESP = re.compile(rb"^HTTP/1\.[01] (\d{3})", re.M)


def _hdr(block, name):
    m = re.search(rb"(?im)^" + re.escape(name) + rb":[ \t]*(.+)$", block)
    return m.group(1).decode("latin1", "replace").strip() if m else ""


def http_exchanges(streams):
    reqs, resps = [], []
    for st in streams.values():
        if not (80 in st["ports"] or 8080 in st["ports"] or 8000 in st["ports"]
                or b"HTTP/1." in st["cli"][:2000] or b"HTTP/1." in st["srv"][:2000]):
            continue
        cli = bytes(st["cli"])
        for m in _HTTP_REQ.finditer(cli):
            head = cli[m.start():m.start() + 2000]
            reqs.append({
                "method": m.group(1).decode(), "path": m.group(2).decode("latin1", "replace"),
                "host": _hdr(head, b"Host"), "ua": _hdr(head, b"User-Agent"),
                "auth": _hdr(head, b"Authorization"), "cookie": _hdr(head, b"Cookie"),
            })
        srv = bytes(st["srv"])
        for m in _HTTP_RESP.finditer(srv):
            head = srv[m.start():m.start() + 2000]
            resps.append({
                "status": m.group(1).decode(), "server": _hdr(head, b"Server"),
                "ctype": _hdr(head, b"Content-Type"), "setcookie": _hdr(head, b"Set-Cookie"),
            })
    return {"requests": reqs[:200], "responses": resps[:200]}


# ── E-mail : SMTP / POP3 / IMAP ────────────────────────────────────────────
def mail_sessions(streams):
    out = []
    for st in streams.values():
        if not st["ports"] & {25, 465, 587, 110, 143, 993, 995}:
            continue
        both = bytes(st["cli"]) + b"\n" + bytes(st["srv"])
        low = both.lower()
        proto = ("SMTP" if st["ports"] & {25, 465, 587} else
                 "IMAP" if st["ports"] & {143, 993} else "POP3")
        info = {"proto": proto, "où": f"{st['a'][0]}:{st['a'][1]} ↔ {st['b'][0]}:{st['b'][1]}"}
        creds = []
        # AUTH LOGIN : deux lignes base64 (user puis mot de passe)
        if b"auth login" in low:
            b64 = re.findall(rb"(?m)^([A-Za-z0-9+/]{4,}={0,2})\s*$", bytes(st["cli"]))
            dec = []
            for tok in b64[:4]:
                try:
                    d = base64.b64decode(tok, validate=True).decode("latin1", "replace")
                    if d.isprintable():
                        dec.append(d)
                except Exception:  # noqa: BLE001
                    pass
            if dec:
                creds.append("AUTH LOGIN → " + " / ".join(dec[:2]))
        for m in re.findall(rb"(?im)^USER\s+(.+)$", both):
            creds.append("USER " + m.decode("latin1", "replace").strip())
        for m in re.findall(rb"(?im)^PASS\s+(.+)$", both):
            creds.append("PASS " + m.decode("latin1", "replace").strip())
        for m in re.findall(rb"(?im)\bLOGIN\s+(\S+)\s+(\S+)\s*$", both):
            creds.append("IMAP LOGIN " + m[0].decode("latin1") + " / " + m[1].decode("latin1"))
        mailmeta = []
        for lbl, rx in (("De", rb"(?im)^MAIL FROM:\s*(.+)$"),
                        ("À", rb"(?im)^RCPT TO:\s*(.+)$"),
                        ("Sujet", rb"(?im)^Subject:\s*(.+)$")):
            for m in re.findall(rx, both)[:3]:
                mailmeta.append(f"{lbl} : {m.decode('latin1', 'replace').strip()}")
        info["creds"] = creds
        info["meta"] = mailmeta
        if creds or mailmeta:
            out.append(info)
    return out


# ── IRC ─────────────────────────────────────────────────────────────────
def irc_messages(streams):
    out = []
    for st in streams.values():
        if not (st["ports"] & {6667, 6697, 6660, 7000}
                or b"PRIVMSG" in st["cli"][:4000] or b"PRIVMSG" in st["srv"][:4000]):
            continue
        both = bytes(st["cli"]) + b"\n" + bytes(st["srv"])
        msgs = []
        for m in re.findall(rb"(?im)^(?::\S+\s+)?NICK\s+(.+)$", both)[:5]:
            msgs.append("NICK " + m.decode("latin1", "replace").strip())
        for m in re.findall(rb"(?im)^(?::\S+\s+)?JOIN\s+(#\S+)", both)[:10]:
            msgs.append("JOIN " + m.decode("latin1", "replace"))
        for who, chan, txt in re.findall(
                rb"(?im)^(?::(\S+?)!?\S*\s+)?PRIVMSG\s+(\S+)\s+:(.*)$", both)[:80]:
            w = who.decode("latin1", "replace") if who else "?"
            msgs.append(f"<{w}→{chan.decode('latin1','replace')}> {txt.decode('latin1','replace').strip()}")
        if msgs:
            out.append({"où": f"{st['a'][0]}:{st['a'][1]} ↔ {st['b'][0]}:{st['b'][1]}",
                        "messages": msgs})
    return out


# ── SNMP (community) ───────────────────────────────────────────────────────
def _asn1_read(buf, off):
    """(tag, valeur_bytes, offset_suivant) pour un TLV ASN.1 (longueur courte/longue)."""
    if off + 2 > len(buf):
        return None
    tag = buf[off]; off += 1
    ln = buf[off]; off += 1
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(buf[off:off + nb], "big"); off += nb
    return tag, buf[off:off + ln], off + ln


def snmp_info(linktype, pkts):
    out, seen = [], set()
    for dec in _udp_payloads(linktype, pkts):
        if 161 not in (dec["sport"], dec["dport"]) and 162 not in (dec["sport"], dec["dport"]):
            continue
        p = dec["payload"]
        if not p or p[0] != 0x30:
            continue
        seq = _asn1_read(p, 0)
        if not seq or seq[0] != 0x30:
            continue
        body = seq[1]
        ver = _asn1_read(body, 0)
        if not ver or ver[0] != 0x02:
            continue
        version = int.from_bytes(ver[1], "big")
        comm = _asn1_read(body, ver[2])
        if not comm or comm[0] != 0x04:
            continue
        community = comm[1].decode("latin1", "replace")
        key = (version, community)
        if key not in seen:
            seen.add(key)
            out.append({"version": {0: "v1", 1: "v2c"}.get(version, str(version)),
                        "community": community,
                        "où": f"{dec['src']}:{dec['sport']} → {dec['dst']}:{dec['dport']}"})
    return out


# ── TLS : SNI + versions ───────────────────────────────────────────────────
def tls_sni(streams):
    out, seen = [], set()
    for st in streams.values():
        buf = bytes(st["cli"])
        i = 0
        while True:
            j = buf.find(b"\x16\x03", i)  # record Handshake, TLS 1.x
            if j < 0 or j + 5 > len(buf):
                break
            i = j + 1
            rec_len = struct.unpack_from(">H", buf, j + 3)[0]
            rec = buf[j + 5:j + 5 + rec_len]
            if not rec or rec[0] != 0x01:  # ClientHello
                continue
            name = _sni_from_clienthello(rec)
            if name and name not in seen:
                seen.add(name)
                out.append({"sni": name,
                            "où": f"{st['a'][0]}:{st['a'][1]} ↔ {st['b'][0]}:{st['b'][1]}"})
    return out


def _sni_from_clienthello(h):
    try:
        # h[0]=type(1), h[1:4]=len ; corps : version(2)+random(32)+...
        p = 4 + 2 + 32
        sid_len = h[p]; p += 1 + sid_len
        cs_len = struct.unpack_from(">H", h, p)[0]; p += 2 + cs_len
        comp_len = h[p]; p += 1 + comp_len
        ext_total = struct.unpack_from(">H", h, p)[0]; p += 2
        end = p + ext_total
        while p + 4 <= end:
            etype, elen = struct.unpack_from(">HH", h, p); p += 4
            if etype == 0x0000:  # server_name
                # list(2) + type(1) + name_len(2) + name
                nlen = struct.unpack_from(">H", h, p + 3)[0]
                return h[p + 5:p + 5 + nlen].decode("latin1", "replace")
            p += elen
    except (struct.error, IndexError):
        return ""
    return ""


# ── Kerberos (détection + indice de crack) ──────────────────────────────────
def kerberos_hint(linktype, pkts):
    seen_ports = False
    as_rep = tgs = False
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or not dec["payload"]:
            continue
        if 88 in (dec.get("sport"), dec.get("dport")):
            seen_ports = True
            pl = dec["payload"]
            # pc-type applicatif : AS-REP = [11], TGS-REP = [13]
            if b"\x6b" in pl[:4] or b"\x6b\x82" in pl:
                as_rep = True
            if b"\x6d" in pl[:4] or b"\x6d\x82" in pl:
                tgs = True
    if not seen_ports:
        return None
    notes = ["Trafic Kerberos (port 88) détecté."]
    if as_rep:
        notes.append("AS-REP présent → ASREProast possible (hashcat -m 18200).")
    if tgs:
        notes.append("TGS-REP présent → Kerberoast possible (hashcat -m 13100).")
    notes.append("Extraction fine du hash non automatisée ici : récupère la partie "
                 "chiffrée avec un outil dédié (impacket, tshark) puis casse-la.")
    return {"detected": True, "as_rep": as_rep, "tgs_rep": tgs, "notes": notes}


# ── OSPF (routage) : authentification en clair ou MD5 ──────────────────────
_OSPF_TYPES = {1: "Hello", 2: "DB Description", 3: "LS Request",
               4: "LS Update", 5: "LS Ack"}


def ospf_info(linktype, pkts):
    out, seen, flags, passwords = [], set(), set(), set()
    for _ts, pkt in pkts:
        dec = _decode(linktype, pkt)
        if not dec or dec["proto"] != "OSPF":
            continue
        p = dec["payload"]
        if len(p) < 24 or p[0] != 2:  # OSPFv2 seulement
            continue
        ptype = p[1]
        plen = struct.unpack_from(">H", p, 2)[0]
        rid = ".".join(str(b) for b in p[4:8])
        area = ".".join(str(b) for b in p[8:12])
        authtype = struct.unpack_from(">H", p, 14)[0]
        auth = p[16:24]
        rec = {"type": _OSPF_TYPES.get(ptype, str(ptype)), "router_id": rid,
               "area": area, "auth": "aucune", "où": f"{dec['src']} → {dec['dst']}"}
        if authtype == 1:  # mot de passe en clair (8 octets)
            pw = auth.rstrip(b"\x00").decode("latin1", "replace")
            rec["auth"] = f"mot de passe en clair : « {pw} »"
            rec["password"] = pw
            if pw:
                passwords.add(pw)
            for m in FLAG_RE.findall(auth):
                flags.add(m.decode("latin1"))
        elif authtype == 2:  # MD5 : digest ajouté après le paquet
            keyid, alen = auth[2], auth[3]
            seq = struct.unpack_from(">I", auth, 4)[0]
            digest = p[plen:plen + alen].hex() if 0 < alen and plen + alen <= len(p) else ""
            rec["auth"] = f"MD5 (key id {keyid}, seq {seq})"
            rec["md5"] = digest
            # Ligne prête à casser avec John (format « net-md5 ») : le digest
            # est MD5(paquet OSPF || clé secrète) -- impossible à retrouver
            # depuis le seul digest nu, il faut le paquet comme sel. John
            # ajoute chaque mot de la wordlist à ce sel et compare.
            #   $netmd5$<paquet hex, sans le digest>$<digest hex>
            if digest and alen == 16:
                rec["netmd5"] = f"$netmd5${p[:plen].hex()}${digest}"
        key = (rec["type"], rid, area, rec["auth"])
        if key not in seen:
            seen.add(key)
            out.append(rec)
    return {"packets": out[:200], "passwords": sorted(passwords), "flags": sorted(flags)}


# ── agrégat ──────────────────────────────────────────────────────────────
# Chaque protocole est décodé à la demande : la page peut n'en lancer qu'un.
_ALL_PROTOS = ["dns", "http", "mail", "irc", "snmp", "tls", "ospf", "kerberos"]


def analyze_protocols(data: bytes, which=None) -> dict:
    linktype, pkts = parse_container(data)
    want = set(which) if which else set(_ALL_PROTOS)
    need_streams = bool(want & {"http", "mail", "irc", "tls"})
    streams = _tcp_streams(linktype, pkts) if need_streams else {}

    res: dict = {}
    if "dns" in want:
        res["dns"] = dns_records(linktype, pkts)
    if "http" in want:
        res["http"] = http_exchanges(streams)
    if "mail" in want:
        res["mail"] = mail_sessions(streams)
    if "irc" in want:
        res["irc"] = irc_messages(streams)
    if "snmp" in want:
        res["snmp"] = snmp_info(linktype, pkts)
    if "tls" in want:
        res["tls"] = tls_sni(streams)
    if "ospf" in want:
        res["ospf"] = ospf_info(linktype, pkts)
    if "kerberos" in want:
        res["kerberos"] = kerberos_hint(linktype, pkts)

    found, flags = [], set()
    dns = res.get("dns")
    if dns and (dns["questions"] or dns["answers"]):
        found.append(f"DNS ({len(dns['questions'])} requête(s), {len(dns['answers'])} réponse(s))")
        flags |= set(dns["flags"])
    if res.get("http") and (res["http"]["requests"] or res["http"]["responses"]):
        found.append(f"HTTP ({len(res['http']['requests'])} requête(s))")
    if res.get("mail"):
        found.append(f"e-mail ({len(res['mail'])} session(s))")
    if res.get("irc"):
        found.append(f"IRC ({sum(len(x['messages']) for x in res['irc'])} ligne(s))")
    if res.get("snmp"):
        found.append(f"SNMP ({len(res['snmp'])} community)")
    if res.get("tls"):
        found.append(f"TLS ({len(res['tls'])} SNI)")
    ospf = res.get("ospf")
    if ospf and ospf["packets"]:
        found.append(f"OSPF ({len(ospf['packets'])} paquet(s))")
        flags |= set(ospf["flags"])
    if res.get("kerberos"):
        found.append("Kerberos")

    single = len(want) == 1
    label = next(iter(want)).upper() if single else "les protocoles"
    verdict = (("Flag repéré : " + sorted(flags)[0] + ". ") if flags else "") + \
              ("Décodé : " + ", ".join(found) + "." if found
               else f"Rien trouvé pour {label} dans cette capture. "
                    "Essaie « Flux TCP » pour lire les échanges bruts.")
    res["verdict"] = verdict
    res["flags"] = sorted(flags)
    return res
