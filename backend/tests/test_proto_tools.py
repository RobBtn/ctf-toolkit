"""Analyseur multi-protocoles (app/proto_tools) : DNS, HTTP, mail, SNMP, TLS."""
import base64
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import proto_tools as PT  # noqa: E402


# ── fabrication de trames ──────────────────────────────────────────────────
def _ip(payload, proto, src, dst):
    total = 20 + len(payload)
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                       bytes(src), bytes(dst)) + payload


def _eth(ippkt):
    return b"\x00" * 12 + struct.pack(">H", 0x0800) + ippkt


def _udp(payload, sport, dport, src=(10, 0, 0, 2), dst=(10, 0, 0, 1)):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    return _eth(_ip(udp, 17, src, dst))


def _tcp(payload, sport, dport, src=(10, 0, 0, 2), dst=(10, 0, 0, 1)):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x18, 1024, 0, 0) + payload
    return _eth(_ip(tcp, 6, src, dst))


def _pcap(frames):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for fr in frames:
        out += struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr
    return bytes(out)


def _name(dotted):
    out = b""
    for part in dotted.split("."):
        out += bytes([len(part)]) + part.encode()
    return out + b"\x00"


class TestDNS(unittest.TestCase):
    def test_txt_flag(self):
        q = _name("flag.example.com") + struct.pack(">HH", 16, 1)
        txt = b"RM{dns_flag}"
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(txt) + 1) + bytes([len(txt)]) + txt
        resp = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + q + ans
        cap = _pcap([_udp(resp, 53, 50000, src=(10, 0, 0, 1), dst=(10, 0, 0, 2))])
        r = PT.analyze_protocols(cap)
        self.assertTrue(any(a["type"] == "TXT" and "RM{dns_flag}" in a["data"] for a in r["dns"]["answers"]))
        self.assertIn("RM{dns_flag}", r["flags"])


class TestHTTP(unittest.TestCase):
    def test_request(self):
        req = (b"GET /secret?flag=1 HTTP/1.1\r\nHost: ctf.local\r\n"
               b"User-Agent: curl/8\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n")
        resp = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n"
        cap = _pcap([_tcp(req, 50000, 80), _tcp(resp, 80, 50000, src=(10, 0, 0, 1), dst=(10, 0, 0, 2))])
        r = PT.analyze_protocols(cap)
        reqs = r["http"]["requests"]
        self.assertTrue(reqs and reqs[0]["path"] == "/secret?flag=1")
        self.assertEqual(reqs[0]["host"], "ctf.local")
        self.assertIn("Basic", reqs[0]["auth"])
        self.assertTrue(any(x["status"] == "200" for x in r["http"]["responses"]))


class TestMail(unittest.TestCase):
    def test_auth_login(self):
        u = base64.b64encode(b"bob@ctf").decode()
        p = base64.b64encode(b"s3cr3t").decode()
        stream = f"AUTH LOGIN\r\n{u}\r\n{p}\r\n".encode()
        cap = _pcap([_tcp(stream, 50000, 587)])
        r = PT.analyze_protocols(cap)
        self.assertTrue(r["mail"])
        joined = " ".join(r["mail"][0]["creds"])
        self.assertIn("bob@ctf", joined)
        self.assertIn("s3cr3t", joined)


class TestSNMP(unittest.TestCase):
    def test_community(self):
        comm = b"public"
        body = b"\x02\x01\x01" + b"\x04" + bytes([len(comm)]) + comm + b"\x05\x00"
        pkt = b"\x30" + bytes([len(body)]) + body
        cap = _pcap([_udp(pkt, 50000, 161)])
        r = PT.analyze_protocols(cap)
        self.assertTrue(r["snmp"])
        self.assertEqual(r["snmp"][0]["community"], "public")
        self.assertEqual(r["snmp"][0]["version"], "v2c")


class TestTLS(unittest.TestCase):
    def test_sni(self):
        host = b"ctf.example.com"
        sni = b"\x00" + struct.pack(">H", len(host)) + host
        snlist = struct.pack(">H", len(sni)) + sni
        ext = struct.pack(">HH", 0x0000, len(snlist)) + snlist
        body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" +
                struct.pack(">H", 2) + b"\x00\x2f" + b"\x01\x00" +
                struct.pack(">H", len(ext)) + ext)
        hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
        rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
        cap = _pcap([_tcp(rec, 50000, 443)])
        r = PT.analyze_protocols(cap)
        self.assertTrue(r["tls"])
        self.assertEqual(r["tls"][0]["sni"], "ctf.example.com")


if __name__ == "__main__":
    unittest.main()
