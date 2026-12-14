"""Extraction NTLMSSP depuis un pcap (app/pcap_tools.extract_ntlm).

Construit un pcap classique minimal (Ethernet/IPv4/TCP) portant un message
NTLMSSP CHALLENGE (type 2) puis AUTHENTICATE (type 3) dans le même flux, à
partir du vecteur d'exemple NetNTLMv2 de hashcat (-m 5600), et vérifie que la
ligne crackable reconstruite est exactement celle attendue.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import pcap_tools  # noqa: E402

# Vecteur officiel hashcat -m 5600 :
# admin::N46iSNekpT:SERVERCHAL:NTPROOF:BLOB
USER = "admin"
DOMAIN = "N46iSNekpT"
SERVER_CHAL = bytes.fromhex("08ca45b7d7ea58ee")
NTPROOF = bytes.fromhex("88dcbe4446168966a153a0064958dac6")
BLOB = bytes.fromhex(
    "5c7830315c7830310000000000000b45c67103d07d7b95acd12ffa11230e0000000052"
    "920b85f78d013c31cdb3b92f5d765c783030")
NT = NTPROOF + BLOB
EXPECTED = (f"{USER}::{DOMAIN}:{SERVER_CHAL.hex()}:{NTPROOF.hex()}:{BLOB.hex()}")


def _ntlmssp_type2() -> bytes:
    m = bytearray(b"NTLMSSP\x00")
    m += struct.pack("<I", 2)              # type
    m += struct.pack("<HHI", 0, 0, 0)      # TargetName (vide)
    m += struct.pack("<I", 0x00000001)     # flags (unicode)
    m += SERVER_CHAL                        # 8 o de défi serveur
    m += b"\x00" * 8                        # reserved
    return bytes(m)


def _ntlmssp_type3() -> bytes:
    dom = DOMAIN.encode("utf-16-le")
    usr = USER.encode("utf-16-le")
    ws = "PC01".encode("utf-16-le")
    lm = b"\x00" * 24
    base = 72                               # 64 (entête) + 8 (version)
    off_lm = base
    off_nt = off_lm + len(lm)
    off_dom = off_nt + len(NT)
    off_usr = off_dom + len(dom)
    off_ws = off_usr + len(usr)

    def sb(ln, off):
        return struct.pack("<HHI", ln, ln, off)

    m = bytearray(b"NTLMSSP\x00")
    m += struct.pack("<I", 3)               # type
    m += sb(len(lm), off_lm)                # LM
    m += sb(len(NT), off_nt)                # NT
    m += sb(len(dom), off_dom)              # Domain
    m += sb(len(usr), off_usr)              # User
    m += sb(len(ws), off_ws)                # Workstation
    m += sb(0, 0)                           # SessionKey
    m += struct.pack("<I", 0x00000001)      # flags (unicode)
    m += b"\x00" * 8                        # version
    assert len(m) == base
    m += lm + NT + dom + usr + ws
    return bytes(m)


def _tcp_ip_eth(payload: bytes, sport: int, dport: int,
                src=(10, 0, 0, 1), dst=(10, 0, 0, 2)) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x18, 1024, 0, 0)
    tcp += payload
    total = 20 + len(tcp)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0,
                     bytes(src), bytes(dst))
    eth = b"\x00" * 6 + b"\x00" * 6 + struct.pack(">H", 0x0800)
    return eth + ip + tcp


SRV = (10, 0, 0, 1)   # serveur SMB
CLI = (10, 0, 0, 2)   # client qui s'authentifie


def _pcap(frames: list[bytes]) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for fr in frames:
        out += struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr
    return bytes(out)


class TestExtractNTLM(unittest.TestCase):
    def test_v2_pairing(self):
        cap = _pcap([
            _tcp_ip_eth(_ntlmssp_type2(), 445, 50000, SRV, CLI),   # défi serveur -> client
            _tcp_ip_eth(_ntlmssp_type3(), 50000, 445, CLI, SRV),   # réponse client -> serveur
        ])
        rows = pcap_tools.extract_ntlm(cap)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["type"], "NetNTLMv2")
        self.assertEqual(r["mode"], "5600")
        self.assertEqual(r["user"], USER)
        self.assertEqual(r["domain"], DOMAIN)
        self.assertTrue(r["complete"])
        self.assertEqual(r["hashcat"], EXPECTED)

    def test_in_extract_creds(self):
        cap = _pcap([
            _tcp_ip_eth(_ntlmssp_type2(), 445, 50000, SRV, CLI),
            _tcp_ip_eth(_ntlmssp_type3(), 50000, 445, CLI, SRV),
        ])
        res = pcap_tools.extract_creds(cap)
        self.assertEqual(len(res["hashes"]), 1)
        self.assertIn("NTLM", res["verdict"])

    def test_no_ntlm(self):
        cap = _pcap([_tcp_ip_eth(b"GET / HTTP/1.1\r\n\r\n", 50000, 80)])
        self.assertEqual(pcap_tools.extract_ntlm(cap), [])


if __name__ == "__main__":
    unittest.main()
