"""Tests du format de flag par CTF (CTF_DIR/<ctf>/.ctf.json).

Lancer :  cd backend && python -m unittest tests.test_ctf_meta
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="ctfmeta-")
os.environ["CTF_DIR"] = _TMP  # avant tout import de app.config
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # pour importer `app`

from app import challenges_core as core  # noqa: E402

core.CTF_DIR = Path(_TMP)  # au cas où config aurait déjà été importé ailleurs

try:
    from fastapi.testclient import TestClient  # noqa: E402
    HAVE_FASTAPI = True
except ImportError:
    HAVE_FASTAPI = False


class NormalizeTest(unittest.TestCase):
    def test_variants(self):
        for raw in ("RM", "RM{", "RM{}", "RM{...}", "  RM{…}  "):
            self.assertEqual(core.normalize_flag_format(raw), "RM{}", raw)
        self.assertEqual(core.normalize_flag_format("flag{}"), "flag{}")
        self.assertEqual(core.normalize_flag_format(""), "")
        self.assertEqual(core.normalize_flag_format("{}"), "{}")

    def test_invalid(self):
        for raw in ("R M{}", "a/b{}", "x" * 80):
            with self.assertRaises(ValueError):
                core.normalize_flag_format(raw)


class MetaTest(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(core.get_ctf_meta("nouveau"), {})
        core.set_ctf_meta("nouveau", flag_format="RM{}")
        self.assertEqual(core.get_ctf_meta("nouveau")["flag_format"], "RM{}")
        # le fichier de méta n'est pas pris pour une catégorie
        self.assertEqual(core.list_categories("nouveau"), [])
        core.set_ctf_meta("nouveau", flag_format=None)
        self.assertNotIn("flag_format", core.get_ctf_meta("nouveau"))

    def test_corrupt_file(self):
        d = Path(_TMP) / "abime"
        d.mkdir(exist_ok=True)
        (d / ".ctf.json").write_text("{pas du json", encoding="utf-8")
        self.assertEqual(core.get_ctf_meta("abime"), {})

    def test_traversal(self):
        # slugify neutralise les « / » : on reste toujours sous CTF_DIR
        p = core.ctf_dir("../../etc")
        self.assertIn(Path(_TMP).resolve(), p.parents)
        with self.assertRaises(ValueError):
            core.ctf_dir("..")


@unittest.skipUnless(HAVE_FASTAPI, "fastapi absent")
class EndpointTest(unittest.TestCase):
    def test_get_post(self):
        from fastapi import FastAPI
        from app.routers import challenges
        app = FastAPI()
        app.include_router(challenges.router)
        c = TestClient(app)
        self.assertEqual(c.get("/api/ctfs/rootme/flag-format").json()["flag_format"], "")
        r = c.post("/api/ctfs/rootme/flag-format", json={"flag_format": "RM{...}"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["flag_format"], "RM{}")
        self.assertEqual(c.get("/api/ctfs/rootme/flag-format").json()["flag_format"], "RM{}")
        self.assertEqual(c.post("/api/ctfs/rootme/flag-format", json={"flag_format": "a b{}"}).status_code, 400)
        # la route catégorie n'est pas masquée
        self.assertEqual(c.get("/api/ctfs/rootme/web").status_code, 200)


if __name__ == "__main__":
    unittest.main()
