"""Test du bloc « Suivre un lien » du board web (app/routers/webprog.py).

Le moteur /flow charge une page, et un bloc `link` navigue vers un <a> avant
que les blocs suivants ne lisent la page d'arrivée. Ce test simule le réseau.
Ignoré si FastAPI/httpx ne sont pas installés (ils le sont chez l'utilisateur).

Lancer :  cd backend && python -m unittest tests.test_webprog_link
"""
import asyncio
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from app.routers import webprog
    HAVE = True
except Exception:  # noqa: BLE001  (fastapi/httpx absents)
    HAVE = False


@unittest.skipUnless(HAVE, "fastapi/httpx absents")
class LinkNodeTest(unittest.TestCase):
    def _run(self, nodes, links):
        PAGES = {
            "http://srv/start": '<a href="/next">aller à l\'étape 2</a>',
            "http://srv/next": '<div id="flag">S3CR3T</div>',
        }
        s = {"html": PAGES["http://srv/start"], "url": "http://srv/start", "client": None}

        class _Resp:
            status_code = 200
            @property
            def text(self):
                return self._t
            def __init__(self, t):
                self._t = t

        async def fake_fetch(sess, url, method="GET", data=None):
            sess["html"] = PAGES[url]
            sess["url"] = url
            return _Resp(PAGES[url])

        orig = webprog._fetch_page
        webprog._fetch_page = fake_fetch
        try:
            import re
            req = webprog.FlowReq(sid="t", nodes=nodes, links=links, submit=False)
            return asyncio.run(webprog._flow_round(s, req, re.compile(webprog.DEFAULT_STOP), False))
        finally:
            webprog._fetch_page = orig

    def test_follow_then_read(self):
        nodes = [
            {"id": "L", "type": "link", "match": "étape 2"},
            {"id": "R", "type": "read", "name": "v", "kind": "text", "sel": {"tag": "div", "nth": 0}},
            {"id": "O", "type": "result"},
        ]
        links = [{"from": "L", "to": "R"}, {"from": "R", "to": "O"}]
        res = self._run(nodes, links)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["nodes"]["L"]["value"], "http://srv/next")
        self.assertEqual(res["nodes"]["R"]["value"], "S3CR3T")

    def test_missing_link(self):
        nodes = [{"id": "L", "type": "link", "match": "inexistant"}]
        res = self._run(nodes, [])
        self.assertFalse(res["ok"])
        self.assertIn("introuvable", res["nodes"]["L"]["error"])


if __name__ == "__main__":
    unittest.main()
