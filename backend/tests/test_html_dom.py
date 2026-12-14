"""Tests du mini-DOM (app/html_dom.py), surtout la recherche de lien utilisée
par le bloc « Suivre un lien » du board web.

Lancer :  cd backend && python -m unittest tests.test_html_dom
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # pour importer `app`

from app.html_dom import Dom  # noqa: E402

HTML = """
<html><body>
  <a href="/accueil">Accueil</a>
  <nav><a href="page2.html">Étape suivante</a></nav>
  <a href="https://ex.test/flag">Voir le FLAG ici</a>
  <a>sans href</a>
  <p>du texte</p>
</body></html>
"""


class LinksTest(unittest.TestCase):
    def setUp(self):
        self.dom = Dom(HTML)

    def test_links_only_with_href(self):
        hrefs = [a.attrs.get("href") for a in self.dom.links()]
        self.assertEqual(hrefs, ["/accueil", "page2.html", "https://ex.test/flag"])

    def test_find_by_text(self):
        a = self.dom.find_link(contains="suivante")
        self.assertEqual(a.attrs["href"], "page2.html")

    def test_find_by_href_fragment(self):
        a = self.dom.find_link(contains="flag")
        self.assertEqual(a.attrs["href"], "https://ex.test/flag")

    def test_case_insensitive(self):
        self.assertIsNotNone(self.dom.find_link(contains="ACCUEIL"))

    def test_no_match_returns_none(self):
        self.assertIsNone(self.dom.find_link(contains="inexistant"))

    def test_empty_needle_returns_first(self):
        self.assertEqual(self.dom.find_link().attrs["href"], "/accueil")

    def test_by_selector(self):
        a = self.dom.find_link(sel={"tag": "a", "nth": 2})
        self.assertEqual(a.attrs["href"], "https://ex.test/flag")

    def test_no_links(self):
        self.assertIsNone(Dom("<p>rien</p>").find_link(contains="x"))


if __name__ == "__main__":
    unittest.main()
