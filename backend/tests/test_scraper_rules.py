"""Tests de la règle « Scraper HTML » (app/scraper_rules.py).

Lancer :  python -m unittest backend.tests.test_scraper_rules
   (ou)   cd backend && python -m unittest tests.test_scraper_rules
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # pour importer `app`

from app.scraper_rules import (  # noqa: E402
    solve, parse_question, room_from_host, apply_room, cookie_header,
    format_solution, UnhandledQuestion,
)

HTML = """
<html><head>
  <title>Ma page</title>
  <meta name="description" content="Desc ici">
</head><body>
  <h1 random="07Fmbbx1Yc"><span>x</span><b>y</b></h1>
  <p id="eJVQnsuxVH">Hello <i>w</i></p>
  <code id="s1eKoRdIuG" class="foo Ab12Cd34Ef bar">z</code>
  <a id="PEktHM7aQx"><em id="Zz12345678">k</em></a>
</body></html>
"""


class TestSolve(unittest.TestCase):
    def test_first_child_tag(self):
        self.assertEqual(solve(HTML, "What's the first child's tag of h1 with random=07Fmbbx1Yc?"), "span")

    def test_last_child_tag(self):
        self.assertEqual(solve(HTML, "What's the last child's tag of h1 with random=07Fmbbx1Yc?"), "b")

    def test_inner_html(self):
        self.assertEqual(solve(HTML, "What's the innerHTML value of the element p with id=eJVQnsuxVH?"), "Hello <i>w</i>")

    def test_tag_class_value_token10(self):
        self.assertEqual(solve(HTML, "What's the code's class value with id=s1eKoRdIuG?"), "Ab12Cd34Ef")

    def test_first_child_attr_value(self):
        self.assertEqual(solve(HTML, "What's the first child's id value of a with id=PEktHM7aQx?"), "Zz12345678")

    def test_page_description(self):
        self.assertEqual(solve(HTML, "What's the page description?"), "Desc ici")

    def test_page_title(self):
        self.assertEqual(solve(HTML, "What's the page title?"), "Ma page")

    def test_unhandled_raises(self):
        with self.assertRaises(UnhandledQuestion):
            solve(HTML, "What's the meaning of life?")

    def test_missing_element_raises(self):
        with self.assertRaises(UnhandledQuestion):
            solve(HTML, "What's the innerHTML value of the element p with id=nope?")


class TestHelpers(unittest.TestCase):
    def test_parse_question_multichunk(self):
        buf = ('Question n°1:\n'
               '{"url": "http://ctfXX.root-me.org:8000/p1", "cookie": {"random": "123"}, "question": "What\'s the page title?"}\n')
        pq = parse_question(buf)
        self.assertIsNotNone(pq)
        self.assertTrue(pq["url"].endswith("/p1"))
        self.assertEqual(pq["cookie"]["random"], "123")

    def test_parse_question_takes_last(self):
        buf = ('{"url": "http://a/1", "question": "q1"}\n'
               'Question n°2:\n{"url": "http://a/2", "question": "q2"}\n')
        self.assertEqual(parse_question(buf)["url"], "http://a/2")

    def test_parse_question_incomplete(self):
        self.assertIsNone(parse_question('Question n°1:\n{"url": "http://a/1"'))

    def test_room_from_host(self):
        self.assertEqual(room_from_host("ctf10.root-me.org"), "10")
        self.assertEqual(room_from_host("ctf07.root-me.org"), "7")
        self.assertEqual(room_from_host("example.com"), "")

    def test_apply_room(self):
        self.assertEqual(apply_room("http://ctfXX.root-me.org:8000/p", "10"),
                         "http://ctf10.root-me.org:8000/p")

    def test_cookie_header(self):
        self.assertEqual(cookie_header({"random": "123456"}), "random=123456")

    def test_format_solution_escapes(self):
        self.assertEqual(format_solution('{"solution": "%s"}', 'a"b'), '{"solution": "a\\"b"}')


if __name__ == "__main__":
    unittest.main()
