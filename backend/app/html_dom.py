"""Mini-DOM HTML (bibliothèque standard seulement) pour l'onglet Prog > Page web :
retrouver un élément désigné à la souris dans l'aperçu (par id, name, ou
« n-ième <tag> de la page »), lire son texte, remonter à son formulaire et
en reconstituer les champs comme le ferait un navigateur."""
from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urljoin

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
        "param", "source", "track", "wbr"}
# fermés implicitement par un frère de même nature (HTML « relâché »)
AUTO_CLOSE = {"p": {"p", "div", "form", "table", "ul", "ol", "h1", "h2", "h3"}, "li": {"li"},
              "option": {"option", "optgroup"}, "tr": {"tr"}, "td": {"td", "th", "tr"},
              "th": {"td", "th", "tr"}, "dt": {"dt", "dd"}, "dd": {"dt", "dd"}}
SKIP_TEXT = {"script", "style", "template", "noscript"}


class Node:
    __slots__ = ("tag", "attrs", "children", "parent", "index")

    def __init__(self, tag: str, attrs: dict, parent: "Node | None"):
        self.tag, self.attrs, self.children, self.parent = tag, attrs, [], parent
        self.index = 0           # rang parmi les éléments de même tag, ordre du document

    def text(self) -> str:
        out: list[str] = []

        def walk(n: Node):
            for c in n.children:
                if isinstance(c, str):
                    out.append(c)
                elif c.tag not in SKIP_TEXT:
                    walk(c)
                    if c.tag in ("br", "p", "div", "li", "tr"):
                        out.append("\n")
        walk(self)
        return " ".join("".join(out).split()) if self.tag != "pre" else "".join(out)

    def descendants(self):
        for c in self.children:
            if isinstance(c, Node):
                yield c
                yield from c.descendants()

    def ancestor(self, tag: str) -> "Node | None":
        p = self.parent
        while p is not None and p.tag != tag:
            p = p.parent
        return p


class _Builder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#document", {}, None)
        self.stack = [self.root]
        self.counts: dict[str, int] = {}
        self.all: list[Node] = []

    def handle_starttag(self, tag, attrs):
        closers = AUTO_CLOSE
        for i in range(len(self.stack) - 1, max(0, len(self.stack) - 4), -1):
            t = self.stack[i].tag
            if t in closers and tag in closers[t]:
                del self.stack[i:]
                break
        node = Node(tag, {k: (v if v is not None else "") for k, v in attrs}, self.stack[-1])
        node.index = self.counts.get(tag, 0)
        self.counts[tag] = node.index + 1
        self.stack[-1].children.append(node)
        self.all.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID and self.stack[-1].tag == tag:
            self.stack.pop()

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].children.append(data)


class Dom:
    def __init__(self, html: str):
        b = _Builder()
        try:
            b.feed(html or "")
            b.close()
        except Exception:  # noqa: BLE001  (HTML très cassé : on garde ce qui a été lu)
            pass
        self.root, self.all = b.root, b.all

    def find(self, sel: dict) -> Node | None:
        """sel = {tag, nth, id, name} (nth = rang parmi les <tag> du document)."""
        sel = sel or {}
        tag = (sel.get("tag") or "").lower()
        if sel.get("id"):
            for n in self.all:
                if n.attrs.get("id") == sel["id"] and (not tag or n.tag == tag):
                    return n
        if sel.get("name") and tag in ("input", "textarea", "select", "button"):
            same = [n for n in self.all if n.tag == tag and n.attrs.get("name") == sel["name"]]
            if same:
                k = int(sel.get("name_nth") or 0)
                return same[min(k, len(same) - 1)]
        if tag:
            same = [n for n in self.all if n.tag == tag]
            nth = int(sel.get("nth") or 0)
            if 0 <= nth < len(same):
                return same[nth]
            if tag in ("body", "html"):         # balise absente du source : le navigateur l'a ajoutée
                return self.root
        return None

    def text(self) -> str:
        return self.root.text()

    def links(self) -> list[Node]:
        """Tous les <a href=…> du document, dans l'ordre de lecture."""
        return [n for n in self.all if n.tag == "a" and n.attrs.get("href")]

    def find_link(self, contains: str | None = None, sel: dict | None = None) -> Node | None:
        """Un lien <a> : par sélecteur (comme find), sinon le premier dont le
        texte OU le href contient `contains` (insensible à la casse). Sans
        critère, renvoie le premier lien de la page. Sert à « suivre un lien »
        quand la question nomme le texte du lien à cliquer."""
        if sel:
            n = self.find({**sel, "tag": sel.get("tag") or "a"})
            if n is not None and n.tag == "a":
                return n
        links = self.links()
        if not links:
            return None
        needle = (contains or "").strip().lower()
        if not needle:
            return links[0]
        for n in links:
            if needle in n.text().lower() or needle in n.attrs.get("href", "").lower():
                return n
        return None


def form_fields(form: Node | None) -> list[list[str]]:
    """Champs envoyés par défaut par un formulaire (comme un navigateur, sans
    les boutons : seul celui cliqué est ajouté)."""
    out: list[list[str]] = []
    if form is None:
        return out
    for n in form.descendants():
        name = n.attrs.get("name")
        if not name or "disabled" in n.attrs:
            continue
        if n.tag == "input":
            t = (n.attrs.get("type") or "text").lower()
            if t in ("submit", "button", "image", "reset", "file"):
                continue
            if t in ("checkbox", "radio") and "checked" not in n.attrs:
                continue
            out.append([name, n.attrs.get("value", "on" if t in ("checkbox", "radio") else "")])
        elif n.tag == "textarea":
            out.append([name, n.text()])
        elif n.tag == "select":
            opts = [o for o in n.descendants() if o.tag == "option"]
            pick = next((o for o in opts if "selected" in o.attrs), opts[0] if opts else None)
            if pick is not None:
                out.append([name, pick.attrs.get("value", pick.text())])
    return out


def form_target(form: Node | None, page_url: str) -> tuple[str, str]:
    """(méthode, URL d'envoi) du formulaire."""
    if form is None:
        return "POST", page_url
    method = (form.attrs.get("method") or "GET").upper()
    action = form.attrs.get("action") or ""
    return ("POST" if method == "POST" else "GET"), urljoin(page_url, action) if action else page_url
