#!/usr/bin/env python3
"""Bannière CTF : catégorie en grosses lettres ASCII + nom du CTF.

Usage : ctf_banner.py <categorie> [nom_du_ctf]
Si figlet/toilet est installé, on l'utilise (plus joli) ; sinon police intégrée.
"""
import sys, shutil, subprocess

ACCENT = "\033[38;2;255;31;75m"   # ff1f4b, l'accent du thème
DIM    = "\033[38;2;120;130;145m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

# Police ASCII intégrée : 5 lignes, style traits | _ / \ .
FONT = {
    "A": [" __ ", "|  |", "|--|", "|  |", "|  |"],
    "B": ["___ ", "|_ \\", "|  |", "|  |", "|__/"],
    "C": [" ___", "/   ", "|   ", "\\   ", " \\__"],
    "D": ["___ ", "|  \\", "|  |", "|  |", "|__/"],
    "E": ["___", "|__", "|  ", "|  ", "|__"],
    "F": ["___", "|__", "|  ", "|  ", "|  "],
    "G": [" ___", "/   ", "|  _", "|  |", "\\__|"],
    "H": ["|  |", "|  |", "|--|", "|  |", "|  |"],
    "I": ["___", " | ", " | ", " | ", "___"],
    "J": ["___", "  |", "  |", "| |", "\\_/"],
    "K": ["|  /", "| / ", "|<  ", "| \\ ", "|  \\"],
    "L": ["|  ", "|  ", "|  ", "|  ", "|__"],
    "M": ["|\\ /|", "| V |", "|   |", "|   |", "|   |"],
    "N": ["|\\ |", "| \\|", "|  |", "|  |", "|  |"],
    "O": [" __ ", "/  \\", "|  |", "\\  /", " \\/ "],
    "P": ["___ ", "|  |", "|__|", "|   ", "|   "],
    "Q": [" __ ", "/  \\", "|  |", "\\ \\|", " \\_\\"],
    "R": ["___ ", "|  |", "|_/ ", "| \\ ", "|  \\"],
    "S": [" __", "/__", "\\__", "  /", "__/"],
    "T": ["___", " | ", " | ", " | ", " | "],
    "U": ["|  |", "|  |", "|  |", "|  |", "\\__/"],
    "V": ["\\   /", " \\ / ", "  V  ", "     ", "     "],
    "W": ["|   |", "|   |", "| | |", "| | |", "\\_V_/"],
    "X": ["\\ /", " X ", "/ \\", "   ", "   "],
    "Y": ["\\ /", " Y ", " | ", " | ", " | "],
    "Z": ["___", "  /", " / ", "/  ", "___"],
    "0": [" __ ", "/  \\", "| /|", "|/ |", "\\__/"],
    "1": [" /|", "/ |", "  |", "  |", "  |"],
    "2": ["__ ", "  )", " / ", "/  ", "|__"],
    "3": ["__ ", "  )", " _)", "  )", "__/"],
    "4": ["|  |", "|  |", "|__|", "   |", "   |"],
    "5": ["___", "|_ ", "  )", "  )", "_/ "],
    "6": [" __", "/  ", "|_ ", "| |", "\\_/"],
    "7": ["___", "  /", " / ", "/  ", "/  "],
    "8": [" _ ", "( )", " - ", "( )", " _ "],
    "9": [" _ ", "( |", " \\|", "  |", " _/"],
    "-": ["   ", "   ", "---", "   ", "   "],
    "_": ["   ", "   ", "   ", "   ", "___"],
    ".": ["  ", "  ", "  ", "  ", ". "],
    " ": ["  ", "  ", "  ", "  ", "  "],
}
H = 5


def render(text):
    text = text.upper()
    rows = [""] * H
    for ch in text:
        g = FONT.get(ch, FONT[" "])
        w = max(len(l) for l in g)
        for i in range(H):
            cell = g[i] if i < len(g) else ""
            rows[i] += cell.ljust(w) + "  "
    return rows


def try_figlet(text):
    for tool, args in (("toilet", ["-f", "pagga"]), ("figlet", ["-f", "standard"])):
        if shutil.which(tool):
            try:
                out = subprocess.run([tool, *args, text], capture_output=True,
                                     text=True, check=True).stdout.rstrip("\n")
                if out.strip():
                    return out.splitlines()
            except Exception:
                pass
    return None


def main():
    if len(sys.argv) < 2:
        return
    cat = sys.argv[1]
    name = sys.argv[2] if len(sys.argv) > 2 else ""

    lines = try_figlet(cat) or render(cat)
    width = max((len(l) for l in lines), default=0)
    width = max(width, len(name) + 8, 30)
    bar = "─" * width

    print()
    print(ACCENT + "╭" + bar + "╮" + RESET)
    for l in lines:
        print(ACCENT + "│" + RESET + BOLD + ACCENT + l.ljust(width) + RESET + ACCENT + "│" + RESET)
    print(ACCENT + "╰" + bar + "╯" + RESET)
    if name:
        tag = f"▸ {name}"
        print("  " + DIM + tag + RESET)
    print()


if __name__ == "__main__":
    main()
