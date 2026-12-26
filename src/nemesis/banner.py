"""The logo shown when Nemesis starts in a terminal.

The art is the README logo sampled into braille characters. Each row is a pair of
strings of equal length: the glyphs, and a mask where "r" paints a glyph red.
Other glyphs keep the terminal's own foreground colour, so the logo stays
readable on light and dark themes.
"""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from . import __version__

RED = "#E5141A"
TAGLINE = "authorized red team agent"

LOCKUP = (
    (
        "            ⢀⡇                                                                ",
        "                                                                              ",
    ),
    (
        "      ⠠⣄  ⢀⣠⣼⣇⣙⣠⡄                                                             ",
        "              rrr                                                             ",
    ),
    (
        "       ⢈⣷⡾⠟⠋⢹⡇⠉⠙⠻⢿⣦⡴⠁                                                         ",
        "       rr     rrrrr                                                           ",
    ),
    (
        "      ⣠⣿⠋⠙⠂ ⢸⡇   ⢠⠿⣷⡀             ⠘⣄                                   ⣀⠄     ",
        "      rr          r                                                    rr     ",
    ),
    (
        " ⢀⣀⣀⣀⣆⣿⣃⣀⣀⣀⣠⣾⢿⣄⣀⣀⣀⣀⣹⣧⣀⣀⣀⡀         ⢀⣿⣧⣀   ⡇⠠⣀⣀⣀⣀⠐⡄   ⣆ ⢀⣀⣀⣀⡀ ⣀⣤⣖  ⣰⡄ ⣠⣴⣞⠁      ",
        "      r                           r                 r         r      rrr      ",
    ),
    (
        "   ⠉⠉⠉⣿⡍⠉⠉⠉⠙⢻⣾⠛⠉⠉⠉⠉⣽⡟⠁       ⠈⠉⠉⠉⠉⠛⣿⡏⠙⢷⣄⢰⡇⠠⣿⠤⠤⠄ ⡟⢦⢀⡞⣿ ⢼⡧⠤⠤ ⠘⠿⢦⣄⣀ ⢸⡇⠘⠿⣦⣤⣄⡉⠁    ",
        "      r                       rrrrr                                           ",
    ),
    (
        "      ⣼⣷⣴⠁  ⢸⡏  ⠈⢲⣾⣟               ⢸⠄ ⠈⠙⢿⣇⠠⠿⠤⠤⠦⠰⡇⠈⡟ ⡿ ⠼⠧⠤⠦⠤⠂ ⣠⣬⡿⠃⢸⡧  ⢀⣬⡿⠟⠒    ",
        "      rr                               rr                    rr      rrr      ",
    ),
    (
        "      ⢀⣿⢿⣶⣄⣀⢸⣇⣀⣠⣶⡟⠋⠙⠢              ⢸     ⠙⢆     ⠁   ⠇      ⠐⠋    ⠘⠃⡠⠞⠉        ",
        "        rrr   rrrrr                      rr                rr      rrr        ",
    ),
    (
        "     ⢀⠞⠁ ⠈⠙⠉⠫⡿⠋⠉⠘⢷                 ⠈                                          ",
        "         rrrr rrr                                                             ",
    ),
    (
        "            ⠐⡗   ⠈⠂                                                           ",
        "                                                                              ",
    ),
    (
        "             ⡏                                                                ",
        "                                                                              ",
    ),
    (
        "             ⠃                                                                ",
        "                                                                              ",
    ),
)

MARK = (
    (
        "            ⢀⡇            ",
        "                          ",
    ),
    (
        "      ⠠⣄  ⢀⣠⣼⣇⣙⣠⡄         ",
        "              rrr         ",
    ),
    (
        "       ⢈⣷⡾⠟⠋⢹⡇⠉⠙⠻⢿⣦⡴⠁     ",
        "       rr     rrrrr       ",
    ),
    (
        "      ⣠⣿⠋⠙⠂ ⢸⡇   ⢠⠿⣷⡀     ",
        "      rr          r       ",
    ),
    (
        " ⢀⣀⣀⣀⣆⣿⣃⣀⣀⣀⣠⣾⢿⣄⣀⣀⣀⣀⣹⣧⣀⣀⣀⡀ ",
        "      r                   ",
    ),
    (
        "   ⠉⠉⠉⣿⡍⠉⠉⠉⠙⢻⣾⠛⠉⠉⠉⠉⣽⡟⠁    ",
        "      r                   ",
    ),
    (
        "      ⣼⣷⣴⠁  ⢸⡏  ⠈⢲⣾⣟      ",
        "      rr                  ",
    ),
    (
        "      ⢀⣿⢿⣶⣄⣀⢸⣇⣀⣠⣶⡟⠋⠙⠢     ",
        "        rrr   rrrrr       ",
    ),
    (
        "     ⢀⠞⠁ ⠈⠙⠉⠫⡿⠋⠉⠘⢷        ",
        "         rrrr rrr         ",
    ),
    (
        "            ⠐⡗   ⠈⠂       ",
        "                          ",
    ),
    (
        "             ⡏            ",
        "                          ",
    ),
    (
        "             ⠃            ",
        "                          ",
    ),
)

def _art(rows: tuple[tuple[str, str], ...]) -> Text:
    text = Text()
    for glyphs, mask in rows:
        for glyph, colour in zip(glyphs, mask, strict=True):
            text.append(glyph, style=RED if colour == "r" else "bold")
        text.append("\n")
    return text


def _width(rows: tuple[tuple[str, str], ...]) -> int:
    return max(len(glyphs) for glyphs, _ in rows)


def render(width: int, *, braille: bool = True) -> Text:
    """Return the largest logo that fits in ``width`` columns."""
    name = Text("N E M E S I S", style=f"bold {RED}")
    if braille and width >= _width(LOCKUP):
        out, column = _art(LOCKUP), _width(LOCKUP)
    elif braille and width >= _width(MARK):
        out, column = _art(MARK), _width(MARK)
        out.append(" " * ((column - len(name.plain)) // 2))
        out.append_text(name)
        out.append("\n")
    else:
        out, column = name, len(name.plain)
        out.append("\n")
    line = f"{TAGLINE} · v{__version__}"
    out.append(line.rjust(column), style="dim")
    return out


def show(console: Console) -> None:
    """Print the logo, but only to a person: never into pipes, files or CI logs."""
    if not console.is_terminal:
        return
    braille = console.encoding.lower().startswith("utf")
    console.print(render(console.width, braille=braille))
