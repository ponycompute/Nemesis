"""The logo shown when Nemesis starts in a terminal.

The mark is the README logo sampled into braille characters. Each of its rows is
a pair of strings of equal length: the glyphs, and a mask where "r" paints a
glyph red. The wordmark is a bitmap, drawn two pixels per cell with half blocks.
White parts keep the terminal's own foreground colour, so the logo stays readable
on light and dark themes.
"""

from __future__ import annotations

from rich.console import Console
from rich.style import Style
from rich.text import Text

from . import __version__

RED = "#E5141A"
SHADOW = "#7A0C10"
TAGLINE = "authorized red team agent"

BIG_MARK = (
    (
        "                   ⣶                  ",
        "                                      ",
    ),
    (
        "                   ⣿                  ",
        "                                      ",
    ),
    (
        "                  ⢸⣿                  ",
        "                                      ",
    ),
    (
        "         ⠲⣤⡀    ⢀⣤⣸⣿⠈⠛⢧⣤⡀             ",
        "                      rrr             ",
    ),
    (
        "          ⠈⢿⣧⣤⣶⣿⡿⠿⢿⣿⠛⠛⢿⣿⣷⣶⣶ ⢀⡴⠂       ",
        "                    rrrrrrr           ",
    ),
    (
        "          ⢀⣼⣿⣿⣏⠁  ⢼⣿    ⠉⠻⣿⣿⣿⠁        ",
        "          rr            rrrr          ",
    ),
    (
        "         ⣠⣿⣿⠋ ⠙⠦  ⣸⣿⡅    ⢀⡾⢿⣿⣦        ",
        "         rr                r          ",
    ),
    (
        "       ⢀⣘⣿⣿⠃      ⣿⣿⣇⡀   ⠈⠁ ⣿⣿⣅       ",
        "        rrr                           ",
    ),
    (
        "  ⠤⠤⠴⠶⠶⠾⣷⣿⠿⠶⢶⣶⣶⣶⣾⣿⣿⣛⣿⣷⣶⣶⡦⠤⠤⠤⠬⢭⣭⠴⠶⠤⠤⠤  ",
        "         r                            ",
    ),
    (
        "        ⠐⣿⣿      ⠉⣿⣿⣿⠉     ⢀⣿⣿⠏       ",
        "        rrr                           ",
    ),
    (
        "        ⢀⣿⣿⣷⣠⡾⠁   ⢿⣿⡏   ⠙⢦⣴⣿⣿⡯        ",
        "        rrrr                          ",
    ),
    (
        "        ⠘⠛⣿⣿⣿⣇    ⢸⣿⠧   ⢀⣴⣿⣿⣿⣆        ",
        "        rrrr            rrr           ",
    ),
    (
        "          ⣿⣿⠿⢿⣿⣦⣄⣀⢸⣿⣄⣠⣴⣾⣿⡟⠉  ⠙⠳⠄      ",
        "            rrrr    rrrrrrr           ",
    ),
    (
        "        ⢀⣾⠏⠁  ⠉⠉⠙⠛⢻⣿⣿⠟⠋⠁⠹⣿⡄           ",
        "              rrrr  rrrr rr           ",
    ),
    (
        "        ⠚⠁        ⢸⣿⡉    ⠙⣷           ",
        "                                      ",
    ),
    (
        "                  ⢸⣿⣀     ⠘⠃          ",
        "                                      ",
    ),
    (
        "                   ⣿⠉                 ",
        "                                      ",
    ),
    (
        "                   ⣿                  ",
        "                                      ",
    ),
    (
        "                   ⣿                  ",
        "                                      ",
    ),
    (
        "                   ⠉                  ",
        "                                      ",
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

WORDMARK = (
    "..............................................................................",
    "..#..........#.........#..#............#.........#.........#...##..........#.#",
    "..##........##........##..##..........##........##........##...##.........###.",
    "..#####....###..########..#####....#####..########...#######..####...#######..",
    "..#####....###..########..######..######..########..########..####..########..",
    "..######...###..########..######..######..########..########..###...########..",
    "..######...###..###.......###.##..##.###..###.......###.......###...###.......",
    "..#######..###..###.......###.######.###..###.......###.......###...###.......",
    "..###.###..###..###.......###.######.###..###.......###.......###...###.......",
    "..###.####.###..######....###..####..###..######....#######...###...#######...",
    "#####..#######..#######...###..####..###..#######...########..###...########..",
    "..###..#######..######....###...##...###..######.....#######..###....#######..",
    "..###...######..###.......###...##...###..###............###..###........###..",
    "..###...######..###....#..###........###..###....#.......###..###........###..",
    "..###....#####..########..###........###..########..########..###...########..",
    "..###....#####..########..###........###..########..########..####..########..",
    "..###.....####..########..###........###..########..#######...####..#######...",
    "..###.................##..###........###........##..##.........##...##........",
    "..###..................#..###........###.........#..#..........##...#.........",
    "...#.......................#..........#........................#..............",
    "...#.......................#..........#.......................................",
    "...#.......................#..........#.......................................",
)


def _art(rows: tuple[tuple[str, str], ...]) -> list[Text]:
    out = []
    for glyphs, mask in rows:
        line = Text()
        for glyph, colour in zip(glyphs, mask, strict=True):
            line.append(glyph, style=RED if colour == "r" else "bold")
        out.append(line)
    return out


def _pixel(x: int, y: int) -> str | None:
    """Colour of one wordmark pixel: the letter, its drop shadow, or nothing."""

    def inked(px: int, py: int) -> bool:
        return 0 <= py < len(WORDMARK) and 0 <= px < len(WORDMARK[py]) and WORDMARK[py][px] == "#"

    if inked(x, y):
        # The lower part turns red along a rising cut, like the README logo.
        return RED if y >= 16 - x // 11 else "default"
    return SHADOW if inked(x - 1, y - 1) else None


def _cell(top: str | None, bottom: str | None) -> tuple[str, Style]:
    if top == bottom:
        return ("█", Style(color=top)) if top else (" ", Style())
    if top is None:
        return "▄", Style(color=bottom)
    if bottom is None:
        return "▀", Style(color=top)
    # A background cannot take the default foreground, so that half is the glyph.
    if bottom == "default":
        return "▄", Style(color=bottom, bgcolor=top)
    return "▀", Style(color=top, bgcolor=bottom)


def _wordmark() -> list[Text]:
    width, height = len(WORDMARK[0]) + 1, len(WORDMARK) + 1
    out = []
    for y in range(0, height, 2):
        line = Text()
        for x in range(width):
            glyph, style = _cell(_pixel(x, y), _pixel(x, y + 1))
            line.append(glyph, style=style)
        out.append(line)
    return out


def _lockup(gap: int = 3) -> list[Text]:
    mark, word = _art(BIG_MARK), _wordmark()
    top = (len(mark) - len(word)) // 2
    for i, line in enumerate(word):
        mark[top + i].append(" " * gap)
        mark[top + i].append_text(line)
    return mark


def render(width: int, *, unicode: bool = True) -> Text:
    """Return the largest logo that fits in ``width`` columns."""
    name = Text("N E M E S I S", style=f"bold {RED}")
    lines = [name]
    if unicode:
        word = len(WORDMARK[0]) + 1
        full = len(BIG_MARK[0][0]) + 3 + word
        small = len(MARK[0][0])
        if width >= full:
            lines = _lockup()
        elif width >= word:
            lines = _wordmark()
        elif width >= small:
            name.pad_left((small - len(name.plain)) // 2)
            lines = [*_art(MARK), name]
    column = max(line.cell_len for line in lines)
    tagline = f"{TAGLINE} · v{__version__}"
    lines.append(Text(tagline.rjust(column), style="dim"))
    return Text("\n").join(lines)


def show(console: Console) -> None:
    """Print the logo, but only to a person: never into pipes, files or CI logs."""
    if not console.is_terminal:
        return
    unicode = console.encoding.lower().startswith("utf")
    console.print(render(console.width, unicode=unicode))
