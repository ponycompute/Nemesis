"""Make the logos the TUI shows: the emblem in braille and the name in block letters.

The emblem is a redrawing of the one in docs/assets/logo-dark.png, whose brush texture
turns to noise at this size.

    pip install pillow
    python tui/assets/make_logo.py

Each output file holds the art, a ``---`` line, and a map of the same shape that marks
every character as red (r) or the terminal's own text color (t).
"""

import math
from pathlib import Path

from PIL import Image, ImageDraw

ASSETS = Path(__file__).parent
EMBLEM_WIDTH = 28  # characters
GAP = 3  # columns between the emblem and the name
DOTS = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))
SHADOW = "░"

LETTERS = {
    "N": """
####   ###
#####  ###
###### ###
### ######
###  #####
###   ####
###    ###
""",
    "E": """
########
###
###
#######
###
###
########
""",
    "M": """
####   ####
##### #####
###########
### ### ###
###  #  ###
###     ###
###     ###
""",
    "S": """
 #######
###   ##
###
 #######
     ###
##   ###
#######
""",
    "I": """
#####
 ###
 ###
 ###
 ###
 ###
#####
""",
}

Cells = list[list[tuple[str, str]]]  # rows of (character, color)
BLANK = (" ", " ")


def name(text: str) -> Cells:
    """The name with a shadow one row down and one column to the left."""
    rows = [" "] * 7
    for letter in text:
        glyph = LETTERS[letter].strip("\n").split("\n")
        width = max(map(len, glyph))
        rows = [row + line.ljust(width) + "  " for row, line in zip(rows, glyph, strict=True)]
    width = len(rows[0])
    solid = {(x, y) for y, row in enumerate(rows) for x, c in enumerate(row) if c == "#"}

    def cell(x: int, y: int) -> tuple[str, str]:
        if (x, y) in solid:
            return ("█", "t")
        return (SHADOW, "r") if (x + 1, y - 1) in solid else BLANK

    return [[cell(x, y) for x in range(-1, width - 2)] for y in range(len(rows) + 1)]


def draw_emblem() -> tuple[Image.Image, Image.Image]:
    """The emblem and its red parts, as two masks: a compass star over a broken ring."""
    size, center = 480, 240
    ink, red = Image.new("L", (size, size)), Image.new("L", (size, size))
    draw, draw_red = ImageDraw.Draw(ink), ImageDraw.Draw(red)

    def spike(angle: float, start: int, end: int, half: int, fill: int = 255) -> None:
        """A blade that tapers from ``start`` to a point at ``end``, from the center."""
        x, y = math.cos(math.radians(angle)), math.sin(math.radians(angle))
        base = (center + x * start, center + y * start)
        draw.polygon(
            [
                (base[0] - y * half, base[1] + x * half),
                (center + x * end, center + y * end),
                (base[0] + y * half, base[1] - x * half),
            ],
            fill=fill,
        )

    ring = (center - 142, center - 142, center + 142, center + 142)
    draw.ellipse(ring, outline=255, width=30)
    for start, end in ((285, 325), (190, 220), (100, 165), (40, 80)):
        draw_red.arc(ring, start, end, fill=255, width=30)
    for angle in (45, 135, 225, 315):
        spike(angle, 112, 205, 16)
    for angle in (0, 90, 180, 270):
        spike(angle, 0, 300, 46, fill=0)  # keeps the ring clear of the star
    for angle in (0, 90, 180, 270):
        spike(angle, 0, 240, 28)
    return ink, red


def emblem() -> Cells:
    dots_w = EMBLEM_WIDTH * 2
    ink, red = (m.resize((dots_w, dots_w), Image.Resampling.BOX).load() for m in draw_emblem())
    rows = []
    for y in range(0, dots_w, 4):
        row = []
        for x in range(0, dots_w, 2):
            on = [
                (dot, red[x + dx, y + dy] > 127)
                for dy, line in enumerate(DOTS)
                for dx, dot in enumerate(line)
                if ink[x + dx, y + dy] > 110
            ]
            is_red = sum(r for _, r in on) * 2 >= len(on)
            code = 0x2800 + sum(d for d, _ in on)
            row.append((chr(code), "r" if is_red else "t") if on else BLANK)
        rows.append(row)
    return rows


def beside(left: Cells, right: Cells) -> Cells:
    """Put two pieces side by side, the shorter one centered vertically."""
    height = max(len(left), len(right))

    def pad(cells: Cells) -> Cells:
        above = (height - len(cells)) // 2
        empty = [[BLANK] * len(cells[0])]
        return empty * above + cells + empty * (height - len(cells) - above)

    rows = zip(pad(left), pad(right), strict=True)
    return [a + [BLANK] * GAP + b for a, b in rows]


def save(filename: str, cells: Cells) -> None:
    parts = ["\n".join("".join(c[i] for c in row).rstrip() for row in cells) for i in (0, 1)]
    (ASSETS / filename).write_text("\n---\n".join(parts) + "\n", encoding="utf-8")
    print(filename, len(cells[0]), "x", len(cells))


def main() -> None:
    word = name("NEMESIS")
    save("logo-full.txt", beside(emblem(), word))
    save("logo-name.txt", word)


if __name__ == "__main__":
    main()
