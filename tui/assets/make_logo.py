"""Turn docs/assets/logo-dark.png into the braille logos the TUI shows.

    pip install pillow
    python tui/assets/make_logo.py

Each output file holds the braille art, a ``---`` line, and a map of the same shape
that marks every character as red (r) or the terminal's own text color (t).
"""

from pathlib import Path

from PIL import Image

ASSETS = Path(__file__).parent
SOURCE = ASSETS.parents[1] / "docs" / "assets" / "logo-dark.png"
SIZES = {100: 0.30, 76: 0.25}  # width in characters -> opacity that counts as ink
DOTS = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))


def render(image: Image.Image, width: int, threshold: float) -> str:
    dots_w = width * 2
    dots_h = -(-round(image.height * dots_w / image.width) // 4) * 4
    pixels = image.resize((dots_w, dots_h), Image.Resampling.BOX).load()
    art, colors = [], []
    for y in range(0, dots_h, 4):
        art_line = color_line = ""
        for x in range(0, dots_w, 2):
            code = red = ink = 0
            for dy, row in enumerate(DOTS):
                for dx, dot in enumerate(row):
                    r, g, _, alpha = pixels[x + dx, y + dy]
                    if alpha >= threshold * 255:
                        code |= dot
                        ink += 1
                        red += r - g > 90
            art_line += chr(0x2800 + code) if code else " "
            color_line += " " if not code else "r" if red * 2 >= ink else "t"
        art.append(art_line.rstrip())
        colors.append(color_line.rstrip())
    while not art[-1]:
        art.pop()
        colors.pop()
    return "\n".join([*art, "---", *colors]) + "\n"


def main() -> None:
    logo = Image.open(SOURCE).convert("RGBA")
    logo = logo.crop(logo.getchannel("A").point(lambda a: 255 if a > 60 else 0).getbbox())
    for width, threshold in SIZES.items():
        path = ASSETS / f"logo-{width}.txt"
        path.write_text(render(logo, width, threshold), encoding="utf-8")


if __name__ == "__main__":
    main()
