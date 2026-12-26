"""Turn logo.png into the block-character logos the TUI shows.

    pip install pillow
    python tui/assets/make_logo.py

Each output file holds the art, a ``---`` line, and a map of the same shape that gives
every character its color: the terminal's text color (t), red (r), or text color on
red (m).
"""

from pathlib import Path

from PIL import Image, ImageChops

ASSETS = Path(__file__).parent
EMBLEM_END = 560  # where the emblem ends and the name begins in logo.png
LOGOS = {  # file name -> (left edge of the part to use, width in characters)
    "logo-large.txt": (0, 156),
    "logo-medium.txt": (0, 116),
    "logo-name.txt": (EMBLEM_END, 76),
}
INK = 0.4  # share of a quarter cell that must be covered to fill it
# Indexed by which quarters are filled: 1 top left, 2 top right, 4 and 8 below them.
QUARTERS = " ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█"


def render(image: Image.Image, width: int) -> str:
    red, green, _ = image.split()
    ink = red.point(lambda v: 255 if v > 90 else 0)
    pale = green.point(lambda v: 255 if v > 90 else 0)
    box = ink.getbbox()
    # A character is twice as tall as it is wide, so its quarters are too.
    w = width * 2
    h = -(-round((box[3] - box[1]) * width / (box[2] - box[0])) // 2) * 2
    covered, pale = (
        channel.crop(box).resize((w, h), Image.Resampling.BOX).load()
        for channel in (ink, ImageChops.darker(ink, pale))
    )
    art, colors = [], []
    for y in range(0, h, 2):
        art_line = color_line = ""
        for x in range(0, w, 2):
            filled = light = 0
            for bit, (dx, dy) in enumerate(((0, 0), (1, 0), (0, 1), (1, 1))):
                amount = covered[x + dx, y + dy]
                if amount >= INK * 255:
                    filled |= 1 << bit
                    light |= (pale[x + dx, y + dy] * 2 >= amount) << bit
            if filled == 15 and light not in (0, 15):
                art_line += QUARTERS[light]
                color_line += "m"
            else:
                art_line += QUARTERS[filled]
                is_pale = light.bit_count() * 2 >= filled.bit_count()
                color_line += " " if not filled else "t" if is_pale else "r"
        art.append(art_line)
        colors.append(color_line)
    return "\n".join([*art, "---", *colors]) + "\n"


def main() -> None:
    logo = Image.open(ASSETS / "logo.png").convert("RGB")
    for name, (left, width) in LOGOS.items():
        text = render(logo.crop((left, 0, *logo.size)), width)
        (ASSETS / name).write_text(text, encoding="utf-8")
        print(name, width, "x", text.count("\n") // 2)


if __name__ == "__main__":
    main()
