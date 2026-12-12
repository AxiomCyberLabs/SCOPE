from pathlib import Path
import os

from PIL import Image, ImageDraw, ImageFont

BRAND = Path(__file__).resolve().parent
FONTS = Path(os.environ["WINDIR"]) / "Fonts"
INK, PAPER, MUTED, ACCENT = "#091923", "#F5FAFC", "#AEC0CB", "#39D7ED"


def make(filename, size, inset, title, mark, compact=False):
    width, height = size
    canvas = Image.new("RGB", (width * 2, height * 2), INK)
    draw = ImageDraw.Draw(canvas)

    def label(x, y, value, points, color, weight="segoeui.ttf"):
        font = ImageFont.truetype(str(FONTS / weight), points * 2)
        draw.text((x * 2, y * 2), value, font=font, anchor="lt", fill=color)

    x, y = inset
    label(x, y, "AXIOMCYBERLABS", round(title * .20), ACCENT, "seguisb.ttf")
    label(x, y + round(title * .33), "SCOPE", title, PAPER, "segoeuib.ttf")
    subtitle = round(title * .30)
    bottom = y + round(title * 1.49)
    label(x, bottom, "Security & privacy assessment", subtitle, PAPER)
    label(x, bottom + round(subtitle * 1.67), "Windows and Linux  /  Read-only", round(title * .23), MUTED)

    cx, cy, radius = mark
    for fraction, ink in ((1.38, "#193649"), (1.0, "#2B5265"), (.67, ACCENT)):
        r = radius * fraction
        draw.ellipse(((cx-r)*2, (cy-r)*2, (cx+r)*2, (cy+r)*2), outline=ink,
                     width=4 if fraction == .67 else 2)
    for dx, dy in ((-1, 0), (1, 0), (0, -1), (0, 1)):
        draw.line(((cx+dx*radius*1.12)*2, (cy+dy*radius*1.12)*2,
                   (cx+dx*radius*1.50)*2, (cy+dy*radius*1.50)*2), fill="#365C70", width=2)
    r = radius * .12
    draw.ellipse(((cx-r)*2, (cy-r)*2, (cx+r)*2, (cy+r)*2), fill=ACCENT)
    rule = height - (29 if compact else 36)
    draw.line((2*x, 2*rule, 2*(width-x if not compact else width-42), 2*rule),
              fill="#284658", width=2)
    canvas.resize(size, Image.Resampling.LANCZOS).save(BRAND / filename, optimize=True)


if __name__ == "__main__":
    make("github-readme.png", (1440, 445), (92, 75), 111, (1110, 211, 110))
    make("github-readme-mobile.png", (720, 420), (43, 69), 82, (558, 153, 66), True)
    make("github-social-preview.png", (1280, 640), (88, 130), 126, (988, 306, 111))
    make("linkedin-featured.png", (1200, 627), (88, 124), 115, (940, 300, 103))
