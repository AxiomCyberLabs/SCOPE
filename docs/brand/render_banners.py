import os
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

BRAND = Path(__file__).resolve().parent
FONTS = Path(os.environ["WINDIR"]) / "Fonts"
DASHBOARD = BRAND.parent / "images" / "dashboard.png"


def render(name, size, panel, left, top, title, words):
    width, height = size
    canvas = Image.new("RGB", size, "#F2F4F2")
    paint = ImageDraw.Draw(canvas)

    def label(y, value, points, color="#122A30", bold=False):
        font = ImageFont.truetype(str(FONTS / ("seguisb.ttf" if bold else "segoeui.ttf")), points)
        paint.text((left, y), value, font=font, anchor="lt", fill=color)

    paint.line((left, top, left + 36, top), fill="#008477", width=4)
    label(top + 16, "AxiomCyberLabs", round(title * .23), "#006B61", True)
    label(top + round(title * .69), "SCOPE", title, bold=True)
    subtitle_y = top + round(title * 1.94)
    for index, word in enumerate(words):
        label(subtitle_y + index * round(title * .39), word, round(title * .32))
    label(subtitle_y + len(words) * round(title * .39) + 10,
          "Read-only  /  Windows + Linux", round(title * .21), "#43585C")

    x, y, w, h = panel
    with Image.open(DASHBOARD) as dashboard:
        cropped = dashboard.crop((0, 0, dashboard.width, round(h * dashboard.width / w)))
        card = cropped.resize((w, h), Image.Resampling.LANCZOS)
    mask = Image.new("L", (w, h))
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, w - 1, h - 1), radius=13, fill=255)
    canvas.paste(card, (x, y), mask)
    assert x + w < width and y + h < height
    canvas.save(BRAND / name, optimize=True)


if __name__ == "__main__":
    render("github-readme.png", (1440, 445), (620, 35, 782, 380),
           68, 61, 91, ("Security & privacy assessment",))
    render("github-readme-mobile.png", (720, 660), (36, 296, 648, 334),
           40, 35, 79, ("Security & privacy assessment",))
    render("github-social-preview.png", (1280, 640), (493, 65, 743, 502),
           58, 130, 89, ("Security & privacy", "assessment"))
    render("linkedin-featured.png", (1200, 627), (449, 66, 706, 490),
           55, 129, 83, ("Security & privacy", "assessment"))
