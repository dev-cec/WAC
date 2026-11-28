#!/usr/bin/env python3
"""translate-cover.py — builds a cover page in another language from a cover.

A cover (`cover_FR.png`) is a raster image: its text cannot be edited, only
repainted. This script erases each text block and redraws the other
language's text in the same fonts, sizes, colours and positions, so both
covers share one layout and stay in step. What to repaint is a layout file
(`translate-cover.json` beside this script, or --layout): WAC's covers and
WAE's, which keeps a byte-for-byte copy of this script (its check-shared.sh),
each have their own.

How it stays faithful to the original:
  - fonts were identified by overlaying candidates on the original glyphs and
    calibrating each size on the measured width of the original line: Nunito
    Sans (weight 450) for the publisher line and the subtitle, Montserrat
    Medium for the letter-spaced capitals at the bottom (WAE's title:
    Montserrat ExtraBold);
  - colours are sampled from the darkest quarter of each block's text pixels,
    before erasing;
  - erasing interpolates the background row by row between the pixels just
    left and right of the block, which preserves the page's gradients;
  - an official badge (the CEC emblem) is left untouched: its lettering is
    part of the drawing.

The layout (JSON), its paths relative to its own folder:
  source, output         the cover read, the cover written
  fonts                  {name: file}, the files looked for in --fonts
  colours                {name: [x0, y0, x1, y1]}, sampled before any erasing
  erase                  [[x0, y0, x1, y1], ...], the blocks erased
  lines                  [{font, axes, size | fit: {text, width}, tracking,
                           x, cap_top, text, colour}, ...]: each line drawn,
                         its capital-letter top at cap_top; tracking in em;
                         fit: the size at which the original text spans width

Fonts (SIL Open Font License), downloaded next to this script or passed with
--fonts:
  https://github.com/google/fonts/raw/main/ofl/montserrat/Montserrat%5Bwght%5D.ttf
  https://github.com/google/fonts/raw/main/ofl/nunitosans/NunitoSans%5BYTLC%2Copsz%2Cwdth%2Cwght%5D.ttf

Usage:
  python3 translate-cover.py [--fonts DIR] [--layout translate-cover.json]
"""
import argparse
import json
import os
import statistics
import sys

from PIL import Image, ImageDraw, ImageFont


def font(path, size, axes):
    f = ImageFont.truetype(path, size)
    f.set_variation_by_axes(axes)
    return f


def fitted_size(path, axes, text, width, tracking_em=0.0):
    """Size at which `text` spans `width` pixels, letter spacing included."""
    best = None
    for tenth in range(80, 900):
        size = tenth / 10
        f = font(path, size, axes)
        w = f.getlength(text) + tracking_em * size * (len(text) - 1)
        if best is None or abs(w - width) < best[0]:
            best = (abs(w - width), size)
    return best[1]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fonts", default=here)
    ap.add_argument("--layout", default=os.path.join(here, "translate-cover.json"))
    a = ap.parse_args()
    with open(a.layout, encoding="utf-8") as f:
        layout = json.load(f)
    base = os.path.dirname(os.path.abspath(a.layout))
    fonts = {name: os.path.join(a.fonts, file) for name, file in layout["fonts"].items()}
    for path in fonts.values():
        if not os.path.exists(path):
            sys.exit(f"missing font: {path} (see the header of this script)")
    output = os.path.join(base, layout["output"])

    im = Image.open(os.path.join(base, layout["source"])).convert("RGB")
    px = im.load()

    def colour(box):
        x0, y0, x1, y1 = box
        ink = [px[x, y] for y in range(y0, y1) for x in range(x0, x1) if sum(px[x, y]) / 3 < 200]
        ink.sort(key=sum)
        ink = ink[:max(1, len(ink) // 4)]
        return tuple(int(statistics.median(c[i] for c in ink)) for i in range(3))

    def erase(box, margin=4):
        x0, y0, x1, y1 = box
        x0 -= margin; y0 -= margin; x1 += margin; y1 += margin
        for y in range(y0, y1 + 1):
            left, right = px[x0 - 2, y], px[x1 + 2, y]
            for x in range(x0, x1 + 1):
                t = (x - x0) / (x1 - x0)
                px[x, y] = tuple(int(left[i] * (1 - t) + right[i] * t) for i in range(3))

    def write(draw, x, cap_top, text, f, fill, tracking=0.0):
        """Draws `text` with its capital-letter top at `cap_top`."""
        top = f.getbbox("H")[1]
        xx = x - f.getbbox(text[0])[0]
        for ch in text:
            draw.text((xx, cap_top - top), ch, font=f, fill=fill)
            xx += f.getlength(ch) + tracking

    colours = {name: colour(box) for name, box in layout["colours"].items()}
    for box in layout["erase"]:
        erase(box)

    draw = ImageDraw.Draw(im)
    for line in layout["lines"]:
        path, axes, tracking = fonts[line["font"]], line["axes"], line.get("tracking", 0.0)
        fit = line.get("fit")
        size = fitted_size(path, axes, fit["text"], fit["width"], tracking) if fit else line["size"]
        write(draw, line["x"], line["cap_top"], line["text"], font(path, size, axes),
              colours[line["colour"]], tracking * size)

    im.save(output)
    print(f"written: {output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as e:
        sys.exit(f"error: {e}")
