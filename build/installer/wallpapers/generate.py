#!/usr/bin/env python3
"""Generate the Quartz wallpaper set.

Run from the repository root:
    python3 build/installer/wallpapers/generate.py

The images are committed so the ISO build does not need Pillow at build time.
They are deliberately dark, low-contrast and free of text so desktop icons and
windows stay readable on top of them.
"""
from __future__ import annotations

import math
import random
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFilter

WIDTH, HEIGHT = 1920, 1080
OUT = Path(__file__).resolve().parent

PALETTES = {
    "aurora": ((3, 18, 26), (11, 72, 88), (28, 202, 178), (66, 153, 255)),
    "midnight": ((2, 7, 18), (12, 28, 64), (59, 130, 246), (99, 102, 241)),
    "ember": ((16, 8, 6), (74, 24, 14), (249, 115, 22), (239, 68, 68)),
    "moss": ((5, 15, 12), (18, 52, 38), (34, 197, 94), (20, 184, 166)),
    "rose": ((18, 7, 17), (62, 20, 48), (236, 72, 153), (168, 85, 247)),
    "violet": ((8, 6, 22), (34, 22, 76), (139, 92, 246), (59, 130, 246)),
    "solar": ((15, 10, 4), (64, 40, 8), (234, 179, 8), (249, 115, 22)),
    "glacier": ((5, 12, 20), (24, 45, 66), (148, 210, 245), (96, 165, 250)),
    "carbon": ((0, 0, 0), (7, 7, 8), (63, 63, 70), (28, 28, 32)),
}


def mix(left: tuple[int, int, int], right: tuple[int, int, int], amount: float) -> tuple[int, int, int]:
    return tuple(int(left[index] + (right[index] - left[index]) * amount) for index in range(3))


def build(name: str, cfg: tuple[tuple[int, int, int], ...]) -> None:
    top, bottom, primary, secondary = cfg
    rng = random.Random(name)

    base = Image.new("RGB", (WIDTH, HEIGHT), top)
    draw = ImageDraw.Draw(base)
    for y in range(HEIGHT):
        amount = y / (HEIGHT - 1)
        # Slight diagonal movement keeps it from looking like a plain gradient.
        color = mix(top, bottom, amount**0.82)
        draw.line([(0, y), (WIDTH, y)], fill=color)
    # Wide diagonal haze.
    haze = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    hdraw = ImageDraw.Draw(haze)
    hdraw.polygon(
        [(-200, 160), (WIDTH + 200, -260), (WIDTH + 200, 620), (-200, 1080)],
        fill=(*secondary, 24),
    )
    haze = haze.filter(ImageFilter.GaussianBlur(210))
    base = Image.alpha_composite(base.convert("RGBA"), haze)

    # Soft atmospheric blooms.
    glows = 5 if name != "carbon" else 2
    blooms = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    bdraw = ImageDraw.Draw(blooms)
    for index in range(glows):
        cx = rng.uniform(0.10, 0.90) * WIDTH
        cy = rng.uniform(0.12, 0.72) * HEIGHT
        rx = rng.uniform(0.17, 0.49) * WIDTH
        ry = rng.uniform(0.20, 0.55) * HEIGHT
        color = primary if index % 2 == 0 else secondary
        alpha = rng.randint(24, 62)
        bdraw.ellipse([cx - rx, cy - ry, cx + rx, cy + ry], fill=(*color, alpha))
    blooms = blooms.filter(ImageFilter.GaussianBlur(170))
    base = Image.alpha_composite(base, blooms)

    # Flowing light bands.
    waves = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    wdraw = ImageDraw.Draw(waves)
    for band in range(3):
        base_y = 0.47 + band * 0.15
        amplitude = 0.038 + band * 0.015
        phase = rng.uniform(0.0, math.tau)
        points = []
        for step in range(0, WIDTH + 1, 16):
            x = step / WIDTH
            y = (
                base_y
                + amplitude * math.sin(x * (2.3 + band * 0.7) + phase)
                + 0.011 * math.sin(x * 9.0 + band)
            )
            points.append((step, int(y * HEIGHT)))
        points += [(WIDTH, HEIGHT), (0, HEIGHT)]
        color = primary if band % 2 == 0 else secondary
        wdraw.polygon(points, fill=(*color, 34))
    waves = waves.filter(ImageFilter.GaussianBlur(42))
    base = Image.alpha_composite(base, waves)

    # Fine luminous strands: the signature shape of the set.
    strands = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    sdraw = ImageDraw.Draw(strands)
    for strand in range(4 if name != "carbon" else 1):
        base_y = 0.30 + strand * 0.16
        amplitude = 0.10 + strand * 0.025
        frequency = 1.15 + strand * 0.26
        phase = rng.uniform(0.0, math.tau)
        points = []
        for step in range(0, WIDTH + 1, 10):
            x = step / WIDTH
            y = base_y + amplitude * math.sin(x * frequency * math.tau + phase)
            y += 0.022 * math.sin(x * 7.2 * math.tau + phase * 0.7)
            points.append((step, int(y * HEIGHT)))
        color = primary if strand % 2 == 0 else secondary
        sdraw.line(points, fill=(*color, 90 if strand % 2 == 0 else 62), width=2)
        glow = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
        ImageDraw.Draw(glow).line(points, fill=(*color, 50), width=10)
        strands = Image.alpha_composite(strands, glow.filter(ImageFilter.GaussianBlur(22)))
    strands = Image.alpha_composite(strands, Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0)))
    base = Image.alpha_composite(base, strands)

    # A quiet orbital arc adds depth without competing with desktop content.
    arc = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    adraw = ImageDraw.Draw(arc)
    cx, cy = WIDTH * 0.72, HEIGHT * 0.44
    radius = int(WIDTH * 0.28)
    for offset, alpha in ((0, 48), (18, 22), (36, 12)):
        box = [cx - radius - offset, cy - radius * 0.62 - offset, cx + radius + offset, cy + radius * 0.62 + offset]
        adraw.arc(box, 188, 512, fill=(*secondary, alpha), width=2)
    base = Image.alpha_composite(base, arc.filter(ImageFilter.GaussianBlur(1.2)))

    # Fine dot grid on a few images.
    if name in {"aurora", "midnight", "glacier", "violet"}:
        dots = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
        ddraw = ImageDraw.Draw(dots)
        for x in range(56, WIDTH, 56):
            for y in range(56, HEIGHT, 56):
                if rng.random() < 0.16:
                    ddraw.ellipse([x - 1, y - 1, x + 1, y + 1], fill=(*primary, 36))
        base = Image.alpha_composite(base, dots)

    # Vignette keeps the corners calm.
    vignette = Image.radial_gradient("L").resize((WIDTH, HEIGHT), Image.Resampling.BICUBIC)
    vignette = vignette.point(lambda value: int(255 - (value / 255.0) ** 2 * 115))
    dark = Image.new("RGB", (WIDTH, HEIGHT), (2, 3, 6))
    base = Image.composite(base.convert("RGB"), dark, vignette)

    # Gentle grain prevents visible banding on cheap panels.
    grain = Image.effect_noise((WIDTH, HEIGHT), 9).convert("RGB")
    base = Image.blend(base, ImageChops.add(base, grain, scale=16, offset=-4), 0.10)

    base.save(OUT / f"quartz-{name}.png", optimize=True)
    base.resize((320, 180), Image.Resampling.LANCZOS).save(
        OUT / f"thumb-quartz-{name}.png", optimize=True
    )
    print(f"wrote {OUT / f'quartz-{name}.png'}")


def main() -> None:
    for name, cfg in PALETTES.items():
        build(name, cfg)


if __name__ == "__main__":
    main()
