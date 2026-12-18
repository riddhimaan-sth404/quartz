#!/usr/bin/env python3
"""Render a `script(1)` typescript into an MP4.

The video is made from the actual recorded terminal output of the benchmark
run - each frame is a slice of the real transcript, not a synthetic animation.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
W, H = 1280, 720
BG = (11, 15, 20)
FG = (220, 225, 230)
DIM = (130, 145, 160)
GREEN = (126, 231, 135)
AMBER = (255, 196, 92)
RED = (255, 120, 120)
TITLE_H = 46
FONT_SIZE = 16
LINE_H = 21
MAX_LINES = (H - TITLE_H - 20) // LINE_H


def find_font() -> str:
    for candidate in [
        "/usr/share/fonts/google-noto-vf/NotoSansMono[wght].ttf",
        "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Regular.ttf",
    ]:
        if pathlib.Path(candidate).exists():
            return candidate
    raise SystemExit("no monospace font found")


def clean(text: str) -> str:
    return ANSI.sub("", text).replace("\t", "    ").rstrip()


def color_for(line: str) -> tuple[int, int, int]:
    if "=allow" in line:
        return AMBER
    if "=deny" in line:
        return GREEN
    if line.lstrip().startswith(("==", "#", "|", "---")):
        return DIM
    if "FAILED" in line or line.lower().startswith("error"):
        return RED
    return FG


def main() -> int:
    typescript = pathlib.Path(sys.argv[1])
    output = pathlib.Path(sys.argv[2])
    intro = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else None

    lines = [clean(raw) for raw in typescript.read_text(errors="replace").splitlines()]
    lines = [
        line
        for line in lines
        if line.strip() and not line.startswith(("Script started on", "Script done on"))
    ]
    font = ImageFont.truetype(find_font(), FONT_SIZE)

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="quartz-video-"))
    frame = 0

    def emit(img: Image.Image, hold: int = 1) -> None:
        nonlocal frame
        for _ in range(hold):
            img.save(tmp / f"frame-{frame:05d}.png")
            frame += 1

    if intro and intro.exists():
        base = Image.new("RGB", (W, H), BG)
        shot = Image.open(intro).convert("RGB")
        shot.thumbnail((W - 40, H - 100))
        base.paste(shot, ((W - shot.width) // 2, 70))
        draw = ImageDraw.Draw(base)
        draw.text((16, 14), "Quartz live environment in VirtualBox", font=font, fill=FG)
        emit(base, 36)

    window: list[str] = []
    for line in lines:
        window.append(line)
        if len(window) > MAX_LINES:
            window.pop(0)
        img = Image.new("RGB", (W, H), BG)
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, W, TITLE_H], fill=(17, 24, 32))
        draw.text(
            (16, 14),
            "Quartz safety check - recorded session",
            font=font,
            fill=FG,
        )
        y = TITLE_H + 12
        for shown in window:
            draw.text((16, y), shown[:150], font=font, fill=color_for(shown))
            y += LINE_H
        # Report tables and section headers stay on screen a little longer.
        emit(img, 4 if line.lstrip().startswith(("|", "##", "==")) else 1)

    if frame == 0:
        raise SystemExit("empty recording")
    last = Image.open(tmp / f"frame-{frame - 1:05d}.png")
    emit(last, 30)

    encoded = False
    last_error = ""
    for encoder, extra in (
        ("libx264", []),
        ("libopenh264", ["-b:v", "2M"]),
        ("mpeg4", ["-q:v", "3"]),
    ):
        result = subprocess.run(
            [
                "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                "-framerate", "6", "-i", str(tmp / "frame-%05d.png"),
                "-c:v", encoder, *extra, "-pix_fmt", "yuv420p",
                "-movflags", "+faststart", str(output),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        if result.returncode == 0:
            encoded = True
            break
        last_error = result.stderr.decode(errors="replace")
    if not encoded:
        raise SystemExit(f"no usable H.264/MPEG-4 encoder found: {last_error}")
    shutil.rmtree(tmp)
    print(f"video: {output} ({frame} frames, {frame / 6:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
