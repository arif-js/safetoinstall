"""Draws demo-out/transcript.json as a terminal style GIF at docs/media/demo.gif.

Each command is typed on a clear screen, then its output appears, then the screen holds for a moment.
Needs Pillow and a monospace font (DejaVu Sans Mono on Ubuntu runners).
"""
import json
import os
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 1100, 620
PAD = 24
FONT_SIZE = 17
BG = (24, 26, 33)
FG = (220, 223, 228)
DIM = (140, 146, 160)
PROMPT = (110, 200, 140)
COLORS = {"BLOCK": (240, 100, 100), "WARN": (235, 190, 90), "ALLOW": (110, 200, 140)}
FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
]


def load_font():
    for path in FONT_PATHS:
        if os.path.exists(path):
            return ImageFont.truetype(path, FONT_SIZE)
    sys.exit("No monospace font found")


def line_color(line):
    for word, color in COLORS.items():
        if line.lstrip().startswith(word) or line.startswith("Verdict: " + word.lower()):
            return color
    if line.startswith("permissionDecision: deny") or line.startswith("BLOCK "):
        return COLORS["BLOCK"]
    return FG


def wrap(text, columns):
    out = []
    for raw in text.splitlines():
        indent = len(raw) - len(raw.lstrip())
        parts = textwrap.wrap(raw, columns, subsequent_indent=" " * (indent + 2)) or [""]
        out.extend(parts)
    return out


def frame(lines, font, line_height):
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    for i, (dot) in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        draw.ellipse((PAD + i * 22, 12, PAD + i * 22 + 12, 24), fill=dot)
    visible = lines[-int((HEIGHT - 50) / line_height):]
    y = 44
    for text, color in visible:
        draw.text((PAD, y), text, font=font, fill=color)
        y += line_height
    return img


def main():
    transcript = json.load(open("demo-out/transcript.json"))
    font = load_font()
    char_w = font.getbbox("M")[2]
    line_height = FONT_SIZE + 6
    columns = int((WIDTH - 2 * PAD) / char_w)
    frames, durations = [], []
    screen = []
    for step in transcript:
        screen = []
        typed = ""
        for ch in step["command"]:
            typed += ch
            frames.append(frame(screen + [("$ " + typed, PROMPT)], font, line_height))
            durations.append(35)
        screen.append(("$ " + step["command"], PROMPT))
        frames.append(frame(screen, font, line_height))
        durations.append(600)
        for line in wrap(step["output"], columns):
            screen.append((line, line_color(line)))
        screen.append(("", FG))
        frames.append(frame(screen, font, line_height))
        durations.append(4500)
    os.makedirs("docs/media", exist_ok=True)
    frames[0].save("docs/media/demo.gif", save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print("wrote docs/media/demo.gif")


if __name__ == "__main__":
    main()
