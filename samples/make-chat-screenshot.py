"""Draws samples/recruiter-chat.png: a fictional conversation used to demo
`glovebox scan --chat`. Every name in it is invented. Needs Pillow."""
import sys
import textwrap
from PIL import Image, ImageDraw, ImageFont

OUT = sys.argv[1] if len(sys.argv) > 1 else "recruiter-chat.png"
W, PAD = 1120, 36


def font(size, bold=False):
    for path in (
        "/usr/share/fonts/opentype/inter/Inter-%s.otf" % ("SemiBold" if bold else "Regular"),
        "/usr/share/fonts/truetype/dejavu/DejaVuSans%s.ttf" % ("-Bold" if bold else ""),
    ):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


BODY, SMALL, HEAD = font(25), font(19), font(27, True)
MESSAGES = [
    ("them", "Hi! I'm Riley from Brindlemoor Labs. We are hiring a Senior Backend Engineer (Rust / Node) for the trading team. Fully remote."),
    ("me", "Sounds interesting. What does the process look like?"),
    ("them", "A short take-home first. Please clone git.brindlemoor.example/hiring/todo-api-takehome, run npm install && npm start, and share your screen on a call in 30 minutes."),
    ("them", "Use your main laptop please, the demo does not work in a VM or a container. Open the folder in your editor and trust the workspace when it asks."),
    ("me", "Could I look at it tomorrow instead?"),
    ("them", "The hiring manager closes this round today, so we need it within the hour."),
]

# Measure first, then draw.
rows, y = [], 150
for who, text in MESSAGES:
    lines = textwrap.wrap(text, 58)
    h = len(lines) * 36 + 36
    rows.append((who, lines, y, h))
    y += h + 22
H = y + 70

img = Image.new("RGB", (W, H), "#f4f2ec")
d = ImageDraw.Draw(img)
d.rectangle([0, 0, W, 112], fill="#ffffff")
d.line([0, 112, W, 112], fill="#dcd8cf", width=2)
d.ellipse([PAD, 28, PAD + 56, 84], fill="#3d5a80")
d.text((PAD + 17, 39), "R", font=HEAD, fill="#ffffff")
d.text((PAD + 76, 26), "Riley · Talent, Brindlemoor Labs", font=HEAD, fill="#1c1b19")
d.text((PAD + 76, 66), "Direct message", font=SMALL, fill="#6b6a66")
tag = "FICTIONAL SAMPLE"
tw = d.textlength(tag, font=SMALL)
d.rounded_rectangle([W - PAD - tw - 28, 38, W - PAD, 76], radius=19, outline="#b26a00", width=2)
d.text((W - PAD - tw - 14, 45), tag, font=SMALL, fill="#b26a00")

for who, lines, top, h in rows:
    width = max(d.textlength(l, font=BODY) for l in lines) + 44
    x0 = PAD if who == "them" else W - PAD - width
    fill = "#ffffff" if who == "them" else "#dbe7f5"
    d.rounded_rectangle([x0, top, x0 + width, top + h], radius=20, fill=fill, outline="#dcd8cf")
    for i, l in enumerate(lines):
        d.text((x0 + 22, top + 18 + i * 36), l, font=BODY, fill="#1c1b19")

d.text((PAD, H - 50), "Invented conversation for the Glovebox demo. No real person or company.", font=SMALL, fill="#6b6a66")
img.save(OUT, optimize=True)
print("wrote", OUT, img.size)
