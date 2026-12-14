"""Draws the app icon (">_" on a black rounded square) and packs it into an .icns file."""
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent / "build"
FONT = "/System/Library/Fonts/Menlo.ttc"


def draw(size: int) -> Image.Image:
    scale = 4
    big = size * scale
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(image)
    pad = int(big * 0.09)
    d.rounded_rectangle([pad, pad, big - pad, big - pad], radius=int(big * 0.2), fill=(10, 10, 10, 255),
                        outline=(60, 60, 60, 255), width=max(1, big // 128))
    font = ImageFont.truetype(FONT, int(big * 0.34), index=1)
    text = ">_"
    box = d.textbbox((0, 0), text, font=font)
    x = (big - (box[2] - box[0])) / 2 - box[0]
    y = (big - (box[3] - box[1])) / 2 - box[1]
    d.text((x, y), text, font=font, fill=(237, 237, 237, 255))
    return image.resize((size, size), Image.LANCZOS)


def main():
    iconset = OUT / "cyber-cve.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 128, 256, 512):
        draw(size).save(iconset / f"icon_{size}x{size}.png")
        draw(size * 2).save(iconset / f"icon_{size}x{size}@2x.png")
    subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(OUT / "cyber-cve.icns")], check=True)
    print(OUT / "cyber-cve.icns")


if __name__ == "__main__":
    sys.exit(main())
