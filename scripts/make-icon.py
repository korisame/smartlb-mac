#!/usr/bin/env python3
"""Costruisce menubar/SmartLB.icns da un'immagine quadrata di partenza.

L'artwork (1024x1024, senza trasparenza) viene ritagliato nella forma
standard delle icone macOS: quadrato a angoli continui di 824 px centrato
su una tela trasparente di 1024 px (margini Apple da 100 px), con un'ombra
leggera. Poi genera l'iconset e chiama iconutil.

Uso: python3 scripts/make-icon.py <artwork.png> [menubar/SmartLB.icns]
"""
import os
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageChops, ImageDraw, ImageFilter

CANVAS = 1024
SHAPE = 824            # lato del quadrato arrotondato (griglia Apple)
RADIUS = 0.2237 * SHAPE  # raggio angoli continui (rapporto Apple ~22.37%)
SIZES = [16, 32, 128, 256, 512]


def squircle_mask(size, scale=4):
    """Maschera antialiasata: superellisse che approssima gli angoli continui."""
    big = size * scale
    mask = Image.new("L", (big, big), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, big - 1, big - 1), radius=RADIUS * scale, fill=255)
    return mask.resize((size, size), Image.LANCZOS)


def build_master(art_path):
    art = Image.open(art_path).convert("RGBA")
    if art.size != (CANVAS, CANVAS):
        art = art.resize((CANVAS, CANVAS), Image.LANCZOS)
    art = art.resize((SHAPE, SHAPE), Image.LANCZOS)
    mask = squircle_mask(SHAPE)
    art.putalpha(ImageChops.multiply(art.getchannel("A"), mask))

    master = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    offset = (CANVAS - SHAPE) // 2

    # Ombra morbida sotto la forma, come nelle icone di sistema.
    shadow = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    shadow_shape = Image.new("RGBA", (SHAPE, SHAPE), (0, 0, 0, 110))
    shadow_shape.putalpha(ImageChops.multiply(shadow_shape.getchannel("A"), mask))
    shadow.paste(shadow_shape, (offset, offset + 12), shadow_shape)
    shadow = shadow.filter(ImageFilter.GaussianBlur(18))
    master.alpha_composite(shadow)
    master.alpha_composite(art, (offset, offset))
    return master


def write_iconset(master, iconset):
    os.makedirs(iconset, exist_ok=True)
    for base in SIZES:
        for scale in (1, 2):
            px = base * scale
            name = f"icon_{base}x{base}" + ("@2x" if scale == 2 else "") + ".png"
            master.resize((px, px), Image.LANCZOS).save(os.path.join(iconset, name))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    art_path = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "menubar/SmartLB.icns"
    master = build_master(art_path)
    work = tempfile.mkdtemp(prefix="smartlb-icon-")
    iconset = os.path.join(work, "SmartLB.iconset")
    write_iconset(master, iconset)
    master.save(os.path.join(os.path.dirname(out) or ".", "SmartLB-icon-1024.png"))
    subprocess.run(["iconutil", "-c", "icns", iconset, "-o", out], check=True)
    shutil.rmtree(work)
    print(f"icona scritta: {out} ({os.path.getsize(out)} byte)")


if __name__ == "__main__":
    main()
