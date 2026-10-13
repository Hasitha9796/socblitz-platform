#!/usr/bin/env python3
"""
Renders the SocBlitz Agent installer artwork from ../../branding/assets:

    installer_art.py <assets dir> <out dir> "<product name>" "<vendor>"

  icon.ico       Add/Remove Programs + Start-menu icon (16/32/48/256 px)
  banner.png     WixUI top banner, 493x58
  dialog.png     WixUI welcome/finish side panel, 493x312

Colours follow branding/assets/build-icons.py (--socblitz-bg, --socblitz-accent,
--socblitz-text). Only Pillow is needed; the results are deterministic so the
build stays reproducible.
"""
import os
import sys
from PIL import Image, ImageDraw, ImageFont

BG, ACCENT, TEXT, MUTED = '#14151a', '#2f7bff', '#e8e9ee', '#9a9db0'
FONT_BOLD = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
FONT_REG = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'


def font(path, size):
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def mark(assets, size):
    """The transparent brand mark, scaled to fit a size x size box."""
    for cand in ('logo-reports.png', 'favicons/android-chrome-512x512.png', 'favicon.png'):
        p = os.path.join(assets, cand)
        if os.path.exists(p):
            im = Image.open(p).convert('RGBA')
            im.thumbnail((size, size), Image.LANCZOS)
            return im
    raise SystemExit('no brand mark found in ' + assets)


def icon(assets, out):
    src = os.path.join(assets, 'favicons', 'android-chrome-512x512.png')
    if not os.path.exists(src):
        src = os.path.join(assets, 'favicon.png')
    im = Image.open(src).convert('RGBA')
    im.save(out, format='ICO', sizes=[(16, 16), (32, 32), (48, 48), (256, 256)])


def banner(assets, out, product):
    im = Image.new('RGB', (493, 58), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 55, 493, 58], fill=ACCENT)
    m = mark(assets, 40)
    im.paste(m, (493 - 40 - 14, 8), m)
    d.text((16, 12), product, font=font(FONT_BOLD, 17), fill=TEXT)
    d.text((16, 34), 'Setup', font=font(FONT_REG, 12), fill=MUTED)
    im.save(out, format='PNG', optimize=True)


def dialog(assets, out, product, vendor):
    im = Image.new('RGB', (493, 312), '#ffffff')
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, 164, 312], fill=BG)          # WixUI's left panel
    d.rectangle([162, 0, 164, 312], fill=ACCENT)
    m = mark(assets, 96)
    im.paste(m, ((164 - 96) // 2, 60), m)
    f = font(FONT_BOLD, 15)
    w = d.textlength(product, font=f)
    d.text(((164 - w) / 2, 176), product, font=f, fill=TEXT)
    f2 = font(FONT_REG, 11)
    w2 = d.textlength(vendor, font=f2)
    d.text(((164 - w2) / 2, 200), vendor, font=f2, fill=MUTED)
    im.save(out, format='PNG', optimize=True)


if __name__ == '__main__':
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    assets, outdir, product, vendor = sys.argv[1:5]
    os.makedirs(outdir, exist_ok=True)
    icon(assets, os.path.join(outdir, 'icon.ico'))
    banner(assets, os.path.join(outdir, 'banner.png'), product)
    dialog(assets, os.path.join(outdir, 'dialog.png'), product, vendor)
