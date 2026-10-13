#!/usr/bin/env python3
"""
Rebuilds every SocBlitz brand asset from one vector definition of the mark
(a shield cut by a lightning bolt, with speed lines). Run this after changing
the artwork, then re-run ../apply-socblitz-branding.sh to deploy.

Needs only Pillow (apt-get install -y python3-pil). The outputs are committed
to the repo so the deploy script itself needs no image tools.

Produces:
  mark-light.svg / mark-dark.svg          transparent mark for light / dark UIs
  logo-wordmark.svg / logo-wordmark-dark.svg   mark + "SocBlitz" wordmark
  loading-light.svg / loading-dark.svg    loading-screen logo (same wordmark)
  logo-reports.png                        transparent mark for PDF reports
  favicon.png / favicon.ico / favicons/*  app-icon tile in every size the
                                          dashboard's favicon package expects
"""
import json
import os
import re
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)

BG = '#14151a'         # --socblitz-bg (UI); tile uses the deep navy below
TILE_BG = '#0a1a4a'
TILE_RING = '#2f7bff'  # --socblitz-accent
BLUE = '#2f7bff'
BLUE_LIGHT = '#3aa0ff'
NAVY = '#0b1530'
LIGHT = '#e8e9ee'      # --socblitz-text
WHITE = '#ffffff'

# ---- geometry (512 x 512 box) -------------------------------------------
SHIELD = ('M256 70 C204 106 150 118 104 124 L104 250 C104 348 170 418 256 456 '
          'C342 418 408 348 408 250 L408 124 C362 118 308 106 256 70 Z')
SHIELD_W = 34
BOLT = [(318, 96), (176, 296), (254, 296), (200, 440), (356, 236), (276, 236), (318, 96)]
SPEED = [  # tapered speed lines, (x0, x1, y, thickness)
    (40, 186, 236, 9), (24, 166, 268, 9), (46, 198, 300, 9),
]


def cubic(p0, p1, p2, p3, n=24):
    for i in range(1, n + 1):
        t = i / n
        a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t ** 2, t ** 3
        yield (a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0],
               a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1])


def shield_points():
    tok = re.findall(r'[MLCZ]|-?\d+(?:\.\d+)?', SHIELD)
    pts, cur, i = [], None, 0
    while i < len(tok):
        t = tok[i]
        if t == 'M':
            cur = (float(tok[i + 1]), float(tok[i + 2])); pts.append(cur); i += 3
        elif t == 'L':
            cur = (float(tok[i + 1]), float(tok[i + 2])); pts.append(cur); i += 3
        elif t == 'C':
            c = [(float(tok[i + 1 + 2 * k]), float(tok[i + 2 + 2 * k])) for k in range(3)]
            pts.extend(cubic(cur, *c)); cur = c[2]; i += 7
        else:
            i += 1
    return pts


def speed_poly(x0, x1, y, h):
    return [(x0, y), (x1, y - h / 2), (x1 - 6, y + h / 2)]


# ---- SVG ----------------------------------------------------------------
def mark_svg_body(bolt, gap_fill=None):
    """Shield + bolt + speed lines. The bolt is cut out of the shield with a
    mask so the mark stays transparent on any background."""
    bolt_pts = ' '.join(f'{x},{y}' for x, y in BOLT)
    speed = ''.join(
        f'<polygon points="{" ".join(f"{x},{y}" for x, y in speed_poly(*s))}" fill="url(#sbG)"/>'
        for s in SPEED)
    return (
        '<defs>'
        f'<linearGradient id="sbG" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0" stop-color="{BLUE_LIGHT}"/><stop offset="1" stop-color="{BLUE}"/></linearGradient>'
        '<mask id="sbCut"><rect width="512" height="512" fill="#fff"/>'
        f'<polygon points="{bolt_pts}" fill="#000" stroke="#000" stroke-width="30" stroke-linejoin="round"/>'
        '</mask></defs>'
        f'<path d="{SHIELD}" fill="none" stroke="url(#sbG)" stroke-width="{SHIELD_W}" '
        'stroke-linejoin="round" mask="url(#sbCut)"/>'
        f'{speed}'
        f'<polygon points="{bolt_pts}" fill="{bolt}"/>'
    )


def write_mark_svg(path, bolt):
    with open(path, 'w') as f:
        f.write('<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" '
                f'viewBox="0 0 512 512">{mark_svg_body(bolt)}</svg>\n')


def write_wordmark_svg(path, soc_colour, bolt):
    # 319 x 69 keeps the proportions the dashboard header was laid out for.
    with open(path, 'w') as f:
        f.write(
            '<svg xmlns="http://www.w3.org/2000/svg" width="319" height="69" viewBox="0 0 319 69">'
            f'<g transform="translate(2 2) scale(0.127)">{mark_svg_body(bolt)}</g>'
            '<text x="76" y="48" font-family="Rubik, \'Segoe UI\', Helvetica, Arial, sans-serif" '
            'font-size="40" font-weight="700" letter-spacing="0.5">'
            f'<tspan fill="{soc_colour}">Soc</tspan><tspan fill="{BLUE}">Blitz</tspan></text>'
            '</svg>\n')


# ---- raster -------------------------------------------------------------
def render_mark(size, bolt, ss=4):
    """Supersampled transparent mark."""
    S = 512 * ss
    sc = lambda pts: [(x * ss, y * ss) for x, y in pts]
    shield = Image.new('L', (S, S), 0)
    d = ImageDraw.Draw(shield)
    pts = sc(shield_points())
    d.line(pts + [pts[0], pts[1]], fill=255, width=SHIELD_W * ss, joint='curve')
    cut = Image.new('L', (S, S), 0)
    dc = ImageDraw.Draw(cut)
    dc.polygon(sc(BOLT), fill=255)
    dc.line(sc(BOLT), fill=255, width=30 * ss, joint='curve')
    shield = Image.composite(Image.new('L', (S, S), 0), shield, cut)
    for s in SPEED:
        ImageDraw.Draw(shield).polygon(sc(speed_poly(*s)), fill=255)

    grad = Image.new('RGBA', (S, S))
    g = ImageDraw.Draw(grad)
    a, b = Image.new('RGB', (1, 1), BLUE_LIGHT).getpixel((0, 0)), Image.new('RGB', (1, 1), BLUE).getpixel((0, 0))
    for y in range(S):
        t = y / S
        g.line([(0, y), (S, y)], fill=tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3)) + (255,))
    out = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    out.paste(grad, (0, 0), shield)
    bm = Image.new('L', (S, S), 0)
    ImageDraw.Draw(bm).polygon(sc(BOLT), fill=255)
    out.paste(Image.new('RGBA', (S, S), bolt), (0, 0), bm)
    return out.resize((size, size), Image.LANCZOS)


def render_tile(size=512, ss=4):
    S = 512 * ss
    tile = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(tile)
    d.rounded_rectangle([8 * ss, 8 * ss, 504 * ss, 504 * ss], radius=112 * ss,
                        fill=TILE_BG, outline=TILE_RING, width=12 * ss)
    m = render_mark(int(380 * ss), WHITE)
    off = (S - m.width) // 2
    tile.alpha_composite(m, (off, off + 4 * ss))
    return tile.resize((size, size), Image.LANCZOS)


def main():
    write_mark_svg('mark-light.svg', NAVY)
    write_mark_svg('mark-dark.svg', WHITE)
    write_wordmark_svg('logo-wordmark.svg', NAVY, NAVY)
    write_wordmark_svg('logo-wordmark-dark.svg', LIGHT, WHITE)
    write_wordmark_svg('loading-light.svg', NAVY, NAVY)
    write_wordmark_svg('loading-dark.svg', LIGHT, WHITE)

    render_mark(200, NAVY).save('logo-reports.png', optimize=True)

    tile = render_tile(512)
    tile.save('favicon.png', optimize=True)
    tile.save('favicon.ico', sizes=[(16, 16), (24, 24), (32, 32)])

    os.makedirs('favicons', exist_ok=True)
    os.chdir('favicons')
    sizes = {'favicon-16x16.png': 16, 'favicon-32x32.png': 32, 'apple-touch-icon.png': 180,
             'android-chrome-192x192.png': 192, 'android-chrome-512x512.png': 512,
             'mstile-70x70.png': 70, 'mstile-144x144.png': 144, 'mstile-150x150.png': 150,
             'mstile-310x310.png': 310}
    for name, s in sizes.items():
        tile.resize((s, s), Image.LANCZOS).save(name, optimize=True)
    wide = Image.new('RGBA', (310, 150), (0, 0, 0, 0))
    wide.alpha_composite(tile.resize((150, 150), Image.LANCZOS), (80, 0))
    wide.save('mstile-310x150.png', optimize=True)
    tile.save('favicon.ico', sizes=[(48, 48), (32, 32), (16, 16)])
    # Safari pinned tabs want a single-colour silhouette.
    with open('safari-pinned-tab.svg', 'w') as f:
        f.write('<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">'
                f'<path d="{SHIELD}" fill="none" stroke="#000" stroke-width="{SHIELD_W}" stroke-linejoin="round"/>'
                f'<polygon points="{" ".join(f"{x},{y}" for x, y in BOLT)}" fill="#000"/></svg>\n')

    with open('manifest.json', 'w') as f:
        json.dump({
            'name': 'SocBlitz', 'short_name': 'SocBlitz',
            'icons': [
                {'src': 'android-chrome-192x192.png', 'sizes': '192x192', 'type': 'image/png'},
                {'src': 'android-chrome-512x512.png', 'sizes': '512x512', 'type': 'image/png'},
            ],
            'theme_color': BG, 'background_color': BG, 'display': 'standalone',
        }, f, indent=4)
        f.write('\n')
    with open('browserconfig.xml', 'w') as f:
        f.write(f'''<?xml version="1.0" encoding="utf-8"?>
<browserconfig>
  <msapplication>
    <tile>
      <square70x70logo src="mstile-70x70.png"/>
      <square150x150logo src="mstile-150x150.png"/>
      <square310x310logo src="mstile-310x310.png"/>
      <wide310x150logo src="mstile-310x150.png"/>
      <TileColor>{BG}</TileColor>
    </tile>
  </msapplication>
</browserconfig>
''')
    print('icons rebuilt in', HERE)


if __name__ == '__main__':
    main()
