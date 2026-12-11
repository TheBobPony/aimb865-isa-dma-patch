"""Render the AMI logo SVG into the POST logo bitmap (Small Logo module 1Ah, "GRFX").

The logo is 258x76 pixels, 4 bits per pixel, with a 16-colour palette. Only the palette entries
the stock logo uses are used: 0 (black), 10/11 (dark red / red), 14 (gray), 15 (white). Red stays
red; black ("ami") is drawn white. The TM mark is left out (unreadable at this size).

usage: python tools/mklogo.py <logo.svg> <out.bin> [preview.png]
  out.bin = 9804 bytes of pixel data (logo/ami_logo.bin, used by build.py).

Needs numpy and Pillow. Supports only what the AMI logo uses: <g>/<path>/<polygon>, matrix and
translate transforms, path commands M L H V C Z, even-odd fill, red or black fill.
"""
import sys, re
import xml.etree.ElementTree as ET
import numpy as np
from PIL import Image, ImageDraw

W, H = 258, 76
SS = 8                                   # supersampling factor
MARGIN_X, MARGIN_Y = 4, 4
IDX_BLACK, IDX_DKRED, IDX_RED, IDX_GRAY, IDX_WHITE = 0, 10, 11, 14, 15
# palette entries the logo sets (6-bit VGA DAC values); 14/15/0 keep their stock values
PAL_SET = {IDX_RED: (0x33, 0x00, 0x00), IDX_DKRED: (0x19, 0x00, 0x00)}   # #CC0000, #660000
STOCK_GRAY, WHITE = 194, 255
SKIP_IDS = {'path42', 'path44'}         # the "TM" mark: a few pixels at this size, unreadable


def parse_transform(s):
    m = np.eye(3)
    for name, args in re.findall(r'(\w+)\s*\(([^)]*)\)', s or ''):
        v = [float(x) for x in re.split(r'[\s,]+', args.strip()) if x]
        if name == 'matrix':
            t = np.array([[v[0], v[2], v[4]], [v[1], v[3], v[5]], [0, 0, 1]])
        elif name == 'translate':
            t = np.array([[1, 0, v[0]], [0, 1, v[1] if len(v) > 1 else 0], [0, 0, 1]])
        elif name == 'scale':
            sy = v[1] if len(v) > 1 else v[0]
            t = np.array([[v[0], 0, 0], [0, sy, 0], [0, 0, 1]])
        else:
            raise ValueError('transform ' + name)
        m = m @ t
    return m


def path_subpaths(d):
    toks = re.findall(r'[MmLlHhVvCcZz]|-?(?:\d+\.?\d*|\.\d+)(?:e-?\d+)?', d)
    i, cmd = 0, None
    x = y = sx = sy = 0.0
    subs, cur = [], []
    def num():
        nonlocal i
        v = float(toks[i]); i += 1
        return v
    while i < len(toks):
        if re.match(r'[A-Za-z]', toks[i]):
            cmd = toks[i]; i += 1
            if cmd in 'Zz':
                if cur: subs.append(cur)
                cur = []; x, y = sx, sy
                continue
        rel = cmd.islower()
        c = cmd.upper()
        if c == 'M':
            nx, ny = num(), num()
            if rel: nx += x; ny += y
            if cur: subs.append(cur)
            x, y = sx, sy = nx, ny
            cur = [(x, y)]
            cmd = 'l' if rel else 'L'          # implicit lineto after moveto
        elif c == 'L':
            nx, ny = num(), num()
            if rel: nx += x; ny += y
            x, y = nx, ny; cur.append((x, y))
        elif c == 'H':
            nx = num(); x = nx + x if rel else nx; cur.append((x, y))
        elif c == 'V':
            ny = num(); y = ny + y if rel else ny; cur.append((x, y))
        elif c == 'C':
            p = [num() for _ in range(6)]
            if rel:
                p = [p[0] + x, p[1] + y, p[2] + x, p[3] + y, p[4] + x, p[5] + y]
            x0, y0 = x, y
            for k in range(1, 17):
                t = k / 16; u = 1 - t
                cur.append((u**3 * x0 + 3*u*u*t * p[0] + 3*u*t*t * p[2] + t**3 * p[4],
                            u**3 * y0 + 3*u*u*t * p[1] + 3*u*t*t * p[3] + t**3 * p[5]))
            x, y = p[4], p[5]
        else:
            raise ValueError('path command ' + cmd)
    if cur: subs.append(cur)
    return subs


def collect(svg):
    root = ET.parse(svg).getroot()
    ns = '{http://www.w3.org/2000/svg}'
    shapes = []                          # (colour 'red'/'white', [subpath points in user units])
    def walk(el, m):
        m = m @ parse_transform(el.get('transform'))
        tag = el.tag.replace(ns, '')
        if tag in ('path', 'polygon') and el.get('id') in SKIP_IDS:
            return
        if tag in ('path', 'polygon'):
            style = (el.get('style') or '') + ';' + ('fill:#cc0000' if el.get('class') == 'st0' else '')
            red = re.search(r'fill:\s*#cc0000', style, re.I) is not None
            if tag == 'path':
                subs = path_subpaths(el.get('d'))
            else:
                v = [float(x) for x in re.split(r'[\s,]+', el.get('points').strip()) if x]
                subs = [list(zip(v[0::2], v[1::2]))]
            subs = [[tuple((m @ np.array([px, py, 1]))[:2]) for px, py in s] for s in subs]
            shapes.append(('red' if red else 'white', subs))
        for ch in el:
            if ch.tag.replace(ns, '') not in ('defs', 'metadata', 'namedview', 'style'):
                walk(ch, m)
    walk(root, np.eye(3))
    return root, shapes


def render(svg):
    root, shapes = collect(svg)
    vb = [float(v) for v in root.get('viewBox').split()]
    pts = np.array([p for _, subs in shapes for s in subs for p in s])
    x0, y0 = pts.min(0); x1, y1 = pts.max(0)
    sc = min((W - 2 * MARGIN_X) / (x1 - x0), (H - 2 * MARGIN_Y) / (y1 - y0))
    ox = MARGIN_X - x0 * sc
    oy = (H - (y1 - y0) * sc) / 2 - y0 * sc
    cov = {}
    for col in ('red', 'white'):
        acc = np.zeros((H * SS, W * SS), bool)
        for c, subs in shapes:
            if c != col:
                continue
            shape = np.zeros_like(acc)
            for s in subs:                # even-odd: XOR of sub-paths
                im = Image.new('1', (W * SS, H * SS), 0)
                ImageDraw.Draw(im).polygon([((px * sc + ox) * SS, (py * sc + oy) * SS) for px, py in s], fill=1)
                shape ^= np.array(im, bool)
            acc |= shape
        cov[col] = acc.reshape(H, SS, W, SS).mean(axis=(1, 3))
    return cov, vb


def quantize(cov):
    r, w = cov['red'], cov['white']
    idx = np.full((H, W), IDX_BLACK, np.uint8)
    # white: >=0.75 white, 0.3-0.75 gray; red: >=0.6 red, 0.25-0.6 dark red; dominant colour wins
    wi = np.where(w >= 0.75, IDX_WHITE, np.where(w >= 0.3, IDX_GRAY, IDX_BLACK))
    ri = np.where(r >= 0.6, IDX_RED, np.where(r >= 0.25, IDX_DKRED, IDX_BLACK))
    idx = np.where(w >= r, wi, ri).astype(np.uint8)
    return idx


def pack(idx):
    return bytes(((idx[:, 0::2] << 4) | idx[:, 1::2]).astype(np.uint8).ravel())


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cov, _ = render(sys.argv[1])
    idx = quantize(cov)
    data = pack(idx)
    assert len(data) == W * H // 2
    open(sys.argv[2], 'wb').write(data)
    print('logo %dx%d, %d bytes; colours used:' % (W, H, len(data)),
          {int(k): int(v) for k, v in zip(*np.unique(idx, return_counts=True))})
    if len(sys.argv) > 3:
        pal = {IDX_BLACK: (0, 0, 0), IDX_GRAY: (STOCK_GRAY,) * 3, IDX_WHITE: (WHITE,) * 3}
        pal.update({k: tuple(c * 255 // 63 for c in v) for k, v in PAL_SET.items()})
        rgb = np.zeros((H, W, 3), np.uint8)
        for k, v in pal.items():
            rgb[idx == k] = v
        Image.fromarray(rgb).resize((W * 3, H * 3), Image.NEAREST).save(sys.argv[3])
