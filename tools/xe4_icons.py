"""REALA ACE and NOSTALGIC Neg. icons for X-E4 2.01, drawn from Fujifilm's own icons in the user's image.

Only letters change; header, paints, path headers, canister and perforations stay byte for byte.
Letters come from Lato Bold (SIL OFL, pinned by hash). The small-icon method follows xt3-cfw's tools/film_icons.py
(MIT, github.com/johnborillo/xt3-cfw), which was tested on an X-T3 (same X-Processor 4 OpenVG renderer):
every letter is one straight-line contour; a counter is joined to the outline by a zero-width cut; 1..4 pad bytes.

  kind    size     RA template          NN template          letters
  l36     36x36    0x7FB  CC  (C c)     0x7FD  NH  (N h)     big, small
  m36     36x36    0x3AC  CC            0x3AD  NH            big, small
  cap     150x42   0x9E2  CC            0x9E3  NH            big, small
  q80     80x48    0x8AD  CC            0x8AD  CC            big, small
  n60     60x30    0x808  ACROS "10"    0x808                "13" / "14"
  t160    160x160  0x802  CN tile       0x802                REALA / ACE, NOSTALGIC / Neg.

    from xe4_icons import make_all
    icons = make_all(image_bytes)          # {('RA', 'l36'): bytes, ...}
"""
import hashlib
import importlib.util
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FONT = ROOT / 'ref' / 'fonts' / 'Lato-Bold.ttf'
FONT_SHA256 = 'bf1b8130069b44b9148eeece35e5423bedac49777ba746615b826b8276574a7b'
TABLE = 0x1E896C
NPTS = {0: 0, 2: 1, 4: 1, 12: 3}
MITER = struct.pack('<f', 10.0)

_s = importlib.util.spec_from_file_location('xt3gvff', ROOT / 'ref' / 'xt3-cfw' / 'gvff.py')
G = importlib.util.module_from_spec(_s)
_s.loader.exec_module(G)

KINDS = ('l36', 'm36', 'cap', 'q80', 'n60', 't160')
TEMPLATES = {('RA', 'l36'): 0x7FB, ('RA', 'm36'): 0x3AC, ('RA', 'cap'): 0x9E2, ('RA', 'q80'): 0x8AD,
             ('NN', 'l36'): 0x7FD, ('NN', 'm36'): 0x3AD, ('NN', 'cap'): 0x9E3, ('NN', 'q80'): 0x8AD,
             ('RA', 'n60'): 0x808, ('NN', 'n60'): 0x808, ('RA', 't160'): 0x802, ('NN', 't160'): 0x802}
LETTERS = {'RA': ('R', 'A'), 'NN': ('N', 'N')}
NUMBER = {'RA': '13', 'NN': '14'}
WORDS = {'RA': ('REALA', 'ACE'), 'NN': ('NOSTALGIC', None)}   # None: keep the template's "Neg."


class IconError(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise IconError(msg)


def font():
    need(FONT.exists() and hashlib.sha256(FONT.read_bytes()).hexdigest() == FONT_SHA256, f'{FONT}: not the pinned Lato Bold')
    return G.TTF(str(FONT))


# ---- GVFF access --------------------------------------------------------------------------------------------

def icon_file(img, idx):
    """-> (w, h, GVFF bytes) of stock icon idx; the file ends where its last path's coordinates end."""
    sz, typ, ptr = struct.unpack_from('<3I', img, TABLE + 12 * idx)
    need(typ == 1 and img[ptr:ptr + 4] == b'GVFF', f'icon {idx:#x} is not a GVFF file')
    d = img[ptr:ptr + 0x10000]
    objs = path_objects(d)
    npath = struct.unpack_from('<I', d, 0x14)[0]
    need(len(objs) == npath, f'icon {idx:#x}: {len(objs)} path objects found, header says {npath}')
    return sz & 0xFFFF, sz >> 16, d[:objs[-1]['end']]


def path_objects(d):
    """Path objects: miter field 10.0, segment count, coordinate bytes, segments, pad to 4 (at least 1), float pairs.
    Stops after the header's path count (0x14)."""
    out, o = [], 0x38
    npath = struct.unpack_from('<I', d, 0x14)[0]
    while o + 12 <= len(d) and len(out) < npath:
        if d[o:o + 4] == MITER:
            nseg, nco = struct.unpack_from('<II', d, o + 4)
            segs = d[o + 12:o + 12 + nseg]
            if 0 < nseg < 5000 and len(segs) == nseg and all((s & ~1) in NPTS and not s & 1 for s in segs) \
                    and sum(NPTS[s] for s in segs) * 8 == nco:
                co = o + 12 + ((nseg + 4) & ~3)
                if co + nco > len(d):
                    break
                c = struct.unpack_from(f'<{nco // 4}f', d, co)
                pts = [(c[i], c[i + 1]) for i in range(0, len(c), 2)]
                out.append({'at': o, 'segs': bytes(segs), 'pts': pts, 'end': co + nco})
                o = co + nco
                continue
        o += 4
    return out


def subpaths(segs, pts):
    subs, k = [], 0
    for s in segs:
        if s == 2:
            subs.append([[], []])
        subs[-1][0].append(s)
        subs[-1][1] += pts[k:k + NPTS[s]]
        k += NPTS[s]
    return subs


def encode(segs, pts):
    pad = 4 - len(segs) % 4                           # 1..4, never 0 (xt3-cfw test 23)
    return struct.pack('<II', len(segs), len(pts) * 8) + bytes(segs) + bytes(pad) + \
        b''.join(struct.pack('<ff', *p) for p in pts)


def replace_paths(d, new):
    """new: {path index: (segs, pts)}. Every other byte stays."""
    objs = path_objects(d)
    out, last = bytearray(), 0
    for i, ob in enumerate(objs):
        if i in new:
            out += d[last:ob['at'] + 4] + encode(*new[i])
            last = ob['end']
    out += d[last:]
    return bytes(out)


# ---- glyphs -------------------------------------------------------------------------------------------------

def glyph_polys(f, ch, lines):
    """Straight-line polygons of one glyph in font units (y up)."""
    cs = [G.to_cubic(c) for c in f.contours(ch)]
    out = []
    for c in G.flatten(cs, lines):
        p = [q for _, ps in c for q in ps]
        out.append(p[:-1] if p[0] == p[-1] else p)
    return out


def one_contour(polys, sign):
    """xt3-cfw film_icons.one_contour: outline in direction sign, counters opposite, spliced in by zero-width cuts."""
    polys = sorted(polys, key=lambda c: -abs(G.area(c)))
    outer = polys[0]
    if G.area(outer) * sign < 0:
        outer = outer[::-1]
    for inner in polys[1:]:
        need(abs(G.area(inner)) < abs(G.area(polys[0])), 'glyph has two outlines')
        if G.area(inner) * sign > 0:
            inner = inner[::-1]
        i, j = min(((a, b) for a in range(len(outer)) for b in range(len(inner))),
                   key=lambda ab: (outer[ab[0]][0] - inner[ab[1]][0]) ** 2 + (outer[ab[0]][1] - inner[ab[1]][1]) ** 2)
        outer = outer[:i + 1] + inner[j:] + inner[:j + 1] + outer[i:]
    return outer


def place(polys, box, condense_min=0.70, xalign='center'):
    """Scale font-unit polygons into box (x0, y0, x1, y1), keeping height, condensing width if needed."""
    allp = [p for c in polys for p in c]
    gx0, gx1 = min(p[0] for p in allp), max(p[0] for p in allp)
    gy0, gy1 = min(p[1] for p in allp), max(p[1] for p in allp)
    x0, y0, x1, y1 = box
    sy = (y1 - y0) / (gy1 - gy0)
    sx = sy
    if (gx1 - gx0) * sx > (x1 - x0):
        sx = max((x1 - x0) / (gx1 - gx0), sy * condense_min)
        if (gx1 - gx0) * sx > (x1 - x0):
            k = (x1 - x0) / ((gx1 - gx0) * sx)
            sx *= k
            sy *= k
    w, h = (gx1 - gx0) * sx, (gy1 - gy0) * sy
    ox = {'center': x0 + ((x1 - x0) - w) / 2, 'left': x0, 'right': x1 - w}[xalign]
    oy = y0 + ((y1 - y0) - h) / 2
    return [[(round(ox + (p[0] - gx0) * sx, 3), round(oy + (p[1] - gy0) * sy, 3)) for p in c] for c in polys]


def word_polys(f, word, lines):
    """Glyph polygons of a word laid out with the font's advance widths (font units), one list per letter."""
    hhea = f.t['hhea'][0]
    nh = struct.unpack_from('>H', f.b, hhea + 34)[0]
    hm = f.t['hmtx'][0]
    x, out = 0, []
    for ch in word:
        g = f.gid(ch)
        adv = struct.unpack_from('>H', f.b, hm + 4 * min(g, nh - 1))[0]
        out.append([[(px + x, py) for px, py in c] for c in glyph_polys(f, ch, lines)])
        x += adv
    return out


def bbox(pts):
    return min(p[0] for p in pts), min(p[1] for p in pts), max(p[0] for p in pts), max(p[1] for p in pts)


def contour_segs(polys):
    segs, pts = [], []
    for c in polys:
        segs.append(2)
        pts.append(c[0])
        for p in c[1:]:
            segs.append(4)
            pts.append(p)
        segs.append(0)
    return segs, pts


# ---- the icons ----------------------------------------------------------------------------------------------

def letters_icon(d, big, small, f):
    """Canister icon: the two letter subpaths (big lower-left, small upper-right) get new letters."""
    objs = path_objects(d)
    need(len(objs) == 2, 'expected background + one path')
    ob = objs[1]
    subs = subpaths(ob['segs'], ob['pts'])
    boxes = [bbox(s[1]) for s in subs]
    areas = [(b[2] - b[0]) * (b[3] - b[1]) for b in boxes]
    outline = max(range(len(subs)), key=lambda i: areas[i])
    letters = [i for i in range(len(subs)) if i != outline and areas[i] > 0.04 * areas[outline]]
    need(len(letters) == 2, f'expected 2 letter subpaths, found {len(letters)}')
    big_i = min(letters, key=lambda i: boxes[i][0])          # left = big letter
    small_i = max(letters, key=lambda i: boxes[i][0])        # right = small letter
    need(big_i != small_i, 'letter roles')
    new_segs, new_pts = [], []
    for i, (segs, pts) in enumerate(subs):
        ch = {big_i: big, small_i: small}.get(i)
        if ch is None:
            new_segs += segs
            new_pts += pts
            continue
        sign = 1 if G.area(pts) > 0 else -1
        poly = one_contour(place(glyph_polys(f, ch, 4), boxes[i]), sign)
        s, p = contour_segs([poly])
        new_segs += s
        new_pts += p
    return replace_paths(d, {1: (new_segs, new_pts)})


def number_icon(d, text, f):
    """'10' tile -> two digits: the first digit keeps its subpath, the second digit's outline + counter are replaced."""
    objs = path_objects(d)
    need(len(objs) == 2, 'expected background + one path')
    ob = objs[1]
    subs = subpaths(ob['segs'], ob['pts'])
    boxes = [bbox(s[1]) for s in subs]
    first = min(range(len(subs)), key=lambda i: boxes[i][0])
    rest = [i for i in range(len(subs)) if i != first]
    need(text[0] == '1' and len(text) == 2, 'two digits starting with 1')
    box = (min(boxes[i][0] for i in rest), min(boxes[i][1] for i in rest), max(boxes[i][2] for i in rest), max(boxes[i][3] for i in rest))
    sign = 1 if G.area(subs[first][1]) > 0 else -1
    poly = one_contour(place(glyph_polys(f, text[1], 4), box), sign)
    segs, pts = list(subs[first][0]), list(subs[first][1])
    s, p = contour_segs([poly])
    return replace_paths(d, {1: (segs + s, pts + p)})


def word_path(f, word, box, sign, lines=6):
    """A word as one path: each letter one contour (counters cut in), fitted into box, centred."""
    letters = word_polys(f, word, lines)
    flat = [c for L in letters for c in L]
    placed = place(flat, box, condense_min=0.55)
    out, k = [], 0
    for L in letters:
        n = len(L)
        out.append(one_contour(placed[k:k + n], sign))
        k += n
    return contour_segs(out)


def tile_icon(d, upper, lower, f):
    """CN 160x160 tile: paths 2/4 hold 'CLASSIC' (shadow, main), 1/3 hold 'Neg.' (shadow, main)."""
    objs = path_objects(d)
    need(len(objs) == 7, 'CN tile layout changed')
    new = {}
    for word, pair in ((upper, (2, 4)), (lower, (1, 3))):
        if word is None:
            continue
        for i in pair:
            pts = objs[i]['pts']
            sub0 = subpaths(objs[i]['segs'], pts)[0][1]
            sign = 1 if G.area(sub0) > 0 else -1
            new[i] = word_path(f, word, bbox(pts), sign)
    return replace_paths(d, new)


def make_all(img):
    f = font()
    out = {}
    for film in ('RA', 'NN'):
        for kind in KINDS:
            w, h, d = icon_file(img, TEMPLATES[(film, kind)])
            if kind in ('l36', 'm36', 'cap', 'q80'):
                big, small = LETTERS[film]
                if film == 'NN' and kind != 'q80':
                    big = None                                   # keep Fujifilm's own N
                g = letters_icon(d, big, small, f) if big else letters_icon_small_only(d, small, f)
            elif kind == 'n60':
                g = number_icon(d, NUMBER[film], f)
            else:
                g = tile_icon(d, *WORDS[film], f)
            need(sum(1 for _ in path_objects(g)) == sum(1 for _ in path_objects(d)), f'{film} {kind}: path count changed')
            out[(film, kind)] = (w, h, g)
    return out


# ---- film-name bands (v7) -----------------------------------------------------------------------------------
# The film-sim screens draw a 350x68 band (ICO_MENU_FILMNAMEBG_*_C2, type 2) behind the film name. Bands are a few
# flat rectangles; RA / NN copy a stock band and only change colour paints (index: (r, g, b)), so geometry, header
# and path headers stay byte for byte.
BANDS = {
    'RA': (0x11C, {2: (0.784, 0.800, 0.816), 4: (0.020, 0.380, 0.300)}),   # PROVIA band: silver line, deep green
    'NN': (0x122, {0: (0.851, 0.561, 0.200), 2: (0.451, 0.290, 0.149)}),   # CLASSIC CHROME band: amber top, brown
}


def colour_paints(d):
    """Offsets of the colour paint records (0x1B00 + r, g, b, a floats) before the first path object, in order."""
    first = path_objects(d)[0]['at']
    out, o = [], 0x38
    while o + 20 <= first:
        if struct.unpack_from('<I', d, o)[0] == 0x1B00:
            out.append(o)
            o += 20
            continue
        o += 4
    return out


def band_icon(img, film):
    idx, cols = BANDS[film]
    sz, typ, ptr = struct.unpack_from('<3I', img, TABLE + 12 * idx)
    need(typ == 2 and (sz & 0xFFFF, sz >> 16) == (350, 68), f'band template {idx:#x}: not a 350x68 type-2 icon')
    need(img[ptr:ptr + 4] == b'GVFF', f'band template {idx:#x}: not GVFF')
    d = img[ptr:ptr + 0x10000]
    objs = path_objects(d)
    need(len(objs) == struct.unpack_from('<I', d, 0x14)[0], f'band template {idx:#x}: path count')
    d = bytearray(d[:objs[-1]['end']])
    pp = colour_paints(d)
    need(len(pp) == struct.unpack_from('<I', d, 0x18)[0] and struct.unpack_from('<I', d, 0x1C)[0] == 0,
         f'band template {idx:#x}: expected colour paints only')
    for k, rgb in cols.items():
        struct.pack_into('<3f', d, pp[k] + 4, *rgb)
    return 350, 68, bytes(d)


def letters_icon_small_only(d, small, f):
    objs = path_objects(d)
    ob = objs[1]
    subs = subpaths(ob['segs'], ob['pts'])
    boxes = [bbox(s[1]) for s in subs]
    areas = [(b[2] - b[0]) * (b[3] - b[1]) for b in boxes]
    outline = max(range(len(subs)), key=lambda i: areas[i])
    letters = [i for i in range(len(subs)) if i != outline and areas[i] > 0.04 * areas[outline]]
    need(len(letters) == 2, f'expected 2 letter subpaths, found {len(letters)}')
    small_i = max(letters, key=lambda i: boxes[i][0])
    new_segs, new_pts = [], []
    for i, (segs, pts) in enumerate(subs):
        if i != small_i:
            new_segs += segs
            new_pts += pts
            continue
        sign = 1 if G.area(pts) > 0 else -1
        s, p = contour_segs([one_contour(place(glyph_polys(f, small, 4), boxes[i]), sign)])
        new_segs += s
        new_pts += p
    return replace_paths(d, {1: (new_segs, new_pts)})
