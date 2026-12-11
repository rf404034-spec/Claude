"""Loose GVFF (Fujifilm OpenVG icon) reader for X-E4 icons: finds path objects (float 10.0 marker, segment count,
coordinate bytes, segment codes 0/2/4/12 (+1 = relative), float x/y pairs) and draws them even-odd filled.

    from gvff_view import icon_bytes, paths, render
"""
import struct

NPTS = {0: 0, 2: 1, 4: 1, 12: 3}
TABLE = 0x1E896C                      # X-E4 2.01 icon records: {u32 w | h << 16, u32 type, u32 ptr}, index = id & 0xFFFFFF


def icon_bytes(img, idx):
    sz, typ, ptr = struct.unpack_from('<3I', img, TABLE + 12 * idx)
    end = img.find(b'GVFF', ptr + 4)
    return sz & 0xFFFF, sz >> 16, typ, ptr, img[ptr:end if end > 0 else ptr + 0x8000]


def paths(d):
    """[(offset, segs bytes, coords list)] for every plausible path object."""
    out, o = [], 0x38
    marker = struct.pack('<f', 10.0)
    while o + 12 <= len(d):
        if d[o:o + 4] == marker:
            nseg, nco = struct.unpack_from('<II', d, o + 4)
            segs = d[o + 12:o + 12 + nseg]
            if 0 < nseg < 5000 and nco % 4 == 0 and len(segs) == nseg and \
                    all((s & ~1) in NPTS for s in segs) and sum(NPTS[s & ~1] for s in segs) * 8 == nco:
                co = o + 12 + ((nseg + 4) & ~3)
                if co + nco <= len(d):
                    c = struct.unpack_from(f'<{nco // 4}f', d, co)
                    out.append((o, bytes(segs), list(c)))
                    o = co + nco
                    continue
        o += 4
    return out


def render(d, w, h, scale=4, skip_first=True, on=(245, 245, 245), off=(60, 60, 60)):
    from PIL import Image, ImageChops, ImageDraw
    img = Image.new('RGB', (w * scale, h * scale), off)
    ps = paths(d)
    for _, segs, c in (ps[1:] if skip_first else ps):
        mask = Image.new('1', img.size, 0)
        poly, k, pos = [], 0, (0.0, 0.0)

        def close():
            nonlocal mask, poly
            if len(poly) > 2:
                m = Image.new('1', img.size, 0)
                ImageDraw.Draw(m).polygon([(x * scale, -y * scale) for x, y in poly], fill=1)
                mask = ImageChops.logical_xor(mask, m)
            poly = []
        for s in segs:
            t, rel = s & ~1, s & 1
            if t == 0:
                close()
                continue
            n = NPTS[t]
            pts = [(c[k + 2 * i], c[k + 2 * i + 1]) for i in range(n)]
            k += 2 * n
            if rel:
                pts = [(pos[0] + x, pos[1] + y) for x, y in pts]
            if t == 2:
                close()
                poly.append(pts[0])
            elif t == 4:
                poly.append(pts[0])
            else:
                p0, p1, p2, p3 = pos, pts[0], pts[1], pts[2]
                for i in range(1, 9):
                    u = i / 8
                    v = 1 - u
                    poly.append(tuple(v ** 3 * a + 3 * v * v * u * b + 3 * v * u * u * e + u ** 3 * f
                                      for a, b, e, f in zip(p0, p1, p2, p3)))
            pos = pts[-1]
        close()
        img.paste(on, mask=mask)
    return img


def paints(d):
    """Colour paints in the header area: [(r, g, b, a)] in file order (type 0x1B00 = VG_PAINT_TYPE_COLOR)."""
    out, o = [], 0x38
    first = paths(d)[0][0] if paths(d) else len(d)
    while o + 20 <= first:
        if struct.unpack_from('<I', d, o)[0] == 0x1B00:
            out.append(struct.unpack_from('<4f', d, o + 4))
            o += 20
            continue
        o += 4
    return out


def path_headers(d):
    """For each path object: (offset, paint index, fill rule, mode) read from the 40 bytes before the 10.0 field."""
    out = []
    for o, segs, c in paths(d):
        mode, _, _, _, pi, _, rule = struct.unpack_from('<7I', d, o - 40)
        out.append((o, pi, rule, mode))
    return out


def render_color(d, w, h, scale=2, bg=(40, 40, 40)):
    """Non-zero / even-odd fill per path with its paint colour (stroke ignored)."""
    import numpy as np
    from PIL import Image
    W, H = w * scale, h * scale
    out = np.zeros((H, W, 3), float)
    out[:] = bg
    pal = paints(d)
    ys = (np.arange(H) + 0.5) / scale
    for (o, segs, c), (_, pi, rule, mode) in zip(paths(d), path_headers(d)):
        edges = []                                  # (x0, y0, x1, y1) in pixel space, y down
        k, pos, start = 0, (0.0, 0.0), None
        def add(p, q):
            edges.append((p[0], -p[1], q[0], -q[1]))
        for s in segs:
            t, rel = s & ~1, s & 1
            n = NPTS[t]
            pts = [(c[k + 2 * i], c[k + 2 * i + 1]) for i in range(n)]
            k += 2 * n
            if rel:
                pts = [(pos[0] + x, pos[1] + y) for x, y in pts]
            if t == 0:
                if start is not None and pos != start:
                    add(pos, start)
                pos = start if start is not None else pos
                continue
            if t == 2:
                if start is not None and pos != start:
                    add(pos, start)
                start = pts[0]
            elif t == 4:
                add(pos, pts[0])
            else:
                p0, p1, p2, p3 = pos, pts[0], pts[1], pts[2]
                prev = p0
                for i in range(1, 13):
                    u = i / 12
                    v = 1 - u
                    q = tuple(v ** 3 * a + 3 * v * v * u * b + 3 * v * u * u * e + u ** 3 * f for a, b, e, f in zip(p0, p1, p2, p3))
                    add(prev, q)
                    prev = q
            pos = pts[-1]
        if start is not None and pos != start:
            add(pos, start)
        if not edges or not (mode & 2):
            continue
        e = np.array(edges)
        wind = np.zeros((H, W), int)
        xs = (np.arange(W) + 0.5) / scale
        for x0, y0, x1, y1 in e:
            if y0 == y1:
                continue
            d_ = 1 if y1 > y0 else -1
            ylo, yhi = min(y0, y1), max(y0, y1)
            rows = np.nonzero((ys >= ylo) & (ys < yhi))[0]
            if not len(rows):
                continue
            xc = x0 + (ys[rows] - y0) * (x1 - x0) / (y1 - y0)
            for r, xv in zip(rows, xc):
                wind[r, xs > xv] += d_
        inside = (wind != 0) if rule == 0x1901 else (wind % 2 == 1)
        col = pal[pi] if pi < len(pal) else (1, 0, 1, 1)
        a = col[3]
        out[inside] = out[inside] * (1 - a) + np.array(col[:3]) * 255 * a
    return Image.fromarray(out.clip(0, 255).astype('uint8'))
