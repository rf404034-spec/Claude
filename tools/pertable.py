"""Per-film tables that code actually points at (MOVW/MOVT constants), matched between X-T4 (18 films)
and GFX100S (22 films: the X-T4 order with NN and 3 reserved slots inserted after Eterna Bleach Bypass).

Usage: py -I pertable.py <x4 obj> <x4 base> <x4 flash> <gfx obj> <gfx base> <gfx flash> <x4 lo> <x4 hi> <gfx lo> <gfx hi>
"""
import struct
import sys
from pathlib import Path

CFG = 0xC0274


def consts(data, base, lo, hi):
    """ARM-mode MOVW/MOVT pairs whose value lies in [lo, hi)."""
    words = struct.unpack_from(f'<{len(data) // 4}I', data)
    out, last = set(), {}
    for i, w in enumerate(words):
        k = w & 0x0FF00000
        if (w >> 28) not in (0x0, 0x1, 0xE) or k not in (0x03000000, 0x03400000):
            continue
        rd, v = (w >> 12) & 0xF, ((w >> 4) & 0xF000) | (w & 0xFFF)
        if k == 0x03000000:
            last[rd] = (i, v)
        elif rd in last and i - last[rd][0] <= 8:
            val = (v << 16) | last[rd][1]
            if lo <= val < hi:
                out.add(val)
    return sorted(out)


def table(data, base, flash, addr, n):
    if addr % 4 or not 0 <= addr - base <= len(data) - 4 * n:
        return None
    w = list(struct.unpack_from(f'<{n}I', data, addr - base))
    if not all(x < 0x80000 for x in w):
        return None
    return w, [flash[CFG + x] for x in w]


def main():
    xo, xb, xf, go, gb, gf = sys.argv[1:7]
    xl, xh, gl, gh = (int(v, 0) for v in sys.argv[7:11])
    xo, go = Path(xo).read_bytes(), Path(go).read_bytes()
    xf, gf = Path(xf).read_bytes(), Path(gf).read_bytes()
    xb, gb = int(xb, 0), int(gb, 0)
    xt = {}
    for c in consts(xo, xb, xl, xh):
        t = table(xo, xb, xf, c, 18)
        if t:
            xt[c] = t
    print(f'X-T4 tables pointed at: {len(xt)}')
    for c in consts(go, gb, gl, gh):
        t = table(go, gb, gf, c, 22)
        if not t:
            continue
        g, gv = t
        gr = g[:9] + g[13:]
        pat = [gr.index(w) for w in gr]
        for xc, (x, xv) in xt.items():
            if [x.index(w) for w in x] == pat and gv[:7] == xv[:7] and gv[13:] == xv[9:] and len(set(xv)) > 1:
                print(f'GFX 0x{c:08x} ~ X-T4 0x{xc:08x}: NN {gv[9]:3d} (cfg 0x{g[9]:05x}) slots {gv[10:13]} '
                      f'| CN,EBB X-T4 {xv[7]},{xv[8]} GFX {gv[7]},{gv[8]} | colour {xv[:7]} | B&W {xv[9:]}')


if __name__ == '__main__':
    main()
