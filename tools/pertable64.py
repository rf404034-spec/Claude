"""Per-film tables in an X-Processor 5 (AArch64) firmware, matched against X-T4's (18 films).
XP5 tables have 22 films: X-T4's 9 colour films, then NN, RA and 2 reserved slots, then the same 9 B&W.

Usage: py -I pertable64.py <x4 obj6> <x4 flash.bin> <xp5 section> <xp5 base> <xp5 DAT> <xp5 cfg base in DAT> <lo> <hi>
"""
import struct
import sys
from pathlib import Path

INV = bytes(255 - i for i in range(256))
X4_BASE, X4_CFG = 0x1E0F000, 0xC0274


def arm_consts(d, base):
    w = struct.unpack_from(f'<{len(d) // 4}I', d)
    out, last = set(), {}
    for i, x in enumerate(w):
        k = x & 0x0FF00000
        if (x >> 28) not in (0, 1, 0xE) or k not in (0x03000000, 0x03400000):
            continue
        rd, v = (x >> 12) & 0xF, ((x >> 4) & 0xF000) | (x & 0xFFF)
        if k == 0x03000000:
            last[rd] = (i, v)
        elif rd in last and i - last[rd][0] <= 8:
            out.add((v << 16) | last[rd][1])
    return out


def a64_consts(d, base):
    w = struct.unpack_from(f'<{len(d) // 4}I', d)
    out = {}
    for i, x in enumerate(w):
        if (x & 0x9F000000) != 0x90000000:
            continue
        rd = x & 31
        imm = ((((x >> 5) & 0x7FFFF) << 2) | ((x >> 29) & 3)) << 12
        if imm & (1 << 32):
            imm -= 1 << 33
        page = ((base + 4 * i) & ~0xFFF) + imm
        for j in range(i + 1, min(i + 8, len(w))):
            y = w[j]
            if (y & 0xFF800000) == 0x91000000 and ((y >> 5) & 31) == rd:
                out.setdefault(page + (((y >> 10) & 0xFFF) << (12 if (y >> 22) & 1 else 0)), base + 4 * i)
                break
    return out


def table(d, base, area, addr, n):
    if addr % 4 or not 0 <= addr - base <= len(d) - 4 * n:
        return None
    w = list(struct.unpack_from(f'<{n}I', d, addr - base))
    if not all(x < 0x80000 for x in w):
        return None
    return w, [area[x] for x in w]


def main():
    x4o = Path(sys.argv[1]).read_bytes()
    x4a = Path(sys.argv[2]).read_bytes()[X4_CFG:X4_CFG + 0x80000]
    so, sb = Path(sys.argv[3]).read_bytes(), int(sys.argv[4], 0)
    cfg = int(sys.argv[6], 0)
    sa = Path(sys.argv[5]).read_bytes()[cfg:cfg + 0x80000].translate(INV)
    lo, hi = int(sys.argv[7], 0), int(sys.argv[8], 0)
    xt = {}
    for c in arm_consts(x4o, X4_BASE):
        t = table(x4o, X4_BASE, x4a, c, 18)
        if t and len(set(t[1])) > 1:
            xt[c] = t
    refs = {a: code for a, code in a64_consts(so, sb).items() if lo <= a < hi}
    print(f'X-T4 tables {len(xt)}, XP5 referenced addresses in range {len(refs)}')
    for a in sorted(refs):
        t = table(so, sb, sa, a, 22)
        if not t:
            continue
        g, gv = t
        gr = g[:9] + g[13:]
        pat = [gr.index(v) for v in gr]
        for xc, (x, xv) in xt.items():
            if [x.index(v) for v in x] == pat and gv[:9] == xv[:9] and gv[13:] == xv[9:]:
                print(f'XP5 0x{a:08x} (code 0x{refs[a]:08x}) ~ X-T4 0x{xc:08x}: NN {gv[9]} RA {gv[10]} slots {gv[11:13]} '
                      f'| NN@cfg 0x{g[9]:05x} RA@cfg 0x{g[10]:05x} | colour {xv[:7]} CN,EBB {xv[7]},{xv[8]} | B&W {xv[9:]}')
                break


if __name__ == '__main__':
    main()
