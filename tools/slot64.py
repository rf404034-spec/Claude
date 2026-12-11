"""Compare NN's slot rows (profile ids 27/28 -> slots 111-120) across X-T4 (proxy for X-E4), GFX100S and X-M5.
X-T4 and GFX tables come from ARM code (MOVW/MOVT), X-M5 tables from AArch64 code (ADRP+ADD).
Each X-T4 row-indexed table is paired with the GFX and X-M5 table whose rows 1-105 match it best.

Usage: <venv python> -I slot64.py [folder with the unpacked X-T4 / GFX100S / X-M5 objects; default work/slot64]
"""
import struct
import sys
from pathlib import Path

import capstone

S = Path(sys.argv[1] if len(sys.argv) > 1 else 'work/slot64')
INV = bytes(255 - i for i in range(256))
NN = [111, 113, 114, 115, 116, 118, 119, 120]
OTHER = list(range(1, 106))


def arm_tables(obj, base, lo, hi):
    """(table, N) for: movw/movt rT; ... mla ...; ldr r0, [rT, rX, lsl #2] with N from a nearby mov #N."""
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    insns, pos = [], lo
    while pos < hi:
        ch = list(md.disasm_lite(obj[pos - base:hi - base], pos))
        if not ch:
            pos += 4
            continue
        insns += ch
        pos = ch[-1][0] + ch[-1][1] + 4
    out, movw = set(), {}
    for k, (a, _, mn, op) in enumerate(insns):
        if mn.startswith('movw'):
            r, v = op.split(', #'); movw[r] = int(v, 0)
        elif mn.startswith('movt'):
            r, v = op.split(', #')
            if r not in movw:
                continue
            t = (int(v, 0) << 16) | movw[r]
            win = insns[max(0, k - 6):k + 10]
            mla = [o for _, _, m, o in win if m.startswith('mla')]
            if not mla:
                continue
            mul = mla[0].split(', ')[1]
            for _, _, m, o in win:
                if m.startswith('mov') and o.startswith(mul + ', #'):
                    out.add((t, int(o.split('#')[1], 0)))
    return out


def a64_refs(obj, base, lo, hi):
    w = struct.unpack_from(f'<{len(obj) // 4}I', obj)
    out = set()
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
                v = page + (((y >> 10) & 0xFFF) << (12 if (y >> 22) & 1 else 0))
                if lo <= v < hi:
                    out.add(v)
                break
    return out


def rows(obj, base, area, t, n, ids):
    res = {}
    for s in ids:
        a = t - base + (s - 1) * n * 4
        if a < 0 or a + 4 * n > len(obj):
            return {}
        w = struct.unpack_from(f'<{n}I', obj, a)
        if not all(x < 0x80000 for x in w):
            continue
        res[s] = b''.join(area[x:x + 2] for x in w)
    return res


def best(cands, obj, base, area, n, ref):
    top, score = None, 0
    for c in cands:
        r = rows(obj, base, area, c, n, OTHER[:12])
        sc = sum(1 for s in OTHER[:12] if s in r and r[s] == ref.get(s))
        if sc < 6:
            continue
        r = rows(obj, base, area, c, n, OTHER)
        sc = sum(1 for s in OTHER if s in r and r[s] == ref.get(s) and any(r[s]))
        if sc > score:
            top, score = c, sc
    return top, score


def main():
    x4o = (S / 'work/xt4/obj_05c0000.bin').read_bytes(); x4a = (S / 'work/xt4/flash.bin').read_bytes()[0xC0274:]
    gfo = (S / 'work/gfx100s/obj_0620000.bin').read_bytes(); gfa = (S / 'work/gfx100s/flash.bin').read_bytes()[0xC0274:]
    mo = (S / 'work/xm5/recording-app.bin').read_bytes()
    ma = (S / 'fw/xm5-130/FWUP0034.DAT').read_bytes()[0x6602BC:0x6602BC + 0x80000].translate(INV)
    xt = sorted(arm_tables(x4o, 0x1E0F000, 0x02083000, 0x02090000))
    gt = [t for t, _ in arm_tables(gfo, 0x1F28000, 0x021919BC, 0x0219E9BC)]
    mt = a64_refs(mo, 0x2D9B000, 0x38A0000, 0x3900000)
    print(f'X-T4 row tables {len(xt)}, GFX {len(gt)}, X-M5 candidate addresses {len(mt)}')
    for t, n in xt:
        if not 0 < n < 100:
            continue
        ref = rows(x4o, 0x1E0F000, x4a, t, n, OTHER + NN)
        if sum(1 for s in OTHER if any(ref.get(s, b''))) < 10:
            continue
        m, ms = best(mt, mo, 0x2D9B000, ma, n, ref)
        g, gs = best(gt, gfo, 0x1F28000, gfa, n, ref)
        if not m:
            print(f'X-T4 0x{t:08x} N={n:2d}: no X-M5 match')
            continue
        mr = rows(mo, 0x2D9B000, ma, m, n, NN)
        gr = rows(gfo, 0x1F28000, gfa, g, n, NN) if g else {}
        x4_vs_m = sum(1 for s in NN if mr.get(s) == ref.get(s))
        m_nonzero = sum(1 for s in NN if any(mr.get(s, b'')))
        m_vs_g = sum(1 for s in NN if g and mr.get(s) == gr.get(s))
        print(f'X-T4 0x{t:08x} N={n:2d} ~ X-M5 0x{m:08x} ({ms}/105) ~ GFX {("0x%08x" % g) if g else "-":10}: '
              f'NN rows non-zero in X-M5 {m_nonzero}/8, X-M5 = X-T4 {x4_vs_m}/8, X-M5 = GFX {m_vs_g}/8')


if __name__ == '__main__':
    main()
