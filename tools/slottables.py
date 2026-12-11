"""Row-indexed parameter tables: code does  T = movw/movt;  i = (id - 1) * N + col;  ldr r0, [T, i, lsl #2].
Pairs the X-T4 and GFX100S tables in code order and compares the rows that NN's slots use.

Usage: <venv python> -I slottables.py <x4 obj> <x4 base> <x4 flash> <x4 code lo> <x4 code hi>
                                      <gfx obj> <gfx base> <gfx flash> <gfx code lo> <gfx code hi>
"""
import struct
import sys
from pathlib import Path

import capstone

CFG = 0xC0274
MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)


def find_tables(obj, base, lo, hi):
    insns, pos = [], lo
    while pos < hi:
        chunk = list(MD.disasm_lite(obj[pos - base:hi - base], pos))
        if not chunk:
            pos += 4
            continue
        insns.extend(chunk)
        pos = chunk[-1][0] + chunk[-1][1] + 4
    out, movw, imm = [], {}, {}
    for k, (a, _, mn, op) in enumerate(insns):
        if mn.startswith('mov') and not mn.startswith(('movw', 'movt')) and ', #' in op:
            r, v = op.split(', #')
            try:
                imm[r] = int(v, 0)
            except ValueError:
                pass
        if mn.startswith('movw'):
            r, v = op.split(', #')
            movw[r] = int(v, 0)
        elif mn.startswith('movt'):
            r, v = op.split(', #')
            if r not in movw:
                continue
            t = (int(v, 0) << 16) | movw[r]
            win = insns[k + 1:k + 10]
            mla = [o for _, _, m, o in win if m.startswith('mla')]
            ldr = [o for _, _, m, o in win if m.startswith('ldr') and f'[{r}, ' in o and 'lsl #2' in o]
            if mla and ldr:
                mul = mla[0].split(', ')[1]
                n = imm.get(mul)
                for _, _, m, o in win:                 # a mov #N inside the window wins
                    if m.startswith('mov') and o.startswith(mul + ', #'):
                        n = int(o.split('#')[1], 0)
                out.append((a, t, n))
    return out


def rows(obj, base, flash, t, n, ids):
    res = {}
    for s in ids:
        a = t - base + (s - 1) * n * 4
        if a < 0 or a + 4 * n > len(obj):
            continue
        w = struct.unpack_from(f'<{n}I', obj, a)
        if not all(x < 0x80000 for x in w):
            continue
        res[s] = b''.join(flash[CFG + x:CFG + x + 2] for x in w)
    return res


def main():
    xa = sys.argv[1:6]
    ga = sys.argv[6:11]
    xo, go = Path(xa[0]).read_bytes(), Path(ga[0]).read_bytes()
    xb, gb = int(xa[1], 0), int(ga[1], 0)
    xf, gf = Path(xa[2]).read_bytes(), Path(ga[2]).read_bytes()
    xt = find_tables(xo, xb, int(xa[3], 0), int(xa[4], 0))
    gt = find_tables(go, gb, int(ga[3], 0), int(ga[4], 0))
    print(f'tables: X-T4 {len(xt)}  GFX {len(gt)}')
    nn = [111, 113, 114, 115, 116, 118, 119, 120]
    other = list(range(1, 106))
    xrows = {}
    for _, x, xn in xt:
        if xn and 0 < xn < 200 and (x, xn) not in xrows:
            xrows[(x, xn)] = rows(xo, xb, xf, x, xn, other + nn)
    done = set()
    for _, g, gn in gt:
        if not gn or not 0 < gn < 200 or g in done:
            continue
        done.add(g)
        gr = rows(go, gb, gf, g, gn, other + nn)
        best, score = None, 0
        for (x, xn), xr in xrows.items():
            if xn != gn:
                continue
            sc = sum(1 for s in other if s in gr and s in xr and gr[s] == xr[s] and any(gr[s]))
            if sc > score:
                best, score = x, sc
        valid = sum(1 for s in other if s in gr and any(gr[s]))
        if best is None or score < max(3, valid // 2):
            print(f'GFX 0x{g:08x} N={gn:3d}: no X-T4 match (best {score}/{valid})')
            continue
        xr = xrows[(best, gn)]
        diff = [s for s in nn if s in gr and (s not in xr or xr[s] != gr[s])]
        nonzero = [s for s in nn if s in gr and any(gr[s])]
        films = {'PRO': (1, 3, 4, 5), 'VEL': (6, 8, 9, 10), 'AST': (11, 13, 14, 15), 'r4': (16, 18, 19, 20),
                 'r5': (21, 23, 24, 25), 'r6': (26, 28, 29, 30), 'r7': (31, 33, 34, 35), 'CN': (81, 83, 84, 85),
                 'EBB': (101, 103, 104, 105), 'BW': (36, 38, 39, 40)}
        xr2 = rows(xo, xb, xf, best, gn, [s for v in films.values() for s in v])
        gr2 = rows(go, gb, gf, g, gn, [s for v in films.values() for s in v])
        verdict = ' '.join(f'{k}:{"=" if all(xr2.get(s) == gr2.get(s) for s in v) else "x"}' for k, v in films.items())
        def gap(k):
            d = [abs(a - b) for s in films[k] if xr2.get(s) and gr2.get(s)
                 for a, b in zip(struct.unpack(f'<{gn}h', xr2[s][::2] + xr2[s][1::2])[:0] or xr2[s], gr2[s]) if a != b]
            return f'{k} {len(d)}B max{max(d) if d else 0}'
        print(f'GFX 0x{g:08x} N={gn:3d}: same-as-X-T4: {verdict} | diffs: {gap("CN")}, {gap("EBB")}, {gap("PRO")}')


if __name__ == '__main__':
    main()
