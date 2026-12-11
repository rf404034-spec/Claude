"""Pair X-E4 2.01 and X-M5 1.30 film-parameter tables and compare what RA and NN read.

Both firmwares keep film parameters in a raw parameter area ("cfg"); code tables hold
cfg offsets ("descriptors"). Chain: profile id -> 2-D slot table (7 columns) -> slot row
-> row-indexed slot tables (N cells per row, 2-byte values compared).

X-E4: one RAM image (file offset = RAM address).   X-M5: recording-app at 0x2D9B000.
Usage: py -I nnmap.py <xe4 ram image> <FWUP0026.DAT> <xm5 recording-app.bin> <FWUP0034.DAT> [json out]
"""
import json
import struct
import sys

import capstone

E_CFG_DAT, M_CFG_DAT = 0xC0274, 0x6602BC
E_2D = 0x024E7DE8                    # X-E4 2-D table (get_id 0x01FEB7F0), 7 columns, ids from 1
M_BASE = 0x2D9B000
E_CODE = (0x01FC0000, 0x02010000)    # X-E4 code that indexes slot tables
M_DATA = (0x38A0000, 0x3900000)      # X-M5 data window holding slot tables


def cfg_of(dat, off):
    return bytes(255 - x for x in dat[off:off + 0x80000])


def arm_tables(img, lo, hi):
    """(table, N) from movw/movt rT; ...; mla with a mov #N multiplier nearby (ARM)."""
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    insns, pos = [], lo
    while pos < hi:
        ch = list(md.disasm_lite(img[pos:hi], pos))
        if not ch:
            pos += 4
            continue
        insns += ch
        pos = ch[-1][0] + ch[-1][1] + 4
    out, movw = set(), {}
    for k, (a, _, mn, op) in enumerate(insns):
        if mn.startswith('movw') and ', #' in op:
            r, v = op.split(', #'); movw[r] = int(v, 0)
        elif mn.startswith('movt') and ', #' in op:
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


def desc_row(img, base, cfg, t, n, row, width=2):
    """Values of 1-based row `row` of a descriptor table with n cells, or None if not descriptors."""
    a = t - base + (row - 1) * n * 4
    if a < 0 or a + 4 * n > len(img):
        return None
    w = struct.unpack_from(f'<{n}I', img, a)
    if not all(x < 0x80000 - width for x in w):
        return None
    return tuple(int.from_bytes(cfg[x:x + width], 'little') for x in w)


def find_m_2d(mo, mcfg, e_rows):
    """Locate X-M5's 2-D table: 7-column descriptor rows whose bytes match X-E4 rows 1..20."""
    words = struct.unpack_from(f'<{len(mo) // 4}I', mo)
    want = [v for r in range(1, 21) for v in e_rows[r]]
    best = (0, None)
    for i in range(len(words) - 140):
        if words[i] >= 0x80000 or mcfg[words[i]] != want[0]:
            continue
        w = words[i:i + 140]
        if not all(x < 0x80000 for x in w):
            continue
        score = sum(1 for x, v in zip(w, want) if mcfg[x] == v)
        if score > best[0]:
            best = (score, M_BASE + 4 * i)
    return best


def main():
    e_img = open(sys.argv[1], 'rb').read()
    ecfg = cfg_of(open(sys.argv[2], 'rb').read(), E_CFG_DAT)
    mo = open(sys.argv[3], 'rb').read()
    mcfg = cfg_of(open(sys.argv[4], 'rb').read(), M_CFG_DAT)
    report = {}

    e2d = {r: desc_row(e_img, 0, ecfg, E_2D, 7, r, 1) for r in range(1, 41)}
    score, m2d_addr = find_m_2d(mo, mcfg, e2d)
    print(f'X-M5 2-D table at 0x{m2d_addr:08x} (rows 1-20 match {score}/140)')
    m2d = {r: desc_row(mo, M_BASE, mcfg, m2d_addr, 7, r, 1) for r in range(1, 41)}
    print('id   X-E4 slots                      X-M5 slots')
    for r in range(1, 31):
        print(f'{r:3}  {str(e2d[r]):30}  {str(m2d[r]):30} {"" if e2d[r] == m2d[r] else "DIFF"}')
    report['2d'] = {'xm5_addr': m2d_addr, 'xe4': e2d, 'xm5': m2d}

    et = sorted(arm_tables(e_img, *E_CODE))
    mt = sorted(a64_refs(mo, M_BASE, *M_DATA))
    print(f'X-E4 row tables found: {len(et)}, X-M5 candidate addresses: {len(mt)}')
    provia_slots = sorted({s for s in m2d[1] if s})
    nn_slots = sorted({s for r in (27, 28, 29) for s in (m2d[r] or ()) if s})
    print('PROVIA (id 1) slots', provia_slots, ' NN (ids 27-29) slots', nn_slots)
    tables = []
    for t, n in et:
        if not 0 < n < 64:
            continue
        ref = {s: desc_row(e_img, 0, ecfg, t, n, s) for s in range(1, 106)}
        if sum(1 for v in ref.values() if v and any(v)) < 10:
            continue
        best, bscore = None, 0
        for c in mt:
            sc = sum(1 for s in range(1, 13) if ref[s] is not None and desc_row(mo, M_BASE, mcfg, c, n, s) == ref[s])
            if sc < 6:
                continue
            sc = sum(1 for s in range(1, 106) if ref[s] is not None and any(ref[s]) and desc_row(mo, M_BASE, mcfg, c, n, s) == ref[s])
            if sc > bscore:
                best, bscore = c, sc
        if not best:
            print(f'X-E4 0x{t:08x} N={n:2}: no X-M5 match')
            continue
        e_rows_exist = max(s for s in range(1, 130) if desc_row(e_img, 0, ecfg, t, n, s) is not None and
                           all(desc_row(e_img, 0, ecfg, t, n, k) is not None for k in range(1, s + 1)))
        pv_same = all(desc_row(e_img, 0, ecfg, t, n, s) == desc_row(mo, M_BASE, mcfg, best, n, s) for s in provia_slots)
        nn_m = {s: desc_row(mo, M_BASE, mcfg, best, n, s) for s in nn_slots}
        nn_e = {s: desc_row(e_img, 0, ecfg, t, n, s) for s in nn_slots}
        nn_same = sum(1 for s in nn_slots if nn_m[s] == nn_e[s])
        print(f'X-E4 0x{t:08x} N={n:2} ~ X-M5 0x{best:08x} ({bscore}/105) rows<= {e_rows_exist:3}  '
              f'PROVIA rows same: {pv_same}  NN rows same in X-E4: {nn_same}/{len(nn_slots)}')
        tables.append({'xe4': t, 'n': n, 'xm5': best, 'score': bscore, 'xe4_rows': e_rows_exist,
                       'provia_same': pv_same, 'nn_xm5': {s: nn_m[s] for s in nn_slots},
                       'nn_xe4': {s: nn_e[s] for s in nn_slots}})
    report['tables'] = tables
    if len(sys.argv) > 5:
        json.dump(report, open(sys.argv[5], 'w'), indent=1, default=str)


if __name__ == '__main__':
    main()
