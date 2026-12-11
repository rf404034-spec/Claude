"""Data-level checks of the add card (build_add.py output, after test_add.py has written sim_ra.bin / sim_nn.bin).

1. Byte audit: every byte of ffboot.bin that differs from FujiMod's stock ffboot.bin lies inside a patch listed in
   build-log.json; ffinit.bin differs only in the CRC word, which matches ffboot.bin.
2. REALA ACE chosen (sim_ra.bin): film 0 reads exactly what X-M5 1.30 reads for REALA ACE.
   NOSTALGIC Neg. chosen (sim_nn.bin): film 7 reads exactly what X-M5 1.30 reads for NOSTALGIC Neg.
3. Stock films: every film the choice does not touch reads exactly what stock X-E4 2.01 reads (profile descriptors
   and ids, 2-D slot rows, parameter records of kinds 0-3, matrix id and values); in the card as booted, all 18 do.

Usage: <venv python> -I verify_add.py <add card dir> <fujimod dir> <FWUP0026.DAT> <xm5 recording-app> <xm5 camera-app> <FWUP0034.DAT>
Writes the report to <add card dir>/verify.txt as well.
"""
import importlib.util
import json
import struct
import sys
import zlib
from pathlib import Path

import numpy as np

_s = importlib.util.spec_from_file_location('verify_rann', Path(__file__).with_name('verify_rann.py'))
vr = importlib.util.module_from_spec(_s)
_s.loader.exec_module(vr)

E = vr.E
FILMS = E['films']
NN_RECORDS = (116, 118, 119)
UNUSED_MATRIX_ROWS = (18, 20)


def patch_ranges(log):
    out = []
    for p in log['patches']:
        a = int(p['ram'], 16)
        if 'bytes' in p:
            n = p['bytes']
        elif 'old' in p:
            n = 4
        elif 'kind-0 record' in p['what']:
            n = 80
        else:
            raise SystemExit(f'unknown patch entry {p}')
        out.append((a, a + n, p['what']))
    return out


def stock_compare(name, cand, er_c, stock, er_s, films, out):
    """Every value the listed films read on the candidate vs stock X-E4. Returns (identical, compared)."""
    same = n = 0
    bad = []
    for f in films:
        fs = fn = 0
        for m in range(12):                                   # descriptors as stored, then what the camera reads
            a = cand.w(E['profile'] + (m * FILMS + f) * 4)
            b = stock.w(E['profile'] + (m * FILMS + f) * 4)
            fs += a == b; fn += 1
            ta, tb = cand.profile(f, m), stock.profile(f, m)
            fs += 3 * (ta == tb); fn += 3
            for p in sorted(set(ta) | set(tb)):
                sa, sb = cand.slots(p), stock.slots(p)
                fs += sum(x == y for x, y in zip(sa, sb)); fn += 7
                for s in sorted({x for x in sa + sb if x}):
                    for k in range(4):
                        ra, rb = er_c[k].get(s), er_s[k].get(s)
                        if ra is None and rb is None:
                            continue
                        fn += 40
                        if ra is not None and rb is not None:
                            fs += sum(x == y for x, y in zip(struct.unpack('<40H', ra), struct.unpack('<40H', rb)))
        fs += cand.w(E['film_matrix'] + f * 4) == stock.w(E['film_matrix'] + f * 4); fn += 1
        (ma, va), (mb, vb) = cand.matrix(f), stock.matrix(f)
        fs += (ma == mb) + sum(x == y for x, y in zip(va, vb)); fn += 10
        if fs != fn:
            bad.append((f, fs, fn))
        same += fs; n += fn
    out(f'== {name}: films {films[0]}-{films[-1]} except the chosen one' if len(films) < FILMS else f'== {name}: all {FILMS} films')
    out(f'  {same}/{n} values identical to stock X-E4' + (f'; DIFFERENT: {bad}' if bad else ''))
    return same, n


def main():
    card, fm = Path(sys.argv[1]), Path(sys.argv[2])
    lines = []

    def out(s=''):
        print(s)
        lines.append(s)

    log = json.loads((card / 'build-log.json').read_text(encoding='utf-8'))
    stock_img = (fm / 'ffboot.bin').read_bytes()
    booted = (card / 'ffboot.bin').read_bytes()
    states = {'card as booted': booted,
              'REALA ACE chosen': (card / 'sim_ra.bin').read_bytes(),
              'NOSTALGIC Neg. chosen': (card / 'sim_nn.bin').read_bytes()}
    fails = []

    # ---- 1. byte audit ---------------------------------------------------------------------------------------
    out('== byte audit: card ffboot.bin vs FujiMod stock ffboot.bin')
    if len(booted) != len(stock_img):
        fails.append('ffboot size')
    diff = np.nonzero(np.frombuffer(booted, np.uint8) != np.frombuffer(stock_img, np.uint8))[0]
    ranges = patch_ranges(log)
    covered = np.zeros(len(booted), bool)
    for a, b, _ in ranges:
        covered[a:b] = True
    outside = diff[~covered[diff]]
    out(f'  {len(diff)} bytes differ, in {len(ranges)} logged patches; outside every patch: {len(outside)}'
        + (f' (first at {int(outside[0]):#x})' if len(outside) else ''))
    if len(outside):
        fails.append('bytes outside patches')
    main_code = [(a, w) for a, b, w in ranges if 0x01021000 <= a < 0x013DA000]
    out(f'  patches inside main code [0x1021000, 0x13DA000): {[(hex(a), w) for a, w in main_code]}')
    init_s, init_c = (fm / 'ffinit.bin').read_bytes(), (card / 'ffinit.bin').read_bytes()
    d_init = [i for i in range(len(init_s)) if init_s[i] != init_c[i]] if len(init_s) == len(init_c) else None
    crc = zlib.crc32(booted)
    at = init_c.find(struct.pack('<III', 0, len(booted), crc))
    ok_init = d_init is not None and at >= 0 and all(at + 8 <= i < at + 12 for i in d_init)
    out(f'  ffinit.bin: {len(d_init) if d_init is not None else "size differs"} bytes differ, all in the CRC word at '
        f'{at + 8:#x}; CRC {crc:#010x} matches ffboot.bin: {"yes" if ok_init else "NO"}')
    if not ok_init:
        fails.append('ffinit')

    # ---- the readers ---------------------------------------------------------------------------------------
    vt, vbase, vlen = int(log['layout']['vtable'], 16), int(log['vbase'], 16), log['vtable_len']
    ecfg = vr.e_cfg(sys.argv[3])
    xm5, mr = vr.load_xm5(*sys.argv[4:7])
    stock = vr.FW(stock_img, 0, ecfg, E, {7})
    er_s = vr.e_records(stock_img)
    fw = {k: (vr.FW(img, 0, vr.VCfg(ecfg, vbase, img[vt:vt + vlen]), E, {7}), vr.e_records(img)) for k, img in states.items()}
    out(f'(cfg reader: {vlen} virtual bytes at {vbase:#x}, table at {vt:#x})')

    # ---- 2. RA / NN vs X-M5 --------------------------------------------------------------------------------
    base = vr.chart()
    for (name, state, fe, fmid) in (('REALA ACE', 'REALA ACE chosen', 0, 10),
                                    ('NOSTALGIC Neg.', 'NOSTALGIC Neg. chosen', 7, 9)):
        xe4, er = fw[state]
        same, n = vr.compare_film(name, xe4, fe, er, xm5, fmid, mr, base, out)
        if same != n:
            fails.append(name)

    # ---- 3. stock films --------------------------------------------------------------------------------------
    for state, skip in (('card as booted', None), ('REALA ACE chosen', 0), ('NOSTALGIC Neg. chosen', 7)):
        xe4, er = fw[state]
        same, n = stock_compare(state, xe4, er, stock, er_s, [f for f in range(FILMS) if f != skip], out)
        if same != n:
            fails.append(f'stock films, {state}')

    # what the unconditional data patches touch: no stock film may use them
    mids = sorted({stock.matrix(f)[0] for f in range(FILMS)})
    pids = sorted({p for f in range(FILMS) for m in range(12) for p in stock.profile(f, m)} |
                  {p for f in range(FILMS) for m in range(12)
                   for p in stock.cfg[stock.w(E['profile'] + (m * FILMS + f) * 4):][:3]})
    used_slots = sorted({s for p in pids for s in stock.slots(p) if s})
    rows_hit = [r for r in UNUSED_MATRIX_ROWS if r + 1 in mids]
    recs_hit = [r for r in NN_RECORDS if r in used_slots]
    out('== unconditional data patches vs stock use')
    out(f'  matrix ids used by stock films: {mids}; patched rows {UNUSED_MATRIX_ROWS} (ids 19, 21) used: {rows_hit or "none"}')
    out(f'  slots reachable from any stock film / mode / byte: {len(used_slots)}; patched kind-0 records '
        f'{NN_RECORDS} among them: {recs_hit or "none"}')
    if rows_hit or recs_hit:
        fails.append('unconditional patches reach stock films')

    out('FAILED: ' + ', '.join(fails) if fails else 'all data checks passed')
    (card / 'verify.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
