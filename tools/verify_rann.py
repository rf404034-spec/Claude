"""Data-level check: what X-E4 (patched image) reads for the RA / NN slots vs what X-M5 reads for RA / NN.

Simulates the lookup chain on both firmwares:
  film -> profile triplets (12 modes) -> 2-D slot rows (7 columns) -> parameter records (kinds 0-3)
  film -> matrix id -> 9 matrix values
and reports every value compared. It also converts matrix approximations to CIEDE2000 on a
synthetic colour chart (linear sRGB, PROVIA tone not modelled).

Usage: py -I verify_rann.py <patched ffboot.bin> <FWUP0026.DAT> <xm5 recording-app> <xm5 camera-app> <FWUP0034.DAT>
"""
import colorsys
import importlib.util
import json
import struct
import sys
from pathlib import Path

import numpy as np

_s = importlib.util.spec_from_file_location('cc', Path(__file__).with_name('colorcheck.py'))
cc = importlib.util.module_from_spec(_s)
_s.loader.exec_module(cc)

E = dict(profile=0x024ED504, films=18, matrix=0x024EDA54, film_matrix=0x024EDEB0, two_d=0x024E7DE8,
         lists={0: (0x0169F610, 0x0169B458), 1: (0x0169F604, 0x01693FDC), 2: (0x0169F60C, 0x01697F84), 3: (0x0169F608, 0x01695FB0)})
M = dict(profile=0x38BDA88, films=22, matrix=0x38BE8A8, film_matrix=0x38BED08, two_d=0x38B1E98,
         lists={0: 0x1DF0F78, 1: 0x1DE7A80, 2: 0x1DECBE0, 3: 0x1DEA330})
M_BASE, M_CAM = 0x2D9B000, 0x11C1000


class VCfg:
    """cfg bytes plus a card's virtual offsets: vbase + k reads table[k] (what the card's reader hook serves)."""

    def __init__(s, real, vbase=None, table=b''):
        s.real, s.vbase, s.table = real, vbase, table

    def __getitem__(s, k):
        if isinstance(k, slice):
            return bytes(s[i] for i in range(k.start, k.stop))
        if s.vbase is not None and s.vbase <= k < s.vbase + len(s.table):
            return s.table[k - s.vbase]
        return s.real[k]


class FW:
    def __init__(s, img, base, cfg, t, three):
        s.img, s.base, s.cfg, s.t, s.three = img, base, cfg, t, three

    def w(s, a):
        return struct.unpack_from('<I', s.img, a - s.base)[0]

    def profile(s, film, mode):
        o = s.w(s.t['profile'] + (mode * s.t['films'] + film) * 4)
        return tuple(s.cfg[o:o + 3]) if film in s.three else (s.cfg[o],) * 3

    def matrix(s, film):
        mid = s.cfg[s.w(s.t['film_matrix'] + film * 4)]
        vals = []
        for k in range(9):
            o = s.w(s.t['matrix'] + ((mid - 1) * 9 + k) * 4)
            v = s.cfg[o] | s.cfg[o + 1] << 8
            vals.append(v - 8192 if v >= 4096 else v)
        return mid, vals

    def slots(s, pid):
        if not 0 < pid <= 0x7F:
            return (0,) * 7
        return tuple(s.cfg[s.w(s.t['two_d'] + ((pid - 1) * 7 + c) * 4)] for c in range(7))


def e_records(img):
    out = {}
    for k, (cnt, rec) in E['lists'].items():
        n = struct.unpack_from('<I', img, cnt)[0]
        out[k] = {struct.unpack_from('<I', img, rec + i * 0x54)[0]: img[rec + i * 0x54 + 4:rec + i * 0x54 + 84] for i in range(n)}
    return out


def m_records(cam):
    out = {}
    for k, start in M['lists'].items():
        recs, a = {}, start - M_CAM
        while True:
            rid = struct.unpack_from('<I', cam, a)[0]
            if rid > 300 or rid in recs or (recs and rid == 0):
                break
            recs[rid] = cam[a + 4:a + 84]
            a += 0x54
        out[k] = recs
    return out


def chart():
    h, w = 120, 360
    img = np.zeros((h, w, 3))
    for i in range(h):
        for j in range(w):
            img[i, j] = colorsys.hsv_to_rgb(j / w, 0.2 + 0.7 * i / h, 0.3 + 0.6 * i / h)
    return img


def e_cfg(fwup26):
    return bytes(255 - x for x in open(fwup26, 'rb').read()[0xC0274:0xC0274 + 0x80000])


def load_xm5(recording, camera, fwup34):
    """X-M5 1.30: (FW, parameter records by kind)."""
    mo, cam = open(recording, 'rb').read(), open(camera, 'rb').read()
    mcfg = bytes(255 - x for x in open(fwup34, 'rb').read()[0x6602BC:0x6602BC + 0x80000])
    return FW(mo, M_BASE, mcfg, M, {7, 9, 10}), m_records(cam)


def compare_film(name, xe4, fe, er, xm5, fm, mr, base, out=print):
    """Every value film fe reads on X-E4 vs film fm on X-M5. Returns (identical, compared)."""
    out(f'== {name}: X-E4 film {fe} vs X-M5 film {fm}')
    same = n = 0
    trip_e = [xe4.profile(fe, m) for m in range(12)]
    trip_m = [xm5.profile(fm, m) for m in range(12)]
    ok = trip_e == trip_m
    out(f'  profile ids, 12 modes x 3: {"identical" if ok else "DIFF"}  {trip_e[0]} ... {trip_e[5]}')
    same += 36 * ok; n += 36
    ids = sorted({p for t in trip_e + trip_m for p in t})
    two_ok = all(xe4.slots(p) == xm5.slots(p) for p in ids)
    out(f'  2-D slot rows for ids {ids}: {"identical" if two_ok else "DIFF"}')
    same += 7 * len(ids) * two_ok; n += 7 * len(ids)
    slots = sorted({s for p in ids for s in xm5.slots(p) if s})
    rec_same = rec_n = 0
    missing = []
    for k in range(4):
        for s in slots:
            a, b = er[k].get(s), mr[k].get(s)
            if a is None and b is None:
                continue
            rec_n += 40
            if a == b:
                rec_same += 40
            elif a is None or b is None:
                missing.append((k, s, 'X-E4' if a is None else 'X-M5'))
            else:
                va, vb = struct.unpack('<40H', a), struct.unpack('<40H', b)
                rec_same += sum(1 for x, y in zip(va, vb) if x == y)
    out(f'  parameter records (slots {slots}): {rec_same}/{rec_n} values identical'
        + (f'; present in only one firmware: {missing}' if missing else ''))
    same += rec_same; n += rec_n
    mid_e, me = xe4.matrix(fe)
    mid_m, mm = xm5.matrix(fm)
    msame = sum(1 for a, b in zip(me, mm) if a == b)
    out(f'  matrix id {mid_e} vs {mid_m}; values identical {msame}/9; X-E4 {me}  X-M5 {mm}')
    same += msame; n += 9
    rel = (np.array(me, float).reshape(3, 3) / 1024) @ np.linalg.inv(np.array(mm, float).reshape(3, 3) / 1024)
    de = cc.de2000(cc.lab(cc.enc(cc.lin(base) @ rel.T)), cc.lab(base))
    out(f'  matrix approximation as colour difference: mean dE2000 {de.mean():.3f}, max {de.max():.3f}')
    out(f'  total: {same}/{n} values identical ({100 * same / n:.2f}%)')
    return same, n


def main():
    e_img = open(sys.argv[1], 'rb').read()
    ecfg = e_cfg(sys.argv[2])
    if struct.unpack_from('<I', e_img, 0x01272730)[0] >> 24 == 0xEA:        # reader hooked: the build log says how
        log = json.loads(Path(sys.argv[1]).with_name('build-log.json').read_text(encoding='utf-8'))
        vbase, vt, n = int(log['vbase'], 16), int(log['layout']['vtable'], 16), log['vtable_len']
        ecfg = VCfg(ecfg, vbase, e_img[vt:vt + n])
        print(f'(reader hook: {n} virtual bytes at {vbase:#x}, table at {vt:#x})')
    xm5, mr = load_xm5(*sys.argv[3:6])
    xe4 = FW(e_img, 0, ecfg, E, {7})
    er = e_records(e_img)
    base = chart()
    total_same = total = 0
    for name, fe, fm in (('REALA ACE', 1, 10), ('NOSTALGIC Neg.', 7, 9)):
        same, n = compare_film(name, xe4, fe, er, xm5, fm, mr, base)
        total_same += same; total += n
    print(f'== overall {total_same}/{total} identical ({100 * total_same / total:.2f}%)')


if __name__ == '__main__':
    main()
