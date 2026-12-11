"""Build the data-only RA + NN test card for X-E4 2.01 (card boot only, nothing written to the camera).

Velvia slot (film 1) -> REALA ACE, Classic Neg. slot (film 7) -> NOSTALGIC Neg., using X-M5 1.30 data:
  * profile ids: Velvia slot reads PROVIA's descriptors (modes 0-4); CN slot's 3-byte read points at
    cfg bytes (27, 28, 29) in modes 0-4 (modes 5-11 already read 1, 1, 1 like X-M5's NN)
  * matrix: film 1 -> id 21 (row 20), film 7 -> id 19 (row 18); the unused rows' 9 descriptors point at
    cfg words equal to X-M5's values; a value absent from X-E4's cfg is replaced by the nearest
    present value, keeping the row sum where possible (reported)
  * parameter records (main data, kind 0 list): ids 116, 118, 119 get X-M5's 40 values (no stock film uses them)
Only data changes; the ffinit CRC32 is updated.

Usage: <venv python> -I build_rann_card.py <fujimod dir> <FWUP0026.DAT> <xm5 recording-app> <xm5 camera-app> <FWUP0034.DAT> <out dir>
"""
import hashlib
import itertools
import json
import struct
import sys
import zlib
from pathlib import Path

E_CFG, M_CFG = 0xC0274, 0x6602BC
PROFILE, MATRIX, FILM_MATRIX = 0x024ED504, 0x024EDA54, 0x024EDEB0
M_BASE, M_CAM = 0x2D9B000, 0x11C1000
M_MATRIX = 0x38BE8A8
E_KIND0, E_KIND0_COUNT = 0x0169B458, 0x0169F610
M_KIND0 = 0x1DF0F78
NN_RECORDS = (116, 118, 119)


def u32(b, a):
    return struct.unpack_from('<I', b, a)[0]


def find_byte(cfg, v):
    i = cfg.find(bytes([v]))
    assert i >= 0
    return i


def word_index(cfg):
    idx = {}
    for o in range(len(cfg) - 1):
        idx.setdefault(cfg[o] | cfg[o + 1] << 8, o)
    return idx


def enc(v):
    return v & 0x1FFF


def solve_row(target, idx):
    """Exact where possible; otherwise nearest present values, preferring combinations that keep the sum."""
    cands = []
    for v in target:
        if enc(v) in idx:
            cands.append([v])
        else:
            near = sorted((d for d in range(-6, 7) if d and enc(v + d) in idx), key=abs)
            assert near, f'no value near {v} in the X-E4 parameter area'
            cands.append([v + d for d in near[:4]])
    best = None
    for combo in itertools.product(*cands):
        err = sum(abs(a - b) for a, b in zip(combo, target)) + 10 * abs(sum(combo) - sum(target))
        if best is None or err < best[0]:
            best = (err, combo)
    vals = list(best[1])
    # allow re-balancing an exact element to restore the row sum
    diff = sum(target) - sum(vals)
    if diff:
        for k in range(3):
            if vals[k] == target[k] and enc(vals[k] + diff) in idx:
                vals[k] += diff
                break
    return vals, [idx[enc(v)] for v in vals]


def m_row(mo, mcfg, r):
    offs = struct.unpack_from('<9I', mo, M_MATRIX - M_BASE + r * 36)
    v = [(mcfg[o] | mcfg[o + 1] << 8) & 0x1FFF for o in offs]
    return [x - 8192 if x >= 4096 else x for x in v]


def main():
    src, e_dat, m_rec, m_cam, m_dat, out = (Path(p) for p in sys.argv[1:7])
    boot = bytearray((src / 'ffboot.bin').read_bytes())
    init = bytearray((src / 'ffinit.bin').read_bytes())
    ecfg = bytes(255 - x for x in e_dat.read_bytes()[E_CFG:E_CFG + 0x80000])
    mo, cam = m_rec.read_bytes(), m_cam.read_bytes()
    mcfg = bytes(255 - x for x in m_dat.read_bytes()[M_CFG:M_CFG + 0x80000])
    idx = word_index(ecfg)
    log = {'patches': [], 'approximations': []}

    def put(a, new, what):
        log['patches'].append({'ram': hex(a), 'old': hex(u32(boot, a)), 'new': hex(new), 'what': what})
        struct.pack_into('<I', boot, a, new)

    old_crc = zlib.crc32(boot)
    cfg_at = init.find(struct.pack('<III', 0, len(boot), old_crc))
    assert cfg_at > 0

    # RA: profile (Velvia slot reads PROVIA's descriptors in modes 0-4), matrix id 21, row 20
    for m in range(5):
        put(PROFILE + m * 72 + 4, u32(boot, PROFILE + m * 72), f'RA profile mode {m} = PROVIA')
    put(FILM_MATRIX + 4, find_byte(ecfg, 21), 'RA matrix id 21')
    # NN: CN slot 3-byte profile read -> (27, 28, 29) in modes 0-4; matrix id 19
    nn3 = ecfg.find(bytes([27, 28, 29]))
    assert nn3 >= 0
    for m in range(5):
        put(PROFILE + m * 72 + 28, nn3, f'NN profile mode {m} = (27, 28, 29)')
    put(FILM_MATRIX + 28, find_byte(ecfg, 19), 'NN matrix id 19')
    for name, row in (('RA', 20), ('NN', 18)):
        target = m_row(mo, mcfg, row)
        for r3 in range(3):
            tv = target[3 * r3:3 * r3 + 3]
            vals, offs = solve_row(tv, idx)
            for k in range(3):
                put(MATRIX + (row * 9 + 3 * r3 + k) * 4, offs[k], f'{name} matrix row {row} [{r3},{k}] = {vals[k]}')
            if vals != tv:
                log['approximations'].append({'film': name, 'row': r3, 'x_m5': tv, 'used': vals})
    # NN records (kind 0 list)
    count = u32(boot, E_KIND0_COUNT)
    m_recs = {}
    a = M_KIND0 - M_CAM
    while True:
        rid = u32(cam, a)
        if rid > 300 or rid in m_recs or (m_recs and rid == 0):
            break
        m_recs[rid] = cam[a + 4:a + 84]
        a += 0x54
    for i in range(count):
        ra = E_KIND0 + i * 0x54
        rid = u32(boot, ra)
        if rid in NN_RECORDS:
            boot[ra + 4:ra + 84] = m_recs[rid]
            log['patches'].append({'ram': hex(ra + 4), 'what': f'NN kind-0 record {rid} = X-M5 (80 bytes)'})

    new_crc = zlib.crc32(boot)
    struct.pack_into('<I', init, cfg_at + 8, new_crc)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffboot.bin').write_bytes(boot)
    (out / 'ffinit.bin').write_bytes(init)
    log['ffboot_sha256'] = hashlib.sha256(boot).hexdigest()
    log['ffinit_sha256'] = hashlib.sha256(init).hexdigest()
    log['crc32'] = hex(new_crc)
    (out / 'build-log.json').write_text(json.dumps(log, indent=1))
    print(f"{len(log['patches'])} patches; approximations: {log['approximations']}")
    print('ffboot', log['ffboot_sha256'], '\nffinit', log['ffinit_sha256'], 'crc', log['crc32'])


if __name__ == '__main__':
    main()
