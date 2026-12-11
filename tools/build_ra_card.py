"""Build the temporary RA test card for X-E4 2.01 from FujiMod's recovery pair.

Base: FujiMod's ffinit.bin + ffboot.bin (recovery card, camera-proven loader).
Changes: the descriptor patches in ra_patch.json (data only, no code), then
ffinit's config word 2 (CRC32 of ffboot.bin, at ffinit_config + 8) is updated,
exactly as FujiMod's generator writes it for any payload.

Usage: <venv python> -I build_ra_card.py <fujimod dir> <FWUP0026.DAT> <ra_patch.json> <out dir>
"""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

CFG_DAT = 0xC0274          # parameter area (flash 0xC0000), stored inverted in the DAT
PROFILE = 0x024ED504       # profile descriptor table: 12 modes x 18 films x u32 cfg offset
MATRIX = 0x024EDA54        # matrix descriptor array: 31 rows x 9 u32 cfg offsets
FILM_MATRIX = 0x024EDEB0   # per-film matrix-id descriptors (T_A)
PROVIA, VELVIA = 0, 1


def u32(b, a):
    return struct.unpack_from('<I', b, a)[0]


def main():
    src, dat_path, patch_path, out = (Path(p) for p in sys.argv[1:5])
    boot = bytearray((src / 'ffboot.bin').read_bytes())
    init = bytearray((src / 'ffinit.bin').read_bytes())
    dat = dat_path.read_bytes()
    cfg = bytes(255 - b for b in dat[CFG_DAT:CFG_DAT + 0x80000])

    # ffinit config: [0, size, crc32, workspace, mount, open, read, close, data]
    old_crc = zlib.crc32(boot)
    at = init.find(struct.pack('<III', 0, len(boot), old_crc))
    assert at > 0 and init.find(struct.pack('<III', 0, len(boot), old_crc), at + 1) < 0, 'config not unique'
    crc_at = at + 8
    print(f'ffinit config at 0x{at:x}: size 0x{len(boot):08x}, crc32 0x{old_crc:08x}')

    for p in json.loads(patch_path.read_text()):
        a, old, new = (int(p[k], 16) for k in ('ram', 'old', 'new'))
        assert u32(boot, a) == old, f'0x{a:08x}: found 0x{u32(boot, a):x}, expected 0x{old:x}'
        struct.pack_into('<I', boot, a, new)
    print('15 descriptor patches applied (old values verified)')

    i16 = lambda o: (lambda v: v - 8192 if v >= 4096 else v)((cfg[o] | cfg[o + 1] << 8) & 0x1FFF)
    for r in (18, 20):
        print(f'matrix row {r}:', [i16(u32(boot, MATRIX + (r * 9 + k) * 4)) for k in range(9)])
    print('film matrix ids  Provia', cfg[u32(boot, FILM_MATRIX)], ' Velvia slot', cfg[u32(boot, FILM_MATRIX + 4)])
    prov = [cfg[u32(boot, PROFILE + m * 72 + PROVIA * 4)] for m in range(12)]
    velv = [cfg[u32(boot, PROFILE + m * 72 + VELVIA * 4)] for m in range(12)]
    print('profile ids by mode  Provia', prov)
    print('                Velvia slot', velv)

    new_crc = zlib.crc32(boot)
    struct.pack_into('<I', init, crc_at, new_crc)
    print(f'new crc32 0x{new_crc:08x} written at ffinit 0x{crc_at:x}')

    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffboot.bin').write_bytes(boot)
    (out / 'ffinit.bin').write_bytes(init)
    for name in ('ffinit.bin', 'ffboot.bin'):
        data = (out / name).read_bytes()
        base = (src / name).read_bytes()
        diff = sum(1 for x, y in zip(data, base) if x != y) if name == 'ffinit.bin' else \
            sum(1 for k in range(0, len(data), 4) if data[k:k + 4] != base[k:k + 4])
        unit = 'bytes' if name == 'ffinit.bin' else 'words'
        print(f'{name}: {len(data)} bytes, {diff} {unit} changed, sha256 {hashlib.sha256(data).hexdigest()}')
    assert zlib.crc32((out / 'ffboot.bin').read_bytes()) == u32((out / 'ffinit.bin').read_bytes(), crc_at)
    print('readback ok: ffinit crc32 matches ffboot.bin')


if __name__ == '__main__':
    main()
