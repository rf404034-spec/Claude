"""Compose a RAM image (file offset = RAM address) from unpacked XP4 objects.

Usage: py -I build_ram.py <unpacked dir> <out.bin> <flash offset>:<ram address> [...]
Each obj_<flash offset>.bin is copied to its RAM address; the rest of the file is zeros.
"""
import sys
from pathlib import Path


def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    pairs = [tuple(int(v, 16) for v in p.split(':')) for p in sys.argv[3:]]
    objs = {f: (src / f'obj_{f:07x}.bin').read_bytes() for f, _ in pairs}
    end = max(r + len(objs[f]) for f, r in pairs)
    img = bytearray(end)
    for f, r in pairs:
        img[r:r + len(objs[f])] = objs[f]
        print(f'obj_{f:07x}.bin -> RAM 0x{r:08x}..0x{r + len(objs[f]):08x}')
    out.write_bytes(img)
    print(f'{out.name}: {len(img)} bytes')


if __name__ == '__main__':
    main()
