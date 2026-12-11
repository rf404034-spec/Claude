"""Compose a RAM image (file offset = RAM address) from an unpacked XP4 firmware folder (unpack.py output).

Usage: py -I build_ram2.py <unpacked dir> <out.bin> <spec> [...]
  spec  obj:<flash>:<ram>        packed object obj_<flash>.bin copied to <ram>
        raw:<flash>:<ram>:<size> <size> bytes of flash.bin at 0x274+<flash> copied to <ram>
All numbers hex. The rest of the image is zeros.
"""
import sys
from pathlib import Path

HDR = 0x274


def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    flash = (src / 'flash.bin').read_bytes()
    parts = []
    for spec in sys.argv[3:]:
        kind, *v = spec.split(':')
        v = [int(x, 16) for x in v]
        if kind == 'obj':
            parts.append((v[1], (src / f'obj_{v[0]:07x}.bin').read_bytes(), spec))
        else:
            parts.append((v[1], flash[HDR + v[0]:HDR + v[0] + v[2]], spec))
    img = bytearray(max(r + len(d) for r, d, _ in parts))
    for r, d, spec in parts:
        img[r:r + len(d)] = d
        print(f'{spec:32s} -> RAM 0x{r:08x}..0x{r + len(d):08x}')
    out.write_bytes(img)
    print(f'{out.name}: {len(img)} bytes')


if __name__ == '__main__':
    main()
