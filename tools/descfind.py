"""Find where code objects store parameter-area offsets (descriptor tables).

Usage: py -I descfind.py <unpacked dir> <cfg base in DAT> <DAT offset>[,<DAT offset>...]
For each DAT offset d, searches every obj_*.bin for the little-endian 32-bit value d - cfg_base
(the parameter-area-relative offset, as xt3_build.py's x4_derive reads them).
"""
import struct
import sys
from pathlib import Path


def hits(data, value, limit=6):
    pat, out, i = struct.pack('<I', value), [], -1
    while len(out) < limit:
        i = data.find(pat, i + 1)
        if i < 0:
            break
        if i % 4 == 0:
            out.append(i)
    return out


def main():
    root, base = Path(sys.argv[1]), int(sys.argv[2], 0)
    offs = [int(x, 0) for x in sys.argv[3].split(',')]
    objs = {p.name: p.read_bytes() for p in sorted(root.glob('obj_*.bin'))}
    for d in offs:
        o = d - base
        row = []
        for name, data in objs.items():
            h = hits(data, o)
            if h:
                row.append(f'{name[4:11]}:' + ','.join(hex(x) for x in h))
        print(f'DAT 0x{d:06x} (cfg+0x{o:05x}): ' + ('  '.join(row) if row else '-'))


if __name__ == '__main__':
    main()
