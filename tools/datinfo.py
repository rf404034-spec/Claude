"""List the layout of a Fujifilm X-Processor 4 firmware file (FWUPxxxx.DAT / GXUPxxxx.DAT).

Format (from xt3-cfw's tools/xt3_build.py): a 0x274-byte header, then the flash image,
every byte stored inverted (255 - b). Packed objects start with '<5I' dlen, clen, count,
block=0x4000, method=4. Usage: py -I datinfo.py <DAT> [<DAT> ...]
"""
import re
import struct
import sys
from pathlib import Path

INV = bytes(255 - i for i in range(256))
HDR = 0x274


def flash_of(path):
    raw = Path(path).read_bytes()
    return raw, raw.translate(INV)


def header_strings(raw):
    hdr = raw[:HDR].translate(INV)
    plain = [s.decode() for s in re.findall(rb'[\x20-\x7e]{4,}', raw[:HDR])]
    inv = [s.decode() for s in re.findall(rb'[\x20-\x7e]{4,}', hdr)]
    return plain, inv


def packed_objects(flash):
    out = []
    for f in range(0, len(flash) - HDR - 20, 0x1000):
        dlen, clen, count, block, method = struct.unpack_from('<5I', flash, HDR + f)
        if method == 4 and block == 0x4000 and 20 <= clen and count == (clen + block - 1) // block and dlen >= clen // 2:
            out.append((f, dlen, clen))
    return out


def main():
    for p in sys.argv[1:]:
        raw, flash = flash_of(p)
        plain, inv = header_strings(raw)
        print(f'== {Path(p).name}: {len(raw)} bytes')
        print('   header text (plain):', plain[:8])
        print('   header text (inverted):', inv[:8])
        objs = packed_objects(flash)
        print(f'   packed objects: {len(objs)}')
        for f, dlen, clen in objs:
            print(f'     flash 0x{f:07x}  packed {clen:>8}  unpacked {dlen:>9}')


if __name__ == '__main__':
    main()
