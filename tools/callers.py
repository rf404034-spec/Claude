"""Find ARM-mode BL/BLX calls to a target address in an unpacked object.

Usage: py -I callers.py <obj.bin> <ram base> <target>
"""
import struct
import sys
from pathlib import Path


def main():
    data = Path(sys.argv[1]).read_bytes()
    base, target = int(sys.argv[2], 0), int(sys.argv[3], 0)
    words = struct.unpack_from(f'<{len(data) // 4}I', data)
    hits = []
    for i, w in enumerate(words):
        if (w & 0x0F000000) == 0x0B000000 and (w >> 28) == 0xE:          # BL
            off = w & 0xFFFFFF
            off = off - (1 << 24) if off & 0x800000 else off
            if base + 4 * i + 8 + (off << 2) == target:
                hits.append(base + 4 * i)
    print(f'{len(hits)} calls:', ' '.join(f'{h:08x}' for h in hits))


if __name__ == '__main__':
    main()
