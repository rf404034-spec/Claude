"""Find code that builds an address in [lo, hi) with a MOVW/MOVT pair (Thumb-2 and ARM encodings)
or loads it from a literal word.

Usage: py -I movref.py <obj.bin> <ram base> <lo> <hi>
"""
import struct
import sys
from pathlib import Path


def imm16_t(h1, h2):
    return ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)


def main():
    data = Path(sys.argv[1]).read_bytes()
    base, lo, hi = (int(x, 0) for x in sys.argv[2:5])
    out = []
    # Thumb-2: MOVW T3 = F240|i<<10|imm4, MOVT = F2C0|i<<10|imm4; second halfword 0 imm3 Rd imm8
    hw = struct.unpack_from(f'<{len(data) // 2}H', data)
    last_movw = {}
    for i in range(len(hw) - 1):
        h1 = hw[i]
        k = h1 & 0xFBF0
        if k in (0xF240, 0xF2C0):
            h2 = hw[i + 1]
            if h2 & 0x8000:
                continue
            rd, v = (h2 >> 8) & 0xF, imm16_t(h1, h2)
            if k == 0xF240:
                last_movw[rd] = (i, v)
            elif rd in last_movw and i - last_movw[rd][0] <= 16:
                val = (v << 16) | last_movw[rd][1]
                if lo <= val < hi:
                    out.append(('T', base + 2 * last_movw[rd][0], rd, val))
    # ARM: MOVW = cond 0011 0000 imm4 Rd imm12, MOVT = cond 0011 0100 ...
    words = struct.unpack_from(f'<{len(data) // 4}I', data)
    last_movw = {}
    for i, w in enumerate(words):
        k = w & 0x0FF00000
        if k in (0x03000000, 0x03400000) and (w >> 28) == 0xE:
            rd, v = (w >> 12) & 0xF, ((w >> 4) & 0xF000) | (w & 0xFFF)
            if k == 0x03000000:
                last_movw[rd] = (i, v)
            elif rd in last_movw and i - last_movw[rd][0] <= 8:
                val = (v << 16) | last_movw[rd][1]
                if lo <= val < hi:
                    out.append(('A', base + 4 * last_movw[rd][0], rd, val))
        if lo <= w < hi:
            out.append(('lit', base + 4 * i, -1, w))
    for kind, addr, rd, val in out[:60]:
        print(f'{kind:3} code 0x{addr:08x}  r{rd:<2}  -> 0x{val:08x}')
    print(f'total {len(out)}')


if __name__ == '__main__':
    main()
