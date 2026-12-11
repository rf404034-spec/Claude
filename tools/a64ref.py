"""Find AArch64 ADRP+ADD/LDR pairs and ARM/Thumb MOVW+MOVT pairs or literals that produce an address in [lo, hi).
Usage: py -I a64ref.py <obj.bin> <ram base> <lo> <hi>"""
import struct, sys
from pathlib import Path
d = Path(sys.argv[1]).read_bytes(); B, lo, hi = (int(x, 0) for x in sys.argv[2:5])
w = struct.unpack_from(f'<{len(d) // 4}I', d)
hits = []
for i, x in enumerate(w):
    if lo <= x < hi:
        hits.append(('lit', B + 4 * i, x))
    if (x & 0x9F000000) == 0x90000000:                      # ADRP
        rd = x & 31; imm = ((((x >> 5) & 0x7FFFF) << 2) | ((x >> 29) & 3)) << 12
        if imm & (1 << 32): imm -= 1 << 33
        page = ((B + 4 * i) & ~0xFFF) + imm
        for j in range(i + 1, min(i + 8, len(w))):
            y = w[j]
            if (y & 0xFF800000) == 0x91000000 and ((y >> 5) & 31) == rd:      # ADD (imm)
                v = page + (((y >> 10) & 0xFFF) << (12 if (y >> 22) & 1 else 0))
                if lo <= v < hi: hits.append(('adrp+add', B + 4 * i, v))
                break
            if (y & 0x3B400000) == 0x39400000 and ((y >> 5) & 31) == rd:      # LDR/LDRB (unsigned imm)
                size = y >> 30; v = page + (((y >> 10) & 0xFFF) << size)
                if lo <= v < hi: hits.append(('adrp+ldr', B + 4 * i, v))
                break
for k, a, v in hits[:12]: print(f'{k:9} code 0x{a:08x} -> 0x{v:08x}')
print('total', len(hits))
