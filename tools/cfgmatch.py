"""Search other XP4 firmware files for the X-T4 parameter bytes that xt3-cfw copies
(Classic Negative / Bleach Bypass values from the X-T4's parameter area).

Usage: py -I cfgmatch.py <xt3-cfw recipe .json.xz> <X-T4 DAT> <other DAT> [<other DAT> ...]
Offsets are in the de-inverted DAT (header included), the same space as the recipe's 'x4dat'.
"""
import collections
import json
import lzma
import sys
from pathlib import Path

INV = bytes(255 - i for i in range(256))
CFG, CFG_N = 0xC0274, 0x72000          # X-T4 parameter area in the DAT (xt3_build.py)


def find_all(hay, needle, limit=5):
    out, i = [], hay.find(needle)
    while i >= 0 and len(out) < limit:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def main():
    recipe, x4p, others = sys.argv[1], sys.argv[2], sys.argv[3:]
    ops = json.loads(lzma.open(recipe).read())['ops']
    x4 = Path(x4p).read_bytes().translate(INV)
    chunks = sorted({(o['off'], o['n']) for o in ops
                     if o['op'] == 'x4copy' and o['src'] == 'x4dat' and CFG <= o['off'] < CFG + CFG_N})
    print(f'X-T4 parameter-area pieces copied by xt3-cfw: {len(chunks)}, {sum(n for _, n in chunks)} bytes')
    for p in others:
        dat = Path(p).read_bytes().translate(INV)
        found = exact_unique = 0
        shifts = collections.Counter()
        missing = []
        for off, n in chunks:
            hits = find_all(dat, x4[off:off + n])
            if hits:
                found += 1
                if len(hits) == 1:
                    exact_unique += 1
                    shifts[hits[0] - off] += 1
            else:
                missing.append((off, n))
        print(f'\n== {Path(p).name}: found {found}/{len(chunks)} pieces (unique {exact_unique})')
        print('   most common position shift vs X-T4:', [(hex(s), c) for s, c in shifts.most_common(4)])
        big_missing = sorted(missing, key=lambda m: -m[1])[:8]
        print('   largest missing pieces (X-T4 offset, size):', [(hex(o), n) for o, n in big_missing])


if __name__ == '__main__':
    main()
