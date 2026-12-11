"""Block-align two parameter areas and report insertions (shift changes) and changed regions.

Usage: py -I cfgdiff.py <A DAT> <A area start> <A len> <B DAT> <B area start> <B len> [block]
Area starts are offsets in the (inverted) DAT files. Offsets in the report are area-relative.
"""
import sys
from pathlib import Path

INV = bytes(255 - i for i in range(256))


def area(path, start, n):
    return Path(path).read_bytes()[start:start + n].translate(INV)


def main():
    a = area(sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0))
    b = area(sys.argv[4], int(sys.argv[5], 0), int(sys.argv[6], 0))
    blk = int(sys.argv[7]) if len(sys.argv) > 7 else 32
    shifts, prev = [], 0
    for off in range(0, len(a) - blk, blk):
        chunk = a[off:off + blk]
        if len(set(chunk)) < 3:                 # skip blank-ish blocks: ambiguous
            shifts.append((off, 'blank'))
            continue
        # look near the previous shift first, then anywhere
        lo = max(0, off + prev - 0x4000)
        i = b.find(chunk, lo, off + prev + 0x4000 + blk)
        if i < 0:
            i = b.find(chunk)
        shifts.append((off, None if i < 0 else i - off))
        if i >= 0:
            prev = i - off
    # summarise
    cur, changed_from = None, None
    for off, s in shifts:
        if s == 'blank':
            continue
        if s is None:
            if changed_from is None:
                changed_from = off
            continue
        if changed_from is not None:
            print(f'  changed  A 0x{changed_from:05x}-0x{off:05x} ({off - changed_from} bytes)')
            changed_from = None
        if s != cur:
            print(f'shift {"" if cur is None else f"{cur:+#x} -> "}{s:+#x} at A 0x{off:05x} (B 0x{off + s:05x})')
            cur = s
    if changed_from is not None:
        print(f'  changed  A 0x{changed_from:05x}-end')


if __name__ == '__main__':
    main()
