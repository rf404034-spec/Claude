"""Map code addresses from one XP4 firmware to another by normalized instruction fingerprints.

Both inputs are RAM images (file offset = RAM address). Instructions are disassembled in ARM mode;
branch targets, MOVW/MOVT immediates and PC-relative literal offsets are masked so the same code
compiled at different addresses still matches. For each query address, every 8-instruction window
that contains it votes for a position in the target image.

Usage: <venv python> -I fnmatch.py <src ram> <src ranges> <dst ram> <dst ranges> <queries file> [k]
ranges: lo-hi,lo-hi (hex). queries file: one hex address per line (optionally followed by a label).
"""
import collections
import re
import sys
from pathlib import Path

import capstone

MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
BR = re.compile(r'^(b|bl|blx)(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?$')


def norm(mn, op):
    if BR.match(mn) and op.startswith('#'):
        return mn + ' T'
    if mn.startswith(('movw', 'movt')):
        return mn + ' ' + op.split(',')[0] + ' K'
    if '[pc, #' in op:
        return mn + ' ' + op.split('[pc')[0] + '[pc]'
    return mn + ' ' + op


def disasm(img, ranges):
    out = []                      # list of (address, normalized)
    for lo, hi in ranges:
        pos = lo
        while pos < hi:
            got = False
            for a, size, mn, op in MD.disasm_lite(img[pos:hi], pos):
                out.append((a, norm(mn, op)))
                pos = a + size
                got = True
            if not got or pos < hi:
                out.append((pos, '?'))
                pos += 4
    return out


def parse_ranges(s):
    return [tuple(int(x, 16) for x in r.split('-')) for r in s.split(',')]


def main():
    src = Path(sys.argv[1]).read_bytes()
    dst = Path(sys.argv[3]).read_bytes()
    k = int(sys.argv[6]) if len(sys.argv) > 6 else 8
    s_ins = disasm(src, parse_ranges(sys.argv[2]))
    d_ins = disasm(dst, parse_ranges(sys.argv[4]))
    s_pos = {a: i for i, (a, _) in enumerate(s_ins)}
    index = collections.defaultdict(list)
    for i in range(len(d_ins) - k):
        key = tuple(n for _, n in d_ins[i:i + k])
        if '?' not in key:
            index[key].append(i)
    for line in Path(sys.argv[5]).read_text().split('\n'):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        q = int(parts[0], 16)
        label = parts[1] if len(parts) > 1 else ''
        i = s_pos.get(q - q % 4)
        if i is None:
            print(f'0x{q:08x} {label}: not in source code ranges')
            continue
        votes = collections.Counter()
        for j in range(k):
            st = i - j
            if st < 0:
                continue
            key = tuple(n for _, n in s_ins[st:st + k])
            hits = index.get(key, [])
            if 0 < len(hits) <= 3:
                for h in hits:
                    votes[h + j] += 1
        if not votes:
            print(f'0x{q:08x} {label}: no match')
            continue
        (best, n), *rest = votes.most_common(2)
        tgt = d_ins[best][0] + (q % 4)
        amb = f' (runner-up {rest[0][1]})' if rest else ''
        print(f'0x{q:08x} -> 0x{tgt:08x}  votes {n}/{k}{amb}  {label}')


if __name__ == '__main__':
    main()
