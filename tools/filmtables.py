"""List the per-film lookup tables used by the parameter builders.

Pattern (ARM): movw/movt rT, <table>  ...  ldr r0, [rT, rI, lsl #2]  ...  bl <config read>
Each table entry is a parameter-area offset; the byte there is the film's parameter id.

Usage: <venv python> -I filmtables.py <obj.bin> <ram base> <flash.bin> <films> [code lo] [code hi]
"""
import struct
import sys
from pathlib import Path

import capstone

CFG = 0xC0274


def main():
    obj = Path(sys.argv[1]).read_bytes()
    base = int(sys.argv[2], 0)
    flash = Path(sys.argv[3]).read_bytes()
    films = int(sys.argv[4])
    lo = int(sys.argv[5], 0) if len(sys.argv) > 5 else base
    hi = int(sys.argv[6], 0) if len(sys.argv) > 6 else base + len(obj)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    code = obj[lo - base:hi - base]
    insns = list(md.disasm_lite(code, lo))
    # capstone stops at undecodable words; continue past them
    seen, pos = [], lo
    while pos < hi:
        chunk = list(md.disasm_lite(obj[pos - base:hi - base], pos))
        if not chunk:
            pos += 4
            continue
        seen.extend(chunk)
        pos = chunk[-1][0] + chunk[-1][1] + 4
    insns = seen
    movw, done = {}, set()
    for idx, (a, size, mn, op) in enumerate(insns):
        if mn.startswith('movw'):
            r, v = op.split(', #')
            movw[r] = int(v, 0)
        elif mn.startswith('movt'):
            r, v = op.split(', #')
            if r not in movw:
                continue
            table = (int(v, 0) << 16) | movw[r]
            if not (base <= table < base + len(obj)):
                continue
            nxt = ' '.join(f'{m} {o}' for _, _, m, o in insns[idx + 1:idx + 6])
            if f'[{r}, ' not in nxt or 'lsl #2]' not in nxt:
                continue
            words = struct.unpack_from(f'<{films + 1}I', obj, table - base)
            step = words[1] - words[0]
            if step not in (1, 2) or table in done:
                continue
            if any(words[i] != words[0] + step * i for i in range(films)) or words[films] == words[0] + step * films:
                continue
            done.add(table)
            if step == 1:
                ids = [flash[CFG + w] for w in words[:films]]
            else:
                ids = [struct.unpack_from('<h', flash, CFG + w)[0] for w in words[:films]]
            print(f'code {a:08x} table {table:08x} cfg 0x{words[0]:05x} step {step}  ids ' + ' '.join(f'{x:3d}' for x in ids))


if __name__ == '__main__':
    main()
