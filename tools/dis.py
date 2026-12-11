"""Disassemble ARM (default) or Thumb code from an unpacked object.

Usage: <venv python> -I dis.py <obj.bin> <ram base> <address> <bytes before> <bytes after> [arm|thumb]
"""
import sys
from pathlib import Path

import capstone


def main():
    data = Path(sys.argv[1]).read_bytes()
    base, addr, before, after = (int(x, 0) for x in sys.argv[2:6])
    mode = capstone.CS_MODE_THUMB if len(sys.argv) > 6 and sys.argv[6] == 'thumb' else capstone.CS_MODE_ARM
    md = capstone.Cs(capstone.CS_ARCH_ARM, mode)
    start = addr - before
    code = data[start - base:addr + after - base]
    for a, size, mn, op in md.disasm_lite(code, start):
        mark = '>' if a == addr else ' '
        print(f'{mark}{a:08x}  {mn:8} {op}')


if __name__ == '__main__':
    main()
