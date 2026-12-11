"""Disassemble AArch64 code. Usage: <venv python> -I dis64.py <obj.bin> <ram base> <address> <bytes before> <bytes after>"""
import sys
from pathlib import Path
import capstone
d = Path(sys.argv[1]).read_bytes(); base, addr, before, after = (int(x, 0) for x in sys.argv[2:6])
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
s = addr - before
for a, _, mn, op in md.disasm_lite(d[s - base:addr + after - base], s):
    print(f"{'>' if a == addr else ' '}{a:08x}  {mn:8} {op}")
