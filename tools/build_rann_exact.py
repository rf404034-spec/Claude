"""Exact variant of the RA + NN card: a parameter-reader hook serves X-M5's matrix values exactly.

Starts from the data-only card (build_rann_card.py output). Adds:
  * hook code + value table at 0x00800000, in the unused gap after the resources section (0x007FBB10-0x008A0000).
    The kernel maps DRAM 0-512 MiB RW + executable at boot (0x587A8). The RTOS init 0x0129C0C8 later makes
    main's data/BSS (0x01633000-0x01D85000) and everything from 0x01D85000 up RW + no-execute, but leaves
    0x4000-0x01021000 alone, so the gap stays executable. (An earlier build put the hook at 0x016BD200, in
    main's tail: that address is no-execute after init and would crash.)
  * first instruction of the cfg byte reader 0x01272730 ('push {r4, r5, fp, lr}') -> 'b hook'
    hook: only offsets VBASE .. VBASE + n - 1 (VBASE 0x7F000000) are virtual and read from the table; every other
    offset replays the push and continues in the original reader. (The 12-07 morning build took over every offset
    from 0x80000 up, but real cfg offsets reach at least 0x46FFBF: such a card hangs the camera at start-up.)
  * matrix rows 20 (RA) and 18 (NN): descriptors -> virtual offsets holding X-M5's exact 16-bit values
  * build-log.json records vbase, the table address and length, for verify_rann.py and diff_add.py
ffinit CRC32 updated. Every instruction is checked by disassembly.

Usage: <venv python> -I build_rann_exact.py <data-only card dir> <xm5 recording-app> <FWUP0034.DAT> <out dir>
"""
import hashlib
import struct
import sys
import zlib
from pathlib import Path

import capstone
import json
import keystone

READER = 0x01272730
HOOK = 0x00800000
ROOM_LO, ROOM_END = 0x007FBB10, 0x008A0000
MATRIX = 0x024EDA54
VBASE = 0x7F000000
TABLE_AT = HOOK + 0x40
M_BASE, M_MATRIX = 0x2D9B000, 0x38BE8A8


def b_to(src, dst, cond=0xE):
    off = (dst - (src + 8)) >> 2
    assert -(1 << 23) <= off < (1 << 23)
    return (cond << 28) | 0x0A000000 | (off & 0xFFFFFF)


def m_row(mo, mcfg, r):
    offs = struct.unpack_from('<9I', mo, M_MATRIX - M_BASE + r * 36)
    return [(mcfg[o] | mcfg[o + 1] << 8) for o in offs]          # raw 16-bit words as X-M5 stores them


def main():
    src, m_rec, m_dat, out = (Path(p) for p in sys.argv[1:5])
    boot = bytearray((src / 'ffboot.bin').read_bytes())
    init = bytearray((src / 'ffinit.bin').read_bytes())
    mo = m_rec.read_bytes()
    mcfg = bytes(255 - x for x in m_dat.read_bytes()[0x6602BC:0x6602BC + 0x80000])

    assert struct.unpack_from('<I', boot, READER)[0] == 0xE92D4830, 'reader prologue changed'
    assert not any(boot[ROOM_LO:ROOM_END]), 'room not empty'
    old_crc = zlib.crc32(boot)
    cfg_at = init.find(struct.pack('<III', 0, len(boot), old_crc))
    assert cfg_at > 0

    table = b''
    rows = {}
    for name, r in (('RA', 20), ('NN', 18)):
        rows[name] = (r, len(table))
        table += b''.join(struct.pack('<H', w) for w in m_row(mo, mcfg, r))
    n = len(table)
    asm = f"""
    movw ip, #{VBASE & 0xFFFF:#x}
    movt ip, #{VBASE >> 16:#x}
    sub ip, r0, ip
    cmp ip, #{n}
    blo virt
    push {{r4, r5, fp, lr}}
    b {READER + 4:#x}
virt:
    movw r1, #{TABLE_AT & 0xFFFF:#x}
    movt r1, #{TABLE_AT >> 16:#x}
    ldrb r0, [r1, ip]
    bx lr
"""
    code = bytes(keystone.Ks(keystone.KS_ARCH_ARM, keystone.KS_MODE_ARM).asm(asm, HOOK)[0])
    assert len(code) <= TABLE_AT - HOOK
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins = list(md.disasm_lite(code, HOOK))
    assert len(ins) * 4 == len(code)
    outside = {int(o[1:], 0) for _, _, m, o in ins if m in ('b', 'blo') and o.startswith('#')} - {HOOK + 4 * k for k in range(len(ins))}
    assert outside == {READER + 4}, outside
    code = code.ljust(TABLE_AT - HOOK, bytes(1)) + table
    table_at = TABLE_AT
    assert HOOK + len(code) <= ROOM_END
    boot[HOOK:HOOK + len(code)] = code
    struct.pack_into('<I', boot, READER, b_to(READER, HOOK))
    for name, (r, off) in rows.items():
        for k in range(9):
            struct.pack_into('<I', boot, MATRIX + (r * 9 + k) * 4, VBASE + off + 2 * k)

    print('reader:', [f'{a:08x} {m} {o}' for a, _, m, o in md.disasm_lite(boot[READER:READER + 4], READER)])
    for a, _, m, o in md.disasm_lite(boot[HOOK:table_at], HOOK):
        print(f'  {a:08x} {m:6} {o}')
    print(f'table at 0x{table_at:08x}, {n} bytes; code + table end 0x{HOOK + len(code):08x}')

    new_crc = zlib.crc32(boot)
    struct.pack_into('<I', init, cfg_at + 8, new_crc)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffboot.bin').write_bytes(boot)
    (out / 'ffinit.bin').write_bytes(init)
    (out / 'build-log.json').write_text(json.dumps({
        'vbase': hex(VBASE), 'vtable_len': n, 'layout': {'vtable': hex(table_at)},
        'rows': {k: v[0] for k, v in rows.items()},
        'ffboot_sha256': hashlib.sha256(boot).hexdigest(), 'ffinit_sha256': hashlib.sha256(init).hexdigest(),
        'crc32': hex(new_crc)}, indent=1), encoding='utf-8')
    print('ffboot', hashlib.sha256(boot).hexdigest())
    print('ffinit', hashlib.sha256(init).hexdigest(), 'crc', hex(new_crc))


if __name__ == '__main__':
    main()
