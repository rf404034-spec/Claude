"""Fast SD boot for the X-E4 with xt3-cfw's fast loader (camera-tested on the X-T3: ~95 s -> ~5 s).

    py -P tools/make_fastsd.py <card dir: ffboot.bin + FujiMod ffinit.bin> <xt3-cfw fast-loader.json.xz> <out dir>

xt3-cfw (github.com/johnborillo/xt3-cfw, MIT) patches FujiMod's loader: instruction cache on, then its own SD driver
(SD host 0xFFFC4000: switch to high speed after a compare read, multi-block SDMA reads, FAT32 / exFAT extent walk)
reads the image's non-zero segments straight into place and zero-fills the gaps; a sampled sum over the segments
replaces the CRC32; any failure falls back to the boot ROM's own read, and any error ends in a normal boot from the
camera's flash. The X-E4 runs the same X-Processor 4 boot ROM and its FujiMod loader is the X-T3 one at every patched
place (checked below), so the recipe applies as is. Two X-E4 changes:
  * the loader's DRAM scratch (variables, compare buffers, extent list: 0x3DB8000..0x3DBC000) sits just past the
    X-T3 image but inside the X-E4 image (0..0x43A0000): moved up 16 MB (every `movt rX, #0x3db` -> `#0x4db`);
  * FujiMod's work area moves up 16 MB with it (0x4DB0000 -> 0x5DB0000), keeping the X-T3 distance to the scratch.
The segment table (0xFFF13E10..0xFFF14000), file size and sampled sum are made exactly as xt3_build.py does.

Check: Unicorn runs the patched loader from FujiMod's entry with the boot ROM calls stubbed and the SD host as plain
memory (so the fast path times out and the ROM-read fallback reads every segment), from RAM full of garbage, and the
RAM image at the jump to 0 must equal the input ffboot.bin.
"""
import base64
import hashlib
import json
import lzma
import re
import struct
import sys
import time
import zlib
from pathlib import Path

import capstone
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

INIT_BASE = 0xFFF10000
FUJIMOD_XE4 = '76fee9a7f65c64abbd9a571461cd6295ce07178cc6441c8ed659716287e1ebe8'   # recovery ffinit, X-E4 2.01
CFG = 0x4780                                  # file offsets: load, size, check, work, mount, open, read, close
INIT_FIELDS, FAST_TABLE, FAST_END = 0x4784, 0x3E10, 0x4000
MIN_RUN, PAGE, FIRST, STRIDE = 0x10000, 0x1000, 0x1000, 16
SITES = {0x4000: 0xE92D4008, 0x4270: 0xE12FFF3C, 0x42C8: 0xEBFFFFA2, 0x42EC: 0xEB000013, 0x4330: 0xEAFFFF98}
WANT = {0x4000: 'b #0xfff1364c', 0x4270: 'bl #0xfff13b68', 0x42C8: 'bl #0xfff13db4', 0x42EC: 'bl #0xfff13028',
        0x4330: 'b #0xfff13000'}
SCRATCH_OLD, SCRATCH_NEW = 0x03DB, 0x04DB      # high halves
WORK = 0x05DB0000
ENTRY, STACK_TOP = 0xFFF14320, 0xFFF2D000


def need(ok, what):
    if not ok:
        raise SystemExit('FAILED: ' + what)


def segments(img):
    gaps = []
    for m in re.finditer(rb'\x00{%d,}' % MIN_RUN, img):
        a = (m.start() + PAGE - 1) & ~(PAGE - 1)
        b = m.end() & ~(PAGE - 1)
        if b - a >= MIN_RUN:
            gaps.append((a, b))
    segs, at = [], 0
    for a, b in gaps:
        segs.append((at, a))
        at = b
    if at < len(img):
        segs.append((at, len(img)))
    segs = [s for s in segs if s[1] > s[0]]
    return [(0, FIRST), (FIRST, segs[0][1])] + segs[1:]


def build(card, recipe, out):
    img = (card / 'ffboot.bin').read_bytes()
    init = bytearray((card / 'ffinit.bin').read_bytes())
    u = lambda a: struct.unpack_from('<I', init, a)[0]
    need(len(init) == 43112 and (u(CFG), u(CFG + 4), u(CFG + 8)) == (0, len(img), zlib.crc32(img)),
         'card ffinit is not FujiMod\'s X-E4 loader set for this ffboot')
    std = bytearray(init)
    struct.pack_into('<2I', std, CFG + 4, 0x043A0000, 0x6A9AE6C7)           # FujiMod's own values (stock image)
    need(hashlib.sha256(std).hexdigest() == FUJIMOD_XE4, 'FujiMod X-E4 2.01 loader (sha256)')
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for a, w in SITES.items():
        need(u(a) == w, f'patch site {a:#x}: {u(a):#010x}')
    need(not any(init[0x3000:FAST_END]), 'room 0x3000..0x4000 not empty')

    rec = json.loads(lzma.open(recipe).read())
    need(rec['format'] == 'xt3-recipe-1' and 'fast SD loader' in rec['name'], 'recipe')
    for o in rec['ops']:
        need(o['op'] == 'own', 'recipe op')
        data = base64.b64decode(o['data'])
        init[o['at']:o['at'] + len(data)] = data
    for a, w in WANT.items():
        got = ' '.join(next(md.disasm_lite(bytes(init[a:a + 4]), INIT_BASE + a))[2:])
        need(got == w, f'patched {a:#x}: {got}')

    # move the DRAM scratch up 16 MB: every movt of its high half; no other reference to it may remain
    moved = 0
    for a in range(0x3000, FAST_TABLE, 4):
        w = u(a)
        if (w & 0x0FF00000) == 0x03400000 and ((w >> 4) & 0xF000 | w & 0xFFF) == SCRATCH_OLD:       # movt
            w = (w & 0xFFF0F000) | (SCRATCH_NEW >> 12) << 16 | (SCRATCH_NEW & 0xFFF)
            struct.pack_into('<I', init, a, w)
            moved += 1
    need(moved >= 30, f'scratch movt count {moved}')
    for a in range(0x3000, FAST_TABLE, 4):
        w = u(a)
        imm = (w >> 4) & 0xF000 | w & 0xFFF
        need(not ((w & 0x0FF00000) in (0x03000000, 0x03400000) and imm == SCRATCH_OLD) and w >> 16 != SCRATCH_OLD,
             f'scratch reference left at {a:#x}')

    segs = segments(img)
    small = b''.join(img[a:b] for a, b in segs)
    table = b''.join(struct.pack('<2I', a, b - a) for a, b in segs) + struct.pack('<2I', len(img), 0)
    need(len(table) <= FAST_END - FAST_TABLE, f'too many segments ({len(segs)})')
    need(SCRATCH_NEW << 16 >= len(img) and WORK >= len(img) and WORK - (SCRATCH_NEW << 16) >= 0x1000000 - 0x10000,
         'scratch / work layout')
    r = 0
    for i in range(0, len(small), 4 * STRIDE):
        r = (struct.unpack_from('<I', small, i)[0] + (((r << 1) | (r >> 31)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    init[FAST_TABLE:FAST_END] = table + bytes(FAST_END - FAST_TABLE - len(table))
    struct.pack_into('<3I', init, INIT_FIELDS, len(small), r, WORK)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffboot.bin').write_bytes(small)
    (out / 'ffinit.bin').write_bytes(init)
    print(f'segments {len(segs)}, ffboot {len(small) / 1e6:.2f} MB (image {len(img) / 1e6:.1f} MB), scratch movt {moved}, '
          f'sum {r:#010x}')
    return img, bytes(init), small


def emulate(img, init, small):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(0xFFF00000, 0x40000)
    u.mem_map(0xFFFC0000, 0x10000)                           # SD host as plain memory: the fast path times out
    u.mem_map(0, 0x08000000)
    u.mem_write(INIT_BASE, init)
    u.mem_write(0, b'\xA5' * len(img))
    for a in range(0xFFF00000, 0xFFF08000, 4):
        u.mem_write(a, struct.pack('<I', 0xE12FFF1E))       # boot ROM: bx lr; the four FujiMod calls are hooked
    rd = lambda a: struct.unpack('<I', u.mem_read(a, 4))[0]
    cfg = [rd(INIT_BASE + CFG + 4 * k) for k in range(8)]
    st = {'pos': 0, 'calls': [], 'fail': None, 'done': False}

    def hook(uc, addr, size, _):
        r0, r1, r2 = (uc.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        if addr == cfg[4]:
            st['calls'].append('mount')
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == cfg[5]:
            st['calls'].append('open')
            uc.mem_write(r0 + 0x10, struct.pack('<II', len(small), 0))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == cfg[6]:                                 # read(file, dst, n, &count)
            st['calls'].append('read')
            uc.mem_write(r1, small[st['pos']:st['pos'] + r2])
            st['pos'] += r2
            r3 = uc.reg_read(UC_ARM_REG_R3)
            need(r3 == r0 + 0x50, 'read count pointer')
            uc.mem_write(r3, struct.pack('<I', r2))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == cfg[7]:
            st['calls'].append('close')
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr in (0xFFF14000, 0xFFF1364C):
            st['fail'] = addr
            uc.emu_stop()
        elif addr == 0:
            st['done'] = True
            uc.emu_stop()
    for a in cfg[4:8] + [0xFFF14000, 0xFFF1364C, 0]:
        u.hook_add(UC_HOOK_CODE, hook, begin=a, end=a)
    u.reg_write(UC_ARM_REG_SP, STACK_TOP)
    t0 = time.time()
    u.emu_start(ENTRY, 0xFFFFFFFF, count=3_000_000_000)
    reads = st['calls'].count('read')
    print(f"boot ROM calls: mount {st['calls'].count('mount')}, open {st['calls'].count('open')}, read {reads}, "
          f"close {st['calls'].count('close')} ({time.time() - t0:.0f} s)")
    need(st['fail'] is None, f"loader error path at {st['fail']:#x}" if st['fail'] else '')
    need(st['done'], 'did not reach the jump to 0')
    need(st['pos'] == len(small), f"read {st['pos']} of {len(small)} bytes")
    ram = bytes(u.mem_read(0, len(img)))
    need(ram == img, 'RAM after loading differs from the image')
    print('RAM image at the jump to 0 == input ffboot.bin (ROM-read fallback path)')


def main():
    card, recipe, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    img, init, small = build(card, recipe, out)
    emulate(img, init, small)
    for name in ('ffboot.bin', 'ffinit.bin'):
        print(name, hashlib.sha256((out / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
