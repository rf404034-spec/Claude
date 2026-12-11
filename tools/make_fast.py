"""Faster SD boot: pack an add card's 71 MB RAM image into a small compressed file and teach FujiMod's loader to
unpack it.

    py -P tools/make_fast.py <card dir with ffboot.bin + ffinit.bin> <out dir> [--icache]

Why the boot is slow: FujiMod's ffinit.bin (loaded by the boot ROM at 0xFFF10000) mounts the card and reads the whole
ffboot.bin (0x43A0000 bytes) in one call to the boot ROM's own FAT reader (0xFFF025E4), then runs a byte-wise CRC32
over it and jumps to address 0. The boot ROM reader is slow and cannot be changed, so the only lever is reading less:
53 % of the image is zero pages and the rest compresses to about a third.

The new ffboot.bin is a container: header, segment table, LZ4 blocks. FujiMod's own code still mounts, opens, reads
the whole file in one call (now into TEMP, far above the image), checks its size and CRC32 exactly as before; only
its final jump to 0 becomes a call to `unpack` (appended to ffinit.bin), which zero-fills the gaps, decodes every
segment in place and then jumps to 0 like FujiMod did. Caches and MMU stay as FujiMod leaves them.

--icache: FujiMod's loader runs with the instruction cache off (Fujifilm's own init code before it turns it on, then
off again). With --icache the cache is invalidated and switched on at FujiMod's entry (0xFFF14330, the branch to the
load routine) for the boot ROM reader, the CRC and the unpacking, and invalidated and switched off again right before
the jump to 0, so the image starts exactly as before. With the MMU off, instruction fetches are cacheable when
SCTLR.I is set; data accesses stay uncached.

Container (little-endian): 'X4Z1', version 1, image size, segment count, then per segment (RAM address, RAM length,
file offset, packed length); segments are 4 KiB-aligned runs of non-zero pages, everything between them is zero.

The script checks the result by running FujiMod's load routine plus `unpack` in Unicorn with the four boot ROM calls
stubbed, starting from RAM full of garbage, and requires the RAM image afterwards to equal the input ffboot.bin
byte for byte.
"""
import hashlib
import struct
import sys
import time
import zlib
from pathlib import Path

import keystone
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR

INIT_BASE = 0xFFF10000
CFG = 0xFFF14780                    # FujiMod: load address, size, crc32, work area, mount, open, read, close
LOAD_ENTRY = 0xFFF14198             # FujiMod's load routine (entered with the stack set, after the hardware init)
JUMP_SITE = 0xFFF142EC              # 'bl 0xfff14340' (mov r0, #0; bx r0) after the CRC check
JUMP_FN, FAIL_FN = 0xFFF14340, 0xFFF14000
ENTRY, ENTRY_SITE = 0xFFF14320, 0xFFF14330  # FujiMod's loader entry (core check, stack) and its 'b 0xfff14198'
STACK_TOP = 0xFFF2D000
FILE_END = 0xFFF1A868               # our code goes after the file (that SRAM is only FujiMod's stack, growing from STACK_TOP)
TEMP = 0x06000000                   # where the container is read: far above the image and FujiMod's work area
MAGIC, VERSION = 0x315A3458, 1      # 'X4Z1'
PAGE, MERGE_GAP = 0x1000, 2         # zero pages; zero gaps up to this many pages stay inside a segment


def need(ok, what):
    if not ok:
        raise SystemExit('FAILED: ' + what)


# ---- LZ4 block format -----------------------------------------------------------------------------------------------
def lz4_compress(src, lo, hi, table):
    """LZ4 block of src[lo:hi] (greedy, 64K hash table shared by all segments; positions are absolute)."""
    out = bytearray()
    anchor, i = lo, lo
    limit = hi - 12                                         # the format wants the last 5+ bytes as literals
    miss = 0

    def emit(lit_from, lit_to, offset, mlen):
        ll = lit_to - lit_from
        tok_l = 15 if ll >= 15 else ll
        tok_m = 0 if mlen is None else (15 if mlen - 4 >= 15 else mlen - 4)
        out.append(tok_l << 4 | tok_m)
        if ll >= 15:
            r = ll - 15
            while r >= 255:
                out.append(255)
                r -= 255
            out.append(r)
        out.extend(src[lit_from:lit_to])
        if mlen is not None:
            out.extend(struct.pack('<H', offset))
            if mlen - 4 >= 15:
                r = mlen - 4 - 15
                while r >= 255:
                    out.append(255)
                    r -= 255
                out.append(r)

    while i < limit:
        v = int.from_bytes(src[i:i + 4], 'little')
        h = (v * 2654435761 >> 16) & 0xFFFF
        j = table[h]
        table[h] = i
        if lo <= j < i and i - j <= 0xFFFF and src[j:j + 4] == src[i:i + 4]:
            ml, maxml = 4, hi - 5 - i
            while ml < maxml:
                step = min(256, maxml - ml)
                if src[j + ml:j + ml + step] == src[i + ml:i + ml + step]:
                    ml += step
                    continue
                while src[j + ml] == src[i + ml]:
                    ml += 1
                break
            while i > anchor and j > lo and src[i - 1] == src[j - 1]:
                i, j, ml = i - 1, j - 1, ml + 1
            emit(anchor, i, i - j, ml)
            i += ml
            anchor = i
            miss = 0
            if i - 2 >= lo and i < limit:
                v2 = int.from_bytes(src[i - 2:i + 2], 'little')
                table[(v2 * 2654435761 >> 16) & 0xFFFF] = i - 2
        else:
            miss += 1
            i += 1 + (miss >> 6)                            # skip faster through data that does not compress
    emit(anchor, hi, 0, None)
    return bytes(out)


def lz4_decompress(comp, n):
    out, p = bytearray(), 0
    while True:
        tok = comp[p]
        p += 1
        ll = tok >> 4
        if ll == 15:
            while True:
                b = comp[p]
                p += 1
                ll += b
                if b != 255:
                    break
        out += comp[p:p + ll]
        p += ll
        if p == len(comp):
            break
        off = comp[p] | comp[p + 1] << 8
        p += 2
        ml = tok & 15
        if ml == 15:
            while True:
                b = comp[p]
                p += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        need(0 < off <= len(out), 'lz4 offset')
        if off >= ml:
            s = len(out) - off
            out += out[s:s + ml]
        else:
            for _ in range(ml):
                out.append(out[-off])
    need(len(out) == n, f'lz4 length {len(out)} != {n}')
    return bytes(out)


# ---- container ------------------------------------------------------------------------------------------------------
def segments(img):
    n = len(img) // PAGE
    nz = [any(img[k * PAGE:(k + 1) * PAGE]) for k in range(n)]
    runs, k = [], 0
    while k < n:
        if not nz[k]:
            k += 1
            continue
        s = k
        while k < n and nz[k]:
            k += 1
        if runs and s - runs[-1][1] <= MERGE_GAP:
            runs[-1][1] = k
        else:
            runs.append([s, k])
    return [(s * PAGE, (e - s) * PAGE) for s, e in runs]


def container(img):
    segs = segments(img)
    table = [0xFFFFFFFF] * 0x10000
    blocks = []
    t0 = time.time()
    for addr, ln in segs:
        blocks.append(lz4_compress(img, addr, addr + ln, table))
    head = 16 + 16 * len(segs)
    out = bytearray(struct.pack('<4I', MAGIC, VERSION, len(img), len(segs)))
    off = head
    for (addr, ln), blk in zip(segs, blocks):
        out += struct.pack('<4I', addr, ln, off, len(blk))
        off += len(blk)
    for blk in blocks:
        out += blk
    out += bytes(-len(out) % 512)                           # whole sectors, like the original file
    print(f'segments {len(segs)}, image {len(img):#x}, data {sum(l for _, l in segs) / 1e6:.1f} MB -> file '
          f'{len(out) / 1e6:.2f} MB ({time.time() - t0:.0f} s)')
    # python check of every block before anything else
    for (addr, ln), blk in zip(segs, blocks):
        need(lz4_decompress(blk, ln) == img[addr:addr + ln], f'segment {addr:#x}')
    return bytes(out), segs


# ---- loader code (appended to ffinit.bin) ---------------------------------------------------------------------------
ICACHE_ON = f"""
icache_on:                              @ from FujiMod's entry: instruction cache on, then FujiMod's load routine
    mov r0, #0
    mcr p15, #0, r0, c7, c5, #0         @ ICIALLU
    dsb sy
    isb sy
    mrc p15, #0, r0, c1, c0, #0
    orr r0, r0, #0x1000
    mcr p15, #0, r0, c1, c0, #0
    isb sy
    b #{LOAD_ENTRY:#x}
"""
ICACHE_OFF = """
    mov r0, #0
    mcr p15, #0, r0, c7, c5, #0         @ ICIALLU
    mcr p15, #0, r0, c7, c5, #6         @ BPIALL
    dsb sy
    isb sy
    mrc p15, #0, r0, c1, c0, #0
    bic r0, r0, #0x1000
    mcr p15, #0, r0, c1, c0, #0
    isb sy
"""


def unpack_asm(base, icache=False):
    return f"""
unpack:                                 @ called instead of the jump to 0; never returns
    movw r0, #{CFG & 0xFFFF:#x}
    movt r0, #{CFG >> 16:#x}
    ldr r0, [r0]                        @ FujiMod cfg [0] = where the container was read
    ldr r1, [r0]
    movw r2, #{MAGIC & 0xFFFF:#x}
    movt r2, #{MAGIC >> 16:#x}
    cmp r1, r2
    movwne r0, #0x800
    blne #{FAIL_FN:#x}
    ldr r9, [r0, #8]                    @ image size
    ldr r10, [r0, #12]                  @ segments
    add r11, r0, #16                    @ table
    mov r4, #0                          @ RAM done up to here
seg_loop:
    cmp r10, #0
    beq tail
    ldr r6, [r11], #4                   @ RAM address
    ldr r7, [r11], #4                   @ RAM length
    ldr r8, [r11], #4                   @ file offset
    ldr lr, [r11], #4                   @ packed length
    add r8, r0, r8                      @ src
    add lr, r8, lr                      @ src end
    cmp r6, r4
    movwlo r0, #0x810
    bllo #{FAIL_FN:#x}
    mov r1, #0
    mov r2, #0
    mov r3, #0
    mov ip, #0
zf_seg:
    cmp r4, r6
    stmlo r4!, {{r1, r2, r3, ip}}
    blo zf_seg
    add r7, r6, r7                      @ dst end
    cmp r7, r9
    movwhi r0, #0x820
    blhi #{FAIL_FN:#x}
lz_loop:
    ldrb r1, [r8], #1                   @ token
    lsr r2, r1, #4                      @ literal length
    cmp r2, #15
    bne lz_lit
lz_lext:
    ldrb r3, [r8], #1
    add r2, r2, r3
    cmp r3, #255
    beq lz_lext
lz_lit:
    add r3, r4, r2
    cmp r3, r7
    bhi lz_bad
    add r3, r8, r2
    cmp r3, lr
    bhi lz_bad
lz_lcopy:
    subs r2, r2, #1
    ldrbpl r3, [r8], #1
    strbpl r3, [r4], #1
    bpl lz_lcopy
    cmp r8, lr
    beq lz_done
    ldrb r2, [r8], #1                   @ match offset
    ldrb r3, [r8], #1
    orr r2, r2, r3, lsl #8
    cmp r2, #0
    beq lz_bad
    sub r5, r4, r2                      @ match source, inside this segment
    cmp r5, r6
    blo lz_bad
    and r1, r1, #15
    cmp r1, #15
    bne lz_m
lz_mext:
    ldrb r3, [r8], #1
    add r1, r1, r3
    cmp r3, #255
    beq lz_mext
lz_m:
    add r1, r1, #4
    add r3, r4, r1
    cmp r3, r7
    bhi lz_bad
lz_mcopy:
    ldrb r3, [r5], #1
    strb r3, [r4], #1
    subs r1, r1, #1
    bne lz_mcopy
    cmp r8, lr
    bhs lz_bad
    b lz_loop
lz_done:
    cmp r4, r7
    bne lz_bad
    sub r10, r10, #1
    b seg_loop
lz_bad:
    movw r0, #0x900
    bl #{FAIL_FN:#x}
tail:
    mov r1, #0
    mov r2, #0
    mov r3, #0
    mov ip, #0
zf_tail:
    cmp r4, r9
    stmlo r4!, {{r1, r2, r3, ip}}
    blo zf_tail
{ICACHE_OFF if icache else ''}    mov r0, #0                          @ as FujiMod: jump to the image at 0
    bx r0
"""


def build(card, out, icache=False):
    img = (card / 'ffboot.bin').read_bytes()
    init = bytearray((card / 'ffinit.bin').read_bytes())
    need(len(init) == FILE_END - INIT_BASE, f'ffinit size {len(init)}')
    u = lambda a: struct.unpack_from('<I', init, a - INIT_BASE)[0]
    need((u(CFG), u(CFG + 4), u(CFG + 8)) == (0, len(img), zlib.crc32(img)), 'ffinit is not the loader of this ffboot')
    need(u(CFG + 12) == len(img) and TEMP >= len(img) + 0x1000000, 'work area / TEMP layout')
    need(u(JUMP_SITE) == 0xEB000000 | ((JUMP_FN - JUMP_SITE - 8) >> 2 & 0xFFFFFF), 'jump site')
    need(u(JUMP_FN) == 0xE3A00000 and u(JUMP_FN + 4) == 0xE12FFF10, 'jump to 0')
    need(len(img) % PAGE == 0, 'image size')
    need(u(ENTRY_SITE) == 0xEA000000 | ((LOAD_ENTRY - ENTRY_SITE - 8) >> 2 & 0xFFFFFF), 'loader entry branch')
    pack, segs = container(img)
    need(TEMP + len(pack) < 0x08000000, 'container too big for TEMP')
    ks = keystone.Ks(keystone.KS_ARCH_ARM, keystone.KS_MODE_ARM)
    code = bytes(ks.asm(unpack_asm(FILE_END, icache), FILE_END)[0])
    if icache:
        on_at = FILE_END + len(code)
        code += bytes(ks.asm(ICACHE_ON, on_at)[0])
        struct.pack_into('<I', init, ENTRY_SITE - INIT_BASE, 0xEA000000 | ((on_at - ENTRY_SITE - 8) >> 2 & 0xFFFFFF))
    need(FILE_END + len(code) < STACK_TOP - 0x10000, 'unpack code too long')
    struct.pack_into('<3I', init, CFG - INIT_BASE, TEMP, len(pack), zlib.crc32(pack))
    struct.pack_into('<I', init, JUMP_SITE - INIT_BASE, 0xEB000000 | ((FILE_END - JUMP_SITE - 8) >> 2 & 0xFFFFFF))
    init += code
    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffboot.bin').write_bytes(pack)
    (out / 'ffinit.bin').write_bytes(init)
    print('unpack code', len(code), 'bytes at', hex(FILE_END))
    return img, bytes(init), pack


# ---- check in Unicorn -------------------------------------------------------------------------------------------------
def emulate(img, init, pack):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(0xFFF00000, 0x40000)
    u.mem_map(0, 0x08000000)
    u.mem_write(INIT_BASE, init)
    u.mem_write(0, b'\xA5' * len(img))                      # garbage where the image goes
    for a in range(0xFFF02000, 0xFFF02900, 4):
        u.mem_write(a, struct.pack('<I', 0xE12FFF1E))       # boot ROM: bx lr everywhere, behaviour in the hook
    rd = lambda a: struct.unpack('<I', u.mem_read(a, 4))[0]
    cfg = [rd(CFG + 4 * k) for k in range(8)]
    st = {'pos': 0, 'calls': [], 'fail': None, 'done': False}

    def hook(uc, addr, size, _):
        r0, r1, r2 = (uc.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        if addr == cfg[4]:                                  # mount(work, "SD40_0")
            st['calls'].append('mount')
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == cfg[5]:                                # open(file, "ffboot.bin", 1)
            st['calls'].append('open')
            uc.mem_write(r0 + 0x10, struct.pack('<II', len(pack), 0))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == cfg[6]:                                # read(file, dst, n)
            st['calls'].append(f'read {r2:#x} -> {r1:#x}')
            uc.mem_write(r1, pack[st['pos']:st['pos'] + r2])
            st['pos'] += r2
            uc.mem_write(r0 + 0x50, struct.pack('<I', r2))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == cfg[7]:                                # close(file)
            st['calls'].append('close')
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == FAIL_FN:
            st['fail'] = r0
            uc.emu_stop()
        elif addr == 0:
            st['done'] = True
            uc.emu_stop()
    for a in cfg[4:8] + [FAIL_FN, 0]:
        u.hook_add(UC_HOOK_CODE, hook, begin=a, end=a)
    u.reg_write(UC_ARM_REG_SP, STACK_TOP)
    t0 = time.time()
    u.emu_start(ENTRY, 0xFFFFFFFF, count=2_000_000_000)
    print('boot ROM calls:', st['calls'], f'({time.time() - t0:.0f} s)')
    need(st['fail'] is None, f"loader failed with code {st['fail']:#x}" if st['fail'] is not None else '')
    need(st['done'], 'loader did not reach the jump to 0')
    ram = bytes(u.mem_read(0, len(img)))
    need(ram == img, 'RAM after unpacking differs from the image')
    print('RAM image after unpacking == input ffboot.bin (sha256 ' + hashlib.sha256(ram).hexdigest()[:16] + '...)')


def main():
    card, out = Path(sys.argv[1]), Path(sys.argv[2])
    img, init, pack = build(card, out, '--icache' in sys.argv[3:])
    emulate(img, init, pack)
    for name in ('ffboot.bin', 'ffinit.bin'):
        print(name, hashlib.sha256((out / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
