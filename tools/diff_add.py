"""Differential test of the add card (v3): every hooked entry point must behave exactly like stock for stock inputs.

Runs FujiMod's stock ffboot.bin and the card's ffboot.bin side by side in Unicorn, with the same memory set-up and the
same inputs, and compares each call's outcome: return value, callee-saved registers r4-r11 and sp, any output buffer
(or the fault kind and address, or running out of steps); and memory afterwards.
  * cfg reader 0x1272730: offsets 0..0x500000 (every 0x3FB) and all region boundaries; the card's virtual offsets
    must return its value table.
  * setting reader 0x1127328: every setp 0..0x853 x a 0/1 x b 0/1 x c 0/3/7 x d 0/1.
  * setting writer 0x10B6380: every setp x values 0..2 x c 0/7, and the film setp 0x42D with every stock value
    0..0x20 x c 0/3/7 x d 0/1; then all memory outside the card's area and its patches.
  * value-space converter 0x1142AE4 (every setp) and the film display conversion (stock 0x1023018, card conv_disp)
    for spaces 0..5 and every active slot; the three display call sites.
  * image pipeline on the real cfg: profile reader 0x1FF3B1C (12 modes x 18 films) and matrix builder 0x1FF34B0
    (18 films x 3 modes x both branches), with PROVIA chosen, REALA ACE chosen (every film but 0 must match),
    NOSTALGIC Neg. chosen (every film but 7) and PROVIA chosen again (all films, then memory); setting reader and
    display conversion in each case.
  * text: entry, lines, width, string 0x3DA6240 and the record readers 0x3DA62C4 / 0x3DA6338 on a synthetic block;
    on the real language blocks after the card's injection: every stock text of 6 blocks call by call (lines up to 3
    past each text's end), and the memory of all 35 blocks (only the injected bytes may differ, the copies exact).
  * language switch tail 0x3DA6814; icon accessors (w, h, type, ptr); extra stack depth of every hook.
The card's new ids (text, icons) and new film values are left out here; test_add.py checks those.

Usage: <venv python> -I diff_add.py <stock ffboot.bin> <card dir with ffboot.bin and build-log.json> <FWUP0026.DAT>
"""
import json
import struct
import sys
import time
from pathlib import Path

import numpy as np
from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE,
                     UC_PROT_EXEC)
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                               UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
                               UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

READER, GETTER, SETTER, VS_CONVERT, CONVERT_V = 0x01272730, 0x01127328, 0x010B6380, 0x01142AE4, 0x01023018
SETTER_DONE = 0x010B85C4                                       # the writer's store tail
STORE_CUR = 0x01A4678C + 0x2E9                                 # settings store, bank 0, current value of the film
CFG_BASE_PTR, CFG_HELPER_CALL = 0x0173A9A0, 0x0129F930
SETTINGS_FLAGS = 0x01AF35A8                                    # +0x800 active slot (0..6, else current), +0x7FD edit
FILM_SETP = 0x42D
PROFILE_FN, MATRIX_FN = 0x01FF3B1C, 0x01FF34B0
FM_FN = 0x02167EBC                                              # EXIF FilmMode of an image (ctx)
MX_GATE_FN, MX_FILM_FN = 0x012ECCA0, 0x012EC2D0                # matrix builder's helpers: gate / (ctx, &film)
FILMS, MODES = 18, 12
DISPLAY_SITES = (0x01FC8B00, 0x01177030, 0x01F4D6A4)
TXT = {'entry': 0x03DA6210, 'lines': 0x03DA5F7C, 'width': 0x03DA61A4}
STR_FN, REC8_FN, REC46_FN = 0x03DA6240, 0x03DA62C4, 0x03DA6338
ICO = {'w': 0x03DA63CC, 'h': 0x03DA6428, 't': 0x03DA6484, 'p': 0x03DA64E0}
LANG_PTR, LANG, LANG_SIZE, LANG_INDEX = 0x04078520, 0x008A0000, 0x40000, 0x01A6CC40 + 0x9F4
LANG_FLASH, LANG_N, TABLE_N, MOVED = 0x1E80000, 35, 3517, (703, 0, 536)
LANG_TAIL_SITE = 0x03DA6814
E_CFG = 0xC0274
MOD_LO, MOD_HI = 0x007FBB10, 0x008A0000
PATTERN, PATTERN_SIZE = 0x50000000, 0x00600000
STACK, STACK_SIZE = 0x60000000, 0x00100000
RET = STACK + STACK_SIZE - 0x1000
SP0 = RET - 0x1000
CTX, OUT = STACK + 0x1000, STACK + 0x2000
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
         UC_ARM_REG_R10, UC_ARM_REG_R11)
STEPS = 200_000
MAX_EXTRA_STACK = 512
# the camera's memory permissions while running (0x129C0C8 and block 6's 0x1D94588 call set_attr); both images run
# under them, so a write to read-only memory faults here as on the camera (v4 hung writing the tables at 0x24ED504)
_R, _W, _X = UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
CAMERA_PROT = [(0x01021000, 0x013DA000, _R | _X), (0x013DA000, 0x0162B000, _R), (0x0162B000, 0x01D85000, _R | _W),
               (0x01D85000, 0x02413000, _R | _X), (0x02413000, 0x025DD000, _R), (0x025DD000, 0x03A52000, _R | _W)]


def pattern_bytes(n):
    i = np.arange(n, dtype=np.uint32)
    return ((i * 2654435761) >> 13).astype(np.uint8).tobytes()


class Emu:
    def __init__(s, image):
        s.size = (len(image) + 0xFFFFF) & ~0xFFFFF
        u = s.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(0, s.size)
        u.mem_write(0, image)
        for lo, hi, prot in CAMERA_PROT:
            u.mem_protect(lo, hi - lo, prot)
        u.mem_map(PATTERN, PATTERN_SIZE)
        u.mem_write(PATTERN, pattern_bytes(PATTERN_SIZE))
        u.mem_map(STACK, STACK_SIZE)
        u.mem_write(CFG_BASE_PTR, struct.pack('<I', PATTERN))
        u.hook_add(UC_HOOK_CODE, s._ret_now, begin=CFG_HELPER_CALL, end=CFG_HELPER_CALL)   # page-in helper: no-op
        lang = bytearray(LANG_SIZE)                                # synthetic language block, records = pattern
        lang[0x20000:] = pattern_bytes(LANG_SIZE - 0x20000)
        for i in range(0xE00):
            struct.pack_into('<II', lang, 8 * i, ((i % 3) + 1) << 16 | (i * 7 & 0x3FF), LANG + 0x20000 + 16 * i)
        u.mem_write(LANG, bytes(lang))
        u.mem_write(LANG_PTR, struct.pack('<I', LANG))
        s.low, s.mx, s.reached = SP0, (1, 0), False

    @staticmethod
    def _ret_now(uc, addr, size, _):
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def _mx_gate(s, uc, addr, size, _):
        uc.reg_write(UC_ARM_REG_R0, s.mx[0])
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def _mx_film(s, uc, addr, size, _):
        uc.mem_write(uc.reg_read(UC_ARM_REG_R1), bytes([s.mx[1]]))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def _low_write(s, uc, access, addr, size, value, _):
        if addr < s.low:
            s.low = addr

    def _stop_here(s, uc, addr, size, _):
        s.reached = True
        uc.reg_write(UC_ARM_REG_PC, RET)

    def call(s, fn, *args, stack=(0, 0x5A5A5A5A), out=0, stop_at=None, depth=False):
        """Emulation always ends at RET: a stop inside the function (stop_at) is a hook that jumps to RET. (Ending at
        another address leaves a translated block at RET without the stop check, and later calls run past it.)"""
        u = s.u
        for r, v in zip(ARGS, args):
            u.reg_write(r, v & 0xFFFFFFFF)
        for i, r in enumerate(SAVED):
            u.reg_write(r, 0x4A4A4A00 + i)
        u.mem_write(SP0, b''.join(struct.pack('<I', v & 0xFFFFFFFF) for v in stack))
        u.reg_write(UC_ARM_REG_SP, SP0)
        u.reg_write(UC_ARM_REG_LR, RET)
        if out:
            u.mem_write(OUT, bytes(out))
        s.low, s.reached = SP0, False
        hooks = []
        if depth:
            hooks.append(u.hook_add(UC_HOOK_MEM_WRITE, s._low_write, begin=SP0 - 0x10000, end=SP0 - 1))
        if stop_at is not None:
            hooks.append(u.hook_add(UC_HOOK_CODE, s._stop_here, begin=stop_at, end=stop_at))
        if hooks:
            u.ctl_flush_tb()
        try:
            u.emu_start(fn, RET, count=STEPS)
        except UcError as e:
            return ('fault', e.errno, u.reg_read(UC_ARM_REG_PC))
        finally:
            for h in hooks:
                u.hook_del(h)
        pc = u.reg_read(UC_ARM_REG_PC)
        if pc != RET:
            return ('steps', pc)
        if stop_at is not None:
            return ('reached', stop_at) if s.reached else ('returned', u.reg_read(UC_ARM_REG_R0))
        res = ('ret', u.reg_read(UC_ARM_REG_R0), tuple(u.reg_read(r) for r in SAVED), u.reg_read(UC_ARM_REG_SP))
        return res + (bytes(u.mem_read(OUT, out)),) if out else res

    def run_tail(s, depth=False):
        """run the language switch's tail as 0x3DA6750 reaches it: {fp, lr} on the stack"""
        u = s.u
        for i, r in enumerate(SAVED):
            u.reg_write(r, 0x4A4A4A00 + i)
        sp = SP0 - 8
        u.mem_write(sp, struct.pack('<II', 0x1234, RET))
        u.reg_write(UC_ARM_REG_SP, sp)
        s.low = sp
        h = u.hook_add(UC_HOOK_MEM_WRITE, s._low_write, begin=SP0 - 0x10000, end=sp - 1) if depth else None
        if h is not None:
            u.ctl_flush_tb()
        try:
            u.emu_start(LANG_TAIL_SITE, RET, count=STEPS)
        except UcError as e:
            return ('fault', e.errno, u.reg_read(UC_ARM_REG_PC))
        finally:
            if h is not None:
                u.hook_del(h)
        return ('ret', u.reg_read(UC_ARM_REG_PC), u.reg_read(UC_ARM_REG_R0), tuple(u.reg_read(r) for r in SAVED),
                u.reg_read(UC_ARM_REG_SP))

    def mem(s, lo=0, n=None):
        return np.frombuffer(bytes(s.u.mem_read(lo, s.size - lo if n is None else n)), np.uint8)

    def w8(s, a, v):
        s.u.mem_write(a, bytes([v]))


def bl_target(img, a):
    w = struct.unpack_from('<I', img, a)[0]
    if w >> 24 != 0xEB:
        return None
    off = w & 0xFFFFFF
    return a + 8 + 4 * (off - 0x1000000 if off & 0x800000 else off)


def main():
    t0 = time.time()
    stock_img = Path(sys.argv[1]).read_bytes()
    card = Path(sys.argv[2])
    card_img = (card / 'ffboot.bin').read_bytes()
    dat = Path(sys.argv[3]).read_bytes().translate(bytes(255 - i for i in range(256)))
    log = json.loads((card / 'build-log.json').read_text(encoding='utf-8'))
    vbase, vlen = int(log['vbase'], 16), log['vtable_len']
    L = {k: int(v, 16) for k, v in log['layout'].items()}
    sym = {k: int(v, 16) for k, v in log['symbols'].items()}
    new_msgs = {int(v, 16) for v in log['msg_ids'].values()}
    new_icons = {int(v, 16) for v in log['icon_ids'].values()}
    new_icons |= {int(v, 16) for v in log.get('banner_ids', {}).values()}      # v6 / v7 only (repointed stock ids)
    k1 = {k: int(v, 16) for k, v in log['k1'].items()}
    rows = log['rows']
    lg = log['lang']
    reloc, reloc_len, moved_lo = int(lg['reloc'], 16), lg['reloc_len'], int(lg['moved_lo'], 16)
    tail, tail_sig, sig = int(lg['tail'], 16), int(lg['tail_sig'], 16), int(lg['sig'], 16)
    lang_map = card_img[L['lang_map']:L['lang_map'] + LANG_N]
    S, C = Emu(stock_img), Emu(card_img)
    fails = []

    def default_run(E, c):
        return E.call(c[0], *c[1], **(c[2] if len(c) > 2 else {}))

    def compare(name, calls, skip=None, run=default_run, expect=None):
        """expect(c): the call is meant to differ (a new film in use); those are counted apart. Returns that count."""
        n = diff = n_exp = d_exp = 0
        first, kinds = [], {}
        for c in calls:
            if skip and skip(c):
                continue
            a, b = run(S, c), run(C, c)
            n += 1
            kinds[a[0]] = kinds.get(a[0], 0) + 1
            if a[0] == 'fault' and a[2] == c[0]:
                kinds['fault at entry'] = kinds.get('fault at entry', 0) + 1
            if expect and expect(c):
                n_exp += 1
                d_exp += a != b
                continue
            if a != b:
                diff += 1
                if len(first) < 3:
                    first.append((hex(c[0]), [hex(x) for x in c[1]], a, b))
        more = f'; meant to differ: {d_exp} of {n_exp}' if n_exp else ''
        print(f'  {name}: {n} calls {kinds}, {diff} different{more}' + (f'\n    first: {first}' if first else ''))
        if diff:
            fails.append(name)
        return d_exp

    n0 = min(len(stock_img), len(card_img), S.size, C.size)
    load_equal = np.zeros(n0, bool)
    load_equal[:] = np.frombuffer(stock_img[:n0], np.uint8) == np.frombuffer(card_img[:n0], np.uint8)
    load_equal[MOD_LO:MOD_HI] = False

    persist = log.get('persist')
    mark_blocks = []                                           # the card's kept choice: signature + 16 markers, banks 0 / 1
    if persist:
        for a in (0, 1):
            b = int(persist['bank0'], 16) + a * int(persist['bank_size'], 16) + int(persist['offset'], 16)
            mark_blocks.append((b, b + 20))

    def mem_compare(name, allow=()):
        keep = load_equal.copy()
        for lo, hi in allow:
            keep[lo:hi] = False
        d = np.nonzero((S.mem(0, n0) != C.mem(0, n0)) & keep)[0]
        print(f'  {name}: {len(d)} bytes differ outside the card area and its patched bytes'
              + (f' (first {[hex(int(x)) for x in d[:8]]})' if len(d) else ''))
        if len(d):
            fails.append(name)

    # ---- cfg reader -----------------------------------------------------------------------------------------
    print('== cfg reader')
    offs = list(range(0, 0x500000, 0x3FB)) + [0x7FFFF, 0x80000, 0x80001, 0x80023, 0x80024, 0x80025, 0x41FFFF,
                                                0x420000, 0x42001F, 0x420020, 0x435CFF, 0x435D00, 0x43FFFF, 0x440000,
                                                0x46FFBF, 0x46FFC0, 0x4FFFFF, vbase - 1, vbase + vlen, vbase + vlen + 1,
                                                0xFFFFFFFF, 0x80000000]
    compare('stock offsets', [(READER, (o,)) for o in offs])
    vt = L['vtable']
    ok = [C.call(READER, vbase + k)[1] for k in range(vlen)] == list(card_img[vt:vt + vlen])
    print(f'  virtual offsets {vbase:#x}..+{vlen}: {"= value table" if ok else "WRONG"}')
    if not ok:
        fails.append('virtual offsets')

    # ---- settings -------------------------------------------------------------------------------------------
    print('== setting reader')
    calls = [(GETTER, (setp, a, b, c), {'stack': (d, 0x5A5A5A5A)}) for setp in range(0x854) for a in (0, 1)
             for b in (0, 1) for c in (0, 3, 7) for d in (0, 1)]
    compare('all setps', calls)

    print('== setting writer')
    calls = [(SETTER, (setp, v, 0, c)) for setp in range(0x854) for v in (0, 1, 2) for c in (0, 7)]
    calls += [(SETTER, (FILM_SETP, v, 0, c), {'stack': (d, 0x5A5A5A5A)}) for v in range(0x21)
              if v not in (k1['RA'], k1['NN']) for c in (0, 3, 7) for d in (0, 1)]
    compare('all setps values 0-2, film setp every stock value', calls)
    mem_compare('memory after the writer calls')

    # ---- value spaces and display ---------------------------------------------------------------------------
    print('== value-space converter and film display conversion')
    spaces = range(6)

    def new_value(c):
        setp, v, f = c[1][:3]
        raw = log.get('raw')                                    # v10: RAW-conversion film rows 18 / 19 (setp 0x67D)
        if raw and setp == int(raw['setp'], 16) and f == 0 and v in raw['rows'].values():
            return True
        return setp == FILM_SETP and ((f == 0 and v in (rows['RA'], rows['NN'])) or (f == 1 and v in (k1['RA'], k1['NN'])))

    calls = [(VS_CONVERT, (FILM_SETP, v, f, t)) for v in range(32) for f in spaces for t in spaces]
    calls += [(VS_CONVERT, (setp, v, f, t)) for setp in range(0x854) if setp != FILM_SETP
              for v in (0, 1, 2, 0x13, 24, 25, 0xFFFF) for (f, t) in ((0, 1), (1, 0), (3, 0), (0, 3), (4, 0), (0, 4), (2, 1))]
    compare('converter 0x1142AE4', calls, skip=new_value)

    def disp_run(E, c):
        if len(c) > 2:
            E.w8(SETTINGS_FLAGS + 0x800, c[2][0])
            E.w8(SETTINGS_FLAGS + 0x7FD, c[2][1])
        return E.call(CONVERT_V if E is S else sym['conv_disp'], *c[1])

    setps = sorted({0, 1, 2, 0x42C, FILM_SETP, 0x42E, 0x853} | set(range(0, 0x854, 97)))
    calls = [(CONVERT_V, (setp, v, f, t)) for setp in setps for v in range(32) for f in spaces for t in spaces]
    compare('stock 0x1023018 vs conv_disp', calls, skip=new_value, run=disp_run)
    calls = [(CONVERT_V, (FILM_SETP, v, 3, 0), (slot, dd)) for slot in (0, 3, 6, 7, 0xFF) for dd in (0, 1, 2)
             for v in range(32)]
    compare('film k3 -> row for every active slot / edit flag', calls, run=disp_run)
    for a in DISPLAY_SITES:
        st, ct = bl_target(stock_img, a), bl_target(card_img, a)
        ok = st == CONVERT_V and ct == sym['conv_disp']
        print(f'  display call site {a:#x}: stock bl {st:#x}, card bl {ct:#x} ({"ok" if ok else "WRONG"})')
        if not ok:
            fails.append(f'display site {a:#x}')

    # ---- image pipeline -------------------------------------------------------------------------------------
    print('== image pipeline on the real cfg (fresh emulators: after the writer calls above the film writer returns early)')
    S, C = Emu(stock_img), Emu(card_img)
    cfg = dat[E_CFG:E_CFG + PATTERN_SIZE]
    cfg += pattern_bytes(PATTERN_SIZE)[:PATTERN_SIZE - len(cfg)]
    for E in (S, C):
        E.u.mem_write(PATTERN, cfg)
        E.w8(SETTINGS_FLAGS + 0x800, 0xFF)                     # the active settings are the current ones (c 7)
        E.w8(SETTINGS_FLAGS + 0x7FD, 0)

    def pipe_run(E, c, depth=False):
        if c[0] == PROFILE_FN:
            return E.call(PROFILE_FN, *c[1], out=3, depth=depth)
        film, mode, gate = c[2]
        ctx = bytearray(0x200)
        ctx[0x136] = mode
        E.u.mem_write(CTX, bytes(ctx))
        E.mx = (gate, film)
        hs = [E.u.hook_add(UC_HOOK_CODE, E._mx_gate, begin=MX_GATE_FN, end=MX_GATE_FN),
              E.u.hook_add(UC_HOOK_CODE, E._mx_film, begin=MX_FILM_FN, end=MX_FILM_FN)]
        E.u.ctl_flush_tb()
        try:
            return E.call(MATRIX_FN, OUT, CTX, out=20, depth=depth)
        finally:
            for h in hs:
                E.u.hook_del(h)

    pipe_calls = ([(PROFILE_FN, (m, f, OUT)) for m in range(MODES) for f in range(FILMS)]
                  + [(MATRIX_FN, (OUT, CTX), (f, mode, gate)) for f in range(FILMS) for mode in (0, 1, 2) for gate in (0, 1)])
    film_of = lambda c: c[1][1] if c[0] == PROFILE_FN else c[2][0]

    def fm_run(E, c):
        k3, mode, x9b6, x5af = c[2]
        ctx = bytearray(0x1000)
        ctx[0x5B0], ctx[0x5C4], ctx[0x9B6], ctx[0x5AF] = mode, k3, x9b6, x5af
        E.u.mem_write(CTX, bytes(ctx))
        return E.call(FM_FN, CTX)

    fm_calls = [(FM_FN, (CTX,), (k3, mode, a, b)) for k3 in range(0x21)
                for mode in (0, 2, 3, 4, 5, 0xE, 0x19, 0x1D, 0x21, 0x24, 0x2C, 0x2D, 0x30) for (a, b) in ((0, 0), (3, 0), (3, 1))]
    getter_calls = [(GETTER, (setp, a, b, c), {'stack': (d, 0x5A5A5A5A)}) for setp in range(0x854) for a in (0, 1)
                    for b in (0, 1) for c in (0, 7) for d in (0, 1)]
    the_current = lambda c: c[1][0] == FILM_SETP and c[1][1] == 0 and c[1][2] != 1 and c[1][3] == 7 and c[2]['stack'][0] == 0
    disp_calls = [(CONVERT_V, (FILM_SETP, v, f, t)) for v in range(32) for f in spaces for t in spaces]

    def choose(stock_value, card_value):
        """choose a film in both (writer up to its store); the store must hold the host film, the card its marker"""
        a = S.call(SETTER, FILM_SETP, stock_value, 0, 7, stop_at=SETTER_DONE)
        b = C.call(SETTER, FILM_SETP, card_value, 0, 7, stop_at=SETTER_DONE)
        host = {k1['RA']: k1['PROVIA'], k1['NN']: k1['CN']}.get(card_value, card_value)
        marker = {k1['RA']: 1, k1['NN']: 2}.get(card_value, 0)
        if persist:                                            # v4: bank 0's kept block (signature + markers)
            blk = mark_blocks[0][0]
            sig_ok = int.from_bytes(bytes(C.u.mem_read(blk, 4)), 'little') == int(persist['sig'], 16)
            card_marker = C.u.mem_read(blk + 4 + 7 * 2, 1)[0] if sig_ok else 0
        else:
            card_marker = C.u.mem_read(L['markers'] + 14, 1)[0]
        got = (S.u.mem_read(STORE_CUR, 1)[0], C.u.mem_read(STORE_CUR, 1)[0], card_marker)
        if got != (stock_value, host, marker):
            print(f'  choosing {card_value:#x}: store stock/card, card marker {got} (want {(stock_value, host, marker)});'
                  f' writer {a} / {b}')
            fails.append('choose a film')

    for name, sv, cv, film, k3 in (('PROVIA chosen', 1, 1, None, None),
                                   ('REALA ACE chosen', 1, k1['RA'], 0, 0),
                                   ('NOSTALGIC Neg. chosen', 0x10, k1['NN'], 7, 0x13),
                                   ('PROVIA chosen again', 1, 1, None, None)):
        print(f'  -- {name}')
        choose(sv, cv)
        new = film is not None
        d1 = compare('profile reader + matrix builder', pipe_calls, run=pipe_run,
                     expect=(lambda c, f=film: film_of(c) == f) if new else None)
        d2 = compare('setting reader', getter_calls, expect=the_current if new else None)
        d3 = compare('film display conversion', disp_calls, skip=new_value, run=disp_run,
                     expect=(lambda c, k=k3: c[1] == (FILM_SETP, k, 3, 0)) if new else None)
        d4 = compare('EXIF FilmMode (every k3 x shooting mode)', fm_calls, run=fm_run,
                     expect=(lambda c, k=k3: c[2][0] == k) if new else None)
        if new and not (d1 and d2 == 1 and d3 == 1 and d4):
            print(f'  the new film did not take effect: pipeline {d1}, reader {d2}, display {d3}, EXIF {d4}')
            fails.append(f'{name}: no effect')
    mem_compare('memory after the four cases (outside the kept-choice blocks)', allow=mark_blocks)

    # ---- text -----------------------------------------------------------------------------------------------
    def text_calls(ids, lines_of):
        calls = []
        for i in ids:
            calls += [(TXT['entry'], (i,)), (TXT['lines'], (i,)), (TXT['width'], (i,))]
            for ln in range(lines_of(i)):
                calls += [(STR_FN, (i, ln)), (REC8_FN, (i, ln, 1)), (REC46_FN, (i, ln, OUT, OUT + 2), {'out': 4})]
        return calls

    new_id = lambda c: c[1][0] in new_msgs
    print('== text accessors, synthetic block')
    ids = list(range(0xE00)) + [0xFFFFFFFF, 0x80000000, 0x10000, 0xFFFF, 0xFE000000]
    compare('entry / lines / width / string / record fields, lines 0-3', text_calls(ids, lambda i: 4), skip=new_id)

    print('== real language blocks (the card injects its texts on the first access)')
    blk = lambda k: dat[0x274 + LANG_FLASH + k * LANG_SIZE:0x274 + LANG_FLASH + (k + 1) * LANG_SIZE]

    def load_block(k, index=None):
        b = blk(k)
        for E in (S, C):
            E.u.mem_write(LANG, b)
            E.u.mem_write(LANG_PTR, struct.pack('<I', LANG))
            E.w8(LANG_INDEX, k if index is None else index)
        return b

    allowed = np.zeros(LANG_SIZE, bool)
    for i in MOVED:
        allowed[8 * i + 4:8 * i + 8] = True
    allowed[moved_lo - LANG:moved_lo - LANG + 8 * len(new_msgs)] = True
    allowed[tail - LANG:] = True

    def block_check(index):
        ms, mc = S.mem(LANG, LANG_SIZE), C.mem(LANG, LANG_SIZE)
        bad = np.nonzero((ms != mc) & ~allowed)[0]
        word = lambda m, a: int(struct.unpack_from('<I', m.tobytes(), a - LANG)[0])
        problems = []
        if len(bad):
            problems.append(f'{len(bad)} bytes outside the injected ones differ (first {[hex(LANG + int(x)) for x in bad[:4]]})')
        if [word(mc, LANG + 8 * i + 4) for i in MOVED] != [reloc, reloc + 12, reloc + 24]:
            problems.append('moved entries not repointed')
        if mc[reloc - LANG:reloc - LANG + reloc_len].tobytes() != ms[moved_lo - LANG:moved_lo - LANG + reloc_len].tobytes():
            problems.append('moved copy differs from the stock bytes')
        if word(mc, tail_sig) != sig + lang_map[index]:
            problems.append(f'signature {word(mc, tail_sig):#x}')
        return problems

    detail = (0, 1, 5, 9, 10, 34)
    ids = list(range(TABLE_N)) + [0xDC1, 0xDC2, 0xDFF, 0xFFFF, 0xFE000000]
    bad_blocks = []
    for k in range(LANG_N):
        b = load_block(k)
        if k in detail:
            count = lambda i: min((struct.unpack_from('<I', b, 8 * i)[0] >> 16) + 3, 12) if i < TABLE_N else 2
            compare(f'block {k} (set {lg["sets"][lang_map[k]]}): every stock text', text_calls(ids, count), skip=new_id)
        else:
            for E in (S, C):
                E.call(TXT['lines'], 0x10)
        p = block_check(k)
        if p:
            bad_blocks.append((k, p))
    print(f'  memory of all {LANG_N} blocks after the injection: '
          + ('only the injected bytes differ, moved copies exact, signatures right' if not bad_blocks else f'{bad_blocks}'))
    if bad_blocks:
        fails.append('language block memory')

    print('== language switch tail (English block, Traditional Chinese index: the card re-injects)')
    load_block(1, index=9)
    a, b = S.run_tail(), C.run_tail()
    ok = a == b and a[0] == 'ret' and a[2] == LANG
    print(f'  return / registers / sp: {"same as stock" if ok else f"stock {a}, card {b}"}')
    p = block_check(9)
    print(f'  block memory: {"ok" if not p else p}')
    if not ok or p:
        fails.append('language switch tail')

    # ---- icons ----------------------------------------------------------------------------------------------
    print('== icon accessors')
    ids = list(range(0xFF000000, 0xFF001001)) + [0, 1, 0x7F5, 0xFE000000, 0xFEFFFFFF, 0xFFFFFFFF, 0x80000000]
    for name, fn in ICO.items():
        compare(name, [(fn, (i,)) for i in ids], skip=lambda c: c[1][0] in new_icons)

    # ---- stack ----------------------------------------------------------------------------------------------
    print('== extra stack depth of the hooks (bytes below the caller\'s sp)')
    for E in (S, C):
        E.u.mem_write(PATTERN, cfg)
        E.w8(SETTINGS_FLAGS + 0x800, 0xFF)
        E.w8(SETTINGS_FLAGS + 0x7FD, 0)

    def depth(E, fn, *args, **kw):
        r = E.call(fn, *args, depth=True, **kw)
        return SP0 - E.low, r

    rows_out = []

    def measure(name, ds, dc):
        rows_out.append((name, ds, dc))

    choose(0x10, k1['NN'])
    measure('setting reader, film', depth(S, GETTER, FILM_SETP, 0, 0, 7)[0], depth(C, GETTER, FILM_SETP, 0, 0, 7)[0])
    measure('setting writer, film (to the store)', depth(S, SETTER, FILM_SETP, 1, 0, 7, stop_at=SETTER_DONE)[0],
            depth(C, SETTER, FILM_SETP, 1, 0, 7, stop_at=SETTER_DONE)[0])
    choose(0x10, k1['NN'])
    measure('display conversion (NN in use)', depth(S, CONVERT_V, FILM_SETP, 0x13, 3, 0)[0],
            depth(C, sym['conv_disp'], FILM_SETP, 0x13, 3, 0)[0])
    for E in (S, C):
        pipe_run(E, (PROFILE_FN, (0, 7, OUT)), depth=True)
        E.d_prof = SP0 - E.low
    measure('profile reader (descriptors swapped in)', S.d_prof, C.d_prof)
    choose(1, 1)
    for E in (S, C):
        pipe_run(E, (MATRIX_FN, (OUT, CTX), (7, 0, 1)), depth=True)
        E.d_mx = SP0 - E.low
    measure('matrix builder (descriptors swapped back)', S.d_mx, C.d_mx)
    measure('text string', depth(S, STR_FN, 0x10, 0)[0], depth(C, STR_FN, 0x10, 0)[0])
    load_block(5)
    measure('text lines, first access after a load (injection)', depth(S, TXT['lines'], 0x10)[0], depth(C, TXT['lines'], 0x10)[0])
    load_block(1, index=9)
    S.run_tail(depth=True)
    C.run_tail(depth=True)
    measure('language switch tail (injection)', SP0 - 8 - S.low, SP0 - 8 - C.low)
    for name, ds, dc in rows_out:
        flag = '' if dc - ds <= MAX_EXTRA_STACK else '  TOO DEEP'
        print(f'  {name}: stock {ds}, card {dc} (+{dc - ds}){flag}')
        if flag:
            fails.append(f'stack: {name}')

    print(f'({time.time() - t0:.0f} s)')
    print('FAILED: ' + ', '.join(fails) if fails else 'stock behaviour identical everywhere tested')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
