"""Run the add card's (v3) hooks on the real firmware code in Unicorn (ARM) and check every result.

Loads the built ffboot.bin at RAM 0 and calls the camera's own setting writer / reader, value-space converter,
display conversion, image-pipeline readers, text and icon accessors through the patched entry points. The
language tests load real language blocks (Simplified Chinese, English) from FWUP0026.DAT at 0x8A0000.
Writes <card>/sim_ra.bin and <card>/sim_nn.bin (memory after choosing each film, with the descriptor tables as the
pipeline reads them through the card's hooks) for verify_add.py. Runs with the camera's memory permissions.

Usage: <venv python> -I test_add.py <add card dir> <FWUP0026.DAT>
"""
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_FP, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R8, UC_ARM_REG_R9

SETTER, GETTER, READER = 0x010B6380, 0x01127328, 0x01272730
SETTER_DONE = 0x010B85C4
VS_CONVERT = 0x01142AE4
PROFILE_FN = 0x01FF3B1C
FM_FN = 0x02167EBC                                              # EXIF FilmMode of an image (ctx)
FM_CTX = 0x04E90000
TXT = {'entry': 0x03DA6210, 'lines': 0x03DA5F7C, 'width': 0x03DA61A4}
STR_FN = 0x03DA6240
ICO = {'w': 0x03DA63CC, 'h': 0x03DA6428, 't': 0x03DA6484, 'p': 0x03DA64E0}
STORE = 0x01A4678C
SETTINGS_FLAGS = 0x01AF35A8
PROFILE, FILM_MATRIX, FILMS = 0x024ED504, 0x024EDEB0, 18
LANG_PTR, LANG_INDEX, LANG_LOAD = 0x04078520, 0x01A6CC40 + 0x9F4, 0x008A0000
IMAGE = 0x01AF9C00                                             # saved settings image (main record in flash)
COMMIT, LOAD_MAIN, BANK_COPY = 0x010B2F44, 0x010B3038, 0x010B30D4   # bank 0 -> image; image -> dst; bank 0 <-> 1
RET = 0x04F00000
STACK_TOP = 0x04FF0000
OUT = 0x04E80000


# the camera's memory permissions while running (0x129C0C8 and block 6's 0x1D94588 call set_attr): a write to
# read-only memory faults here as it does on the camera (v4 wrote the descriptor tables at 0x24ED504 and hung it)
R, W, X = UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
CAMERA_PROT = [(0x01021000, 0x013DA000, R | X), (0x013DA000, 0x0162B000, R), (0x0162B000, 0x01D85000, R | W),
               (0x01D85000, 0x02413000, R | X), (0x02413000, 0x025DD000, R), (0x025DD000, 0x03A52000, R | W)]


class Emu:
    def __init__(s, image):
        s.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        s.size = (len(image) + 0xFFFFF) & ~0xFFFFF
        s.u.mem_map(0, s.size)
        s.u.mem_write(0, image)
        for lo, hi, prot in CAMERA_PROT:
            s.u.mem_protect(lo, hi - lo, prot)
        s.u.mem_map(0x04E00000, 0x00200000)
        # the OS is not running here: the settings image functions find no semaphore (0x1288634 -> 0) and report that
        # through the system log 0x1298CC4, which needs the kernel; the log call is skipped, everything else runs
        s.u.hook_add(UC_HOOK_CODE, lambda uc, a, sz, _: uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR)),
                     begin=0x01298CC4, end=0x01298CC4)

    def call(s, fn, *args, stack=(), stop=None):
        for r, v in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            s.u.reg_write(r, v & 0xFFFFFFFF)
        sp = STACK_TOP - 0x100
        for i, v in enumerate(stack):
            s.u.mem_write(sp + 4 * i, struct.pack('<I', v))
        s.u.reg_write(UC_ARM_REG_SP, sp)
        s.u.reg_write(UC_ARM_REG_LR, RET)
        s.u.emu_start(fn, stop or RET, count=2_000_000)
        return s.u.reg_read(UC_ARM_REG_R0), s.u.reg_read(UC_ARM_REG_PC)

    def r8(s, a):
        return s.u.mem_read(a, 1)[0]

    def r32(s, a):
        return struct.unpack('<I', s.u.mem_read(a, 4))[0]

    def w8(s, a, v):
        s.u.mem_write(a, bytes([v]))

    def utf16(s, a):
        out = b''
        while len(out) < 4000:
            c = bytes(s.u.mem_read(a + len(out), 2))
            if c == b'\0\0':
                break
            out += c
        return out.decode('utf-16-le', 'surrogatepass')


def main():
    d = Path(sys.argv[1])
    dat = Path(sys.argv[2]).read_bytes().translate(bytes(255 - i for i in range(256)))
    lang_block = lambda k: dat[0x274 + 0x1E80000 + k * 0x40000:0x274 + 0x1E80000 + (k + 1) * 0x40000]
    image = (d / 'ffboot.bin').read_bytes()
    log = json.loads((d / 'build-log.json').read_text(encoding='utf-8'))
    L = {k: int(v, 16) for k, v in log['layout'].items()}
    sym = {k: int(v, 16) for k, v in log['symbols'].items()}
    sets = {k: [int(x, 16) for x in v] for k, v in log['sets'].items()}
    icon_ids = {k: int(v, 16) for k, v in log['icon_ids'].items()}
    icon0, icon_limit = min(icon_ids.values()), 0xFF000000 | int(log['icon_limit'], 16)
    vbase, vlen = int(log['vbase'], 16), log['vtable_len']
    K = {k: int(v, 16) for k, v in log['k1'].items()}
    ROW = log['rows']
    lang = log['lang']
    texts, set_names, set_of = lang['texts'], lang['sets'], lang['set_of_index']
    tail_sig, sig = int(lang['tail_sig'], 16), int(lang['sig'], 16)
    msg = {k: int(v, 16) for k, v in log['msg_ids'].items()}
    P = {k: int(v, 16) for k, v in log['persist'].items() if k != 'free'}
    e = Emu(image)
    fails = []

    def check(name, got, want):
        ok = got == want
        print(f'  {"ok  " if ok else "FAIL"} {name}: {got if not isinstance(got, int) else hex(got)}'
              + ('' if ok else f'  (want {want if not isinstance(want, int) else hex(want)})'))
        if not ok:
            fails.append(name)

    def film_desc(film):
        """the descriptors the pipeline reads for a film: through the card's read hooks for films 0 / 7 (v5), else the tables"""
        if film == 0:
            return [e.call(sym['matx_desc'], 0, 0, 0)[0]] + [e.call(sym['prof_desc'], m, 0)[0] for m in range(12)]
        if film == 7:
            return [e.call(sym['matx_desc'], 0, 0, 7)[0]] + [e.call(sym['prof7_desc'], m)[0] for m in range(12)]
        return [e.r32(FILM_MATRIX + 4 * film)] + [e.r32(PROFILE + (m * FILMS + film) * 4) for m in range(12)]

    tables0 = bytes(e.u.mem_read(PROFILE, 12 * FILMS * 4)) + bytes(e.u.mem_read(FILM_MATRIX, FILMS * 4))

    def snapshot():
        """memory as the pipeline sees it: the descriptor tables hold what the read hooks answer for films 0 and 7"""
        m = bytearray(e.u.mem_read(0, len(image)))
        for film in (0, 7):
            dsc = film_desc(film)
            struct.pack_into('<I', m, FILM_MATRIX + 4 * film, dsc[0])
            for k in range(12):
                struct.pack_into('<I', m, PROFILE + (k * FILMS + film) * 4, dsc[1 + k])
        return bytes(m)

    def marker(a, c, dd):
        if a >= 2:
            return e.r8(L['markers'] + (a * 8 + c) * 2 + dd)
        block = P['bank0'] + a * P['bank_size'] + P['offset']
        return e.r8(block + 4 + c * 2 + dd) if e.r32(block) == P['sig'] else 0

    def block_bytes(a=0):
        b = P['bank0'] + a * P['bank_size'] + P['offset']
        return bytes(e.u.mem_read(b, 20))

    def setter(value, a=0, c=7, dd=0):
        return e.call(SETTER, 0x42D, value, a, c, stack=(dd,), stop=SETTER_DONE)[1]

    def getter(a=0, b=0, c=7, dd=0):
        return e.call(GETTER, 0x42D, a, b, c, stack=(dd,))[0]

    def store(c=7):
        return e.r8(STORE + (0x2E9 if c == 7 else 0x9A6B + c * 0x1E0))

    def disp(k3):
        return e.call(sym['conv_disp'], 0x42D, k3, 3, 0)[0]

    def filmmode(k3, mode=0):                                    # the EXIF writer's FilmMode for an image of film k3
        e.u.mem_write(FM_CTX, bytes(0x1000))
        e.w8(FM_CTX + 0x5B0, mode)
        e.w8(FM_CTX + 0x5C4, k3)
        return e.call(FM_FN, FM_CTX)[0]

    def pipeline():                                             # the profile reader on films 0 and 7 (must not fault)
        e.call(PROFILE_FN, 0, 0, OUT)
        e.call(PROFILE_FN, 0, 7, OUT)

    def active(c):
        e.w8(SETTINGS_FLAGS + 0x800, 0xFF if c == 7 else c)     # 0..6 -> custom slot, other -> 7

    active(7)
    print('== PROVIA chosen (k1 1)')
    check('writer reaches its store tail', setter(K['PROVIA']), SETTER_DONE)
    check('a stock film writes nothing into the settings bank', block_bytes(), bytes(20))
    check('store', store(), K['PROVIA'])
    check('reader', getter(), K['PROVIA'])
    check('display k3 0 -> row', disp(0), ROW['PROVIA'])
    pipeline()
    check('film 0 / 7 descriptors stock', (film_desc(0), film_desc(7)), (sets['PROVIA'], sets['CN']))
    check('EXIF FilmMode PROVIA / CLASSIC Neg. / Velvia', (filmmode(0), filmmode(0x13), filmmode(3)), (0, 0x800, 0x200))

    print('== NOSTALGIC Neg. chosen (k1 0x19)')
    setter(K['NN'])
    check('store holds CLASSIC Neg.', store(), K['CN'])
    check('marker', marker(0, 7, 0), 2)
    check('reader answers NN', getter(), K['NN'])
    check('reader for defaults (b 1) is not NN', getter(b=1) == K['NN'], False)
    check('display k3 0x13 -> NN row', disp(0x13), ROW['NN'])
    check('display k3 0 -> PROVIA row', disp(0), ROW['PROVIA'])
    pipeline()
    check('film 7 descriptors = NN', film_desc(7), sets['NN'])
    check('film 0 descriptors stock', film_desc(0), sets['PROVIA'])
    check('EXIF FilmMode: NN 0xA00, PROVIA stays 0', (filmmode(0x13), filmmode(0)), (0xA00, 0))
    (d / 'sim_nn.bin').write_bytes(snapshot())

    print('== REALA ACE chosen (k1 0x18)')
    setter(K['RA'])
    check('store holds PROVIA', store(), K['PROVIA'])
    check('marker', marker(0, 7, 0), 1)
    check('reader answers RA', getter(), K['RA'])
    check('display k3 0 -> RA row', disp(0), ROW['RA'])
    check('display k3 0x13 -> CN row', disp(0x13), ROW['CN'])
    pipeline()
    check('film 0 descriptors = RA', film_desc(0), sets['RA'])
    check('film 7 descriptors back to stock', film_desc(7), sets['CN'])
    check('EXIF FilmMode: RA 0xB00, CLASSIC Neg. stays 0x800', (filmmode(0), filmmode(0x13)), (0xB00, 0x800))
    (d / 'sim_ra.bin').write_bytes(snapshot())

    print('== PROVIA chosen again')
    setter(K['PROVIA'])
    check('marker cleared', marker(0, 7, 0), 0)
    check('reader', getter(), K['PROVIA'])
    check('display', disp(0), ROW['PROVIA'])
    pipeline()
    check('film 0 descriptors stock', film_desc(0), sets['PROVIA'])
    check('EXIF FilmMode back to 0', filmmode(0), 0)

    print('== the active settings are custom slot C3 (c 2)')
    setter(K['RA'])                                             # current (c 7) = RA, not active
    active(2)
    setter(K['NN'], c=2)
    check('slot store', store(2), K['CN'])
    check('slot reader', getter(c=2), K['NN'])
    check('display follows the active slot: NN', disp(0x13), ROW['NN'])
    check('display: PROVIA row stays PROVIA', disp(0), ROW['PROVIA'])
    pipeline()
    check('pipeline: film 7 = NN, film 0 stock', (film_desc(7), film_desc(0)), (sets['NN'], sets['PROVIA']))
    active(7)
    check('back to c 7: display RA', disp(0), ROW['RA'])
    pipeline()
    check('pipeline: film 0 = RA, film 7 stock', (film_desc(0), film_desc(7)), (sets['RA'], sets['CN']))

    print('== marker is ignored once the store no longer holds the host film')
    e.w8(STORE + 0x2E9, 4)                                      # e.g. a raw copy put Velvia there
    check('reader', getter(), 4)
    check('display', disp(0), ROW['PROVIA'])
    pipeline()
    check('pipeline back to stock', film_desc(0), sets['PROVIA'])
    setter(K['PROVIA'])

    print('== edit buffer (d 1) keeps its own marker')
    setter(K['RA'], c=3, dd=1)
    check('edit marker', marker(0, 3, 1), 1)
    check('edit reader', getter(c=3, dd=1), K['RA'])
    check('slot c3 (d 0) unaffected', getter(c=3), e.r8(STORE + 0x9A6B + 3 * 0x1E0))

    print("== the choice is kept in the settings bank and survives a power cycle (the camera's own save and load)")
    active(7)
    setter(K['NN'])
    check('bank 0 block signature', e.r32(P['bank0'] + P['offset']), P['sig'])
    e.call(BANK_COPY, 0)                                        # the camera's bank 0 -> bank 1 snapshot
    check('bank 1 snapshot reads NN', getter(a=1), K['NN'])
    r = e.call(COMMIT)                                          # bank 0 main area -> saved image
    check('saved image: signature', e.r32(IMAGE + P['offset']), P['sig'])
    check('saved image: marker for the current settings', e.r8(IMAGE + P['offset'] + 4 + 7 * 2), 2)
    check('saved image: stored film is CLASSIC Neg.', e.r8(IMAGE + 0x2E9), K['CN'])
    e.u.mem_write(P['bank0'], bytes(P['bank_size']))            # power off: the working settings are gone
    check('after power-off the reader no longer answers NN', getter() == K['NN'], False)
    e.call(LOAD_MAIN, P['bank0'] + 8)                           # start-up: saved image -> bank 0 main area
    check('after start-up: store', store(), K['CN'])
    check('after start-up: reader answers NN', getter(), K['NN'])
    check('after start-up: display NN', disp(0x13), ROW['NN'])
    pipeline()
    check('after start-up: film 7 descriptors = NN', film_desc(7), sets['NN'])
    setter(K['PROVIA'])
    check('choosing PROVIA clears the kept marker', marker(0, 7, 0), 0)
    e.call(COMMIT)
    check('saved image: marker cleared', e.r8(IMAGE + P['offset'] + 4 + 7 * 2), 0)
    print('== a garbage block without the signature is ignored')
    blk = P['bank0'] + P['offset']
    e.u.mem_write(blk, bytes([0xAA, 0xBB, 0xCC, 0xDD]) + bytes([1] * 16))
    check('reader (stored PROVIA, garbage marker 1)', getter(), K['PROVIA'])
    check('display', disp(0), ROW['PROVIA'])
    setter(K['PROVIA'])
    check('choosing a stock film still writes nothing there', block_bytes()[:4], bytes([0xAA, 0xBB, 0xCC, 0xDD]))
    e.u.mem_write(blk, bytes(20))

    print('== other settings pass straight through')
    check('ACROS filter writer runs to its tail', e.call(SETTER, 0x42E, 1, 0, 7, stack=(0,), stop=SETTER_DONE)[1], SETTER_DONE)

    print('== value-space conversions (setp 0x42D)')
    conv = lambda v, f, t: e.call(VS_CONVERT, 0x42D, v, f, t)[0]
    check('row 24 -> k1', conv(ROW['RA'], 0, 1), K['RA'])
    check('k1 0x18 -> row', conv(K['RA'], 1, 0), ROW['RA'])
    check('row 25 -> k1', conv(ROW['NN'], 0, 1), K['NN'])
    check('k1 0x19 -> row', conv(K['NN'], 1, 0), ROW['NN'])
    check('row 24 -> k3 (PROVIA)', conv(ROW['RA'], 0, 3), 0)
    check('row 25 -> k3 (CLASSIC Neg.)', conv(ROW['NN'], 0, 3), 0x13)
    check('k3 0 -> row (stock: PROVIA)', conv(0, 3, 0), ROW['PROVIA'])
    check('k1 1 -> row (stock)', conv(1, 1, 0), ROW['PROVIA'])

    def read_text(mid):
        a, p = e.r32(LANG_LOAD + 8 * mid), e.r32(LANG_LOAD + 8 * mid + 4)
        return [e.utf16(e.r32(p + 12 * k)) for k in range(a >> 16)]

    def stock_text(block, mid):
        a, p = struct.unpack_from('<II', block, 8 * mid)
        return [e.utf16(struct.unpack_from('<I', block, p - LANG_LOAD + 12 * k)[0]) for k in range(a >> 16)]

    def check_lang(name, block):
        t = texts[name]
        check(f'{name}: lines RA name / desc', (e.call(TXT['lines'], msg['RA_NAME'])[0], e.call(TXT['lines'], msg['RA_DESC'])[0]),
              (len(t['RA_NAME']), len(t['RA_DESC'])))
        check(f'{name}: entry address', e.call(TXT['entry'], msg['NN_NAME'])[0], LANG_LOAD + 8 * msg['NN_NAME'])
        check(f'{name}: width NN name', e.call(TXT['width'], msg['NN_NAME'])[0], 400)
        for key, mid in msg.items():
            check(f'{name}: {key} text in the table', read_text(mid), t[key])
            got = [e.utf16(e.call(STR_FN, mid, k)[0]) for k in range(len(t[key]))]
            check(f'{name}: {key} via the string accessor', got, t[key])
        check(f'{name}: string accessor clamps the line', e.utf16(e.call(STR_FN, msg['RA_NAME'], 5)[0]), t['RA_NAME'][0])
        via = [i for i in range(1, 3517, 7) if [e.utf16(e.call(STR_FN, i, k)[0]) for k in range(len(stock_text(block, i)))] != stock_text(block, i)]
        check(f'{name}: stock ids via the string accessor (every 7th)', via, [])
        check(f'{name}: signature', e.r32(tail_sig), sig + set_names.index(name))
        diffs = [i for i in range(3517) if read_text(i) != stock_text(block, i)]
        check(f'{name}: all 3517 stock texts unchanged (moved ones included)', diffs, [])

    print('== language block: Simplified Chinese (index 5)')
    zh = lang_block(5)
    e.u.mem_write(LANG_LOAD, zh)
    e.u.mem_write(LANG_PTR, struct.pack('<I', LANG_LOAD))
    e.w8(LANG_INDEX, 5)
    e.call(TXT['lines'], 0x2E4)                                 # any text access injects lazily
    check_lang('zh_hans', zh)

    print('== language reloaded: English (index 1)')
    en = lang_block(1)
    e.u.mem_write(LANG_LOAD, en)
    e.w8(LANG_INDEX, 1)
    e.call(TXT['width'], 0x10)
    check_lang('en', en)

    print('== language switch tail forces the set (Traditional Chinese index on the same block)')
    e.w8(LANG_INDEX, 9)
    sp = STACK_TOP - 0x200
    e.u.mem_write(sp, struct.pack('<II', 0x1234, RET))          # the frame 0x3DA6750 pushed: {fp, lr}
    e.u.reg_write(UC_ARM_REG_SP, sp)
    e.u.emu_start(sym['lang_tail'], RET, count=200000)
    check('returns the base', e.u.reg_read(UC_ARM_REG_R0), LANG_LOAD)
    check('fp restored', e.u.reg_read(UC_ARM_REG_FP), 0x1234)
    check('texts now zh_hant', read_text(msg['NN_DESC']), texts['zh_hant']['NN_DESC'])
    check('a Russian-index block gets its own set', set_of[10], 'en_upper')

    print('== a block with an unknown layout is left alone')
    odd = bytearray(en)
    struct.pack_into('<I', odd, 703 * 8 + 4, 0x008A7000)
    e.u.mem_write(LANG_LOAD, bytes(odd))
    e.w8(LANG_INDEX, 1)
    e.call(TXT['lines'], 0x10)
    check('slots 0xDBD.. untouched', bytes(e.u.mem_read(LANG_LOAD + 8 * 0xDBD, 32)), bytes(odd[8 * 0xDBD:8 * 0xDBD + 32]))

    print('== the descriptor tables are never written (they are read-only on the camera)')
    check('PROFILE / FILM_MATRIX tables unchanged after every case',
          bytes(e.u.mem_read(PROFILE, 12 * FILMS * 4)) + bytes(e.u.mem_read(FILM_MATRIX, FILMS * 4)) == tables0, True)

    print('== icon accessors')
    for (name, iid) in list(icon_ids.items())[:2] + [('NN t160', icon_ids['NN t160'])]:
        rec = L['icon_records'] + 12 * (iid - icon0)
        w, h = e.r32(rec) & 0xFFFF, e.r32(rec) >> 16
        check(f'{name} width', e.call(ICO['w'], iid)[0], w)
        check(f'{name} height', e.call(ICO['h'], iid)[0], h)
        check(f'{name} type', e.call(ICO['t'], iid)[0], 1)
        p = e.call(ICO['p'], iid)[0]
        check(f'{name} data is GVFF', bytes(e.u.mem_read(p, 4)), b'GVFF')
    check('stock icon 0x7F5 width (original path)', e.call(ICO['w'], 0xFF0007F5)[0], 36)
    check('icon id after the new ones: width 0 (stock check)', e.call(ICO['w'], icon_limit + 1)[0], 0)
    check('stock icon 0xEC4 (second table) width', e.call(ICO['w'], 0xFF000EC4)[0], 0x14)

    print('== film-sim value banners (v8: own ids again, no stock icon-table edits)')
    sel = 0x01509CAC
    lst, recs = e.r32(sel + 0x14), e.r32(sel + 0x18)
    sel_rows = []
    while e.r32(lst + 8 * len(sel_rows)) != 0x7FFFFFFE:
        sel_rows.append(e.r32(lst + 8 * len(sel_rows)))
    for f in ('RA', 'NN'):
        cap = icon_ids[f'{f} cap']
        check(f'{f} banner {cap:#x} size', (e.call(ICO['w'], cap)[0], e.call(ICO['h'], cap)[0]), (150, 42))
        check(f'{f} banner type', e.call(ICO['t'], cap)[0], 1)
        row = {'RA': 24, 'NN': 25}[f]
        check(f'{f} selection record r[1] = own banner id', e.r32(recs + 48 * sel_rows.index(row) + 4), cap)
    stock = Path(sys.argv[1]).parent / 'fm-recovery' / 'ffboot.bin'
    if stock.exists():
        check('stock icon table (resource area) identical to stock',
              image[0x1E896C:0x1E896C + 12 * 0xEC5] == stock.read_bytes()[0x1E896C:0x1E896C + 12 * 0xEC5], True)
    check('stock banner 0x9DF (PROVIA) untouched', (e.call(ICO['w'], 0xFF0009DF)[0], e.call(ICO['h'], 0xFF0009DF)[0]), (150, 42))

    print('== film-name bands (v7)')
    for f in ('RA', 'NN'):
        bid = icon_ids[f'{f} bg']
        check(f'{f} band {bid:#x} size', (e.call(ICO['w'], bid)[0], e.call(ICO['h'], bid)[0]), (350, 68))
        check(f'{f} band type (stock bands: 2)', e.call(ICO['t'], bid)[0], e.call(ICO['t'], 0xFF00011C)[0])
        p = e.call(ICO['p'], bid)[0]
        check(f'{f} band data is GVFF with the template layout', (bytes(e.u.mem_read(p, 4)), e.r32(p + 0x14)),
              (b'GVFF', {'RA': 5, 'NN': 3}[f]))
    ra_bg, nn_bg = icon_ids['RA bg'], icon_ids['NN bg']
    fp = STACK_TOP - 0x800
    for n, v in log['band_drawers'].items():
        site, row_l, k1_l, part = (int(v[k], 16) for k in ('site', 'row_local', 'k1_local', 'provia_c2_part'))
        check(f'drawer {n}: entry patched (ldr pc, [pc, #-4]; -> bgent_{n})', (e.r32(site), e.r32(site + 4)),
              (0xE51FF004, sym[f'bgent_{n}']))
        for row, hi, k1, before, want_part, want_locals in (
                (24, 0, 0x18, 0xFF00011C, ra_bg, (0, 0, 1)),            # RA: PROVIA's row / k1, RA band in the part
                (25, 0, 0x19, 0xFF00011C, nn_bg, (0, 0, 1)),            # NN
                (0, 0, 1, ra_bg, 0xFF00011C, (0, 0, 1)),                # PROVIA after RA: stock band back, as is
                (3, 0, 4, nn_bg, 0xFF00011C, (3, 0, 4)),                # Velvia: untouched
                (26, 0, 0x1A, 0xFF00011C, 0xFF00011C, (26, 0, 0x1A)),   # past the new rows: untouched
                (24, 1, 0x18, 0xFF00011C, 0xFF00011C, (24, 1, 0x18))):  # high word set: not a row, untouched
            e.u.mem_write(fp - row_l, struct.pack('<II', row, hi))
            e.u.mem_write(fp - k1_l, struct.pack('<I', k1))
            e.u.mem_write(part, struct.pack('<I', before))
            e.u.reg_write(UC_ARM_REG_FP, fp)
            e.u.reg_write(UC_ARM_REG_R0, 0x55)
            e.u.reg_write(UC_ARM_REG_R1, 0x66)
            e.u.emu_start(site, site + 8, count=200)
            got = (e.r32(part), (e.r32(fp - row_l), e.r32(fp - row_l + 4), e.r32(fp - k1_l)),
                   e.u.reg_read(UC_ARM_REG_R0), e.u.reg_read(UC_ARM_REG_R1), e.u.reg_read(UC_ARM_REG_PC))
            check(f'drawer {n}, row {row} (high {hi}): part, locals, r0, r1, return', got,
                  (want_part, want_locals, 4, 0, site + 8))
        e.u.mem_write(part, struct.pack('<I', 0xFF00011C))
    # whole drawers from the patched entry to their return; calls are stubbed except the k1 -> row conversion (done
    # from the card's value-space table), the colour setter (recorded) and the part drawer (recorded with its image)
    vs, code_lo = e.r32(0x01686384 + 4 * 0x42D), min(sym.values())
    k1_rows = {e.r32(vs + 16 * i): i for i in range(26) if e.r32(vs + 16 * i) != 0x7FFFFFFE}
    drawers = {'1': (0x03BDEB20, 0x03BE1230, 0x03BDF30C), '2': (0x03BD6764, 0x03BD9AC8, 0x03BD866C),
               '3': (0x03BE8C3C, 0x03BEB6DC, 0x03BE954C)}
    for n, v in log['band_drawers'].items():
        site, row_l, k1_l, part = (int(v[k], 16) for k in ('site', 'row_local', 'k1_local', 'provia_c2_part'))
        lo, hi, ret = drawers[n]
        for label, row, k1, want in (('PROVIA', 0, 1, 0xFF00011C), ('RA', 24, 0x18, ra_bg), ('NN', 25, 0x19, nn_bg)):
            u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            u.mem_map(0, e.size)
            u.mem_write(0, image)
            u.mem_map(0x04E00000, 0x00200000)
            u.mem_write(fp - row_l, struct.pack('<II', row, 0))
            u.mem_write(fp - k1_l, struct.pack('<I', k1))
            seen = {'draws': [], 'colours': []}

            def stub(uc, a, sz, _):
                if lo <= a < hi or code_lo <= a < code_lo + 0x1000 or a == 0x03DD7F80:
                    return
                r0, r1 = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
                if a == 0x01023018:
                    uc.reg_write(UC_ARM_REG_R0, k1_rows.get(r1, 0xFFFFFFFF))
                elif a == 0x03A55160:
                    seen['draws'].append((r0, struct.unpack('<I', uc.mem_read(r0 + 4, 4))[0]))
                elif a == 0x03A8CBD8:
                    seen['colours'].append(r1)
                else:
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_R1, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            u.hook_add(UC_HOOK_CODE, stub)
            u.hook_add(UC_HOOK_CODE, lambda uc, a, sz, _: uc.emu_stop(), begin=ret, end=ret)
            u.reg_write(UC_ARM_REG_FP, fp)
            u.reg_write(UC_ARM_REG_SP, fp - 0x200)
            u.emu_start(site, 0xFFFFFFF0, count=200_000)
            band = [i for p, i in seen['draws'] if p + 4 == part]
            check(f'drawer {n}, {label}: reaches its return; band drawn in PROVIA\'s C2 part; name colour = PROVIA\'s',
                  (u.reg_read(UC_ARM_REG_PC), band, seen['colours'][1]), (ret, [want], 0x14))

    print('== shooting-screen film icons (v9)')
    REG = {'r4': UC_ARM_REG_R4, 'r5': UC_ARM_REG_R5, 'r8': UC_ARM_REG_R8, 'sb': UC_ARM_REG_R9}
    ra_lv, nn_lv, lv_provia, helper = icon_ids['RA m36'], icon_ids['NN m36'], 0xFF0003A9, 0x03AA3DA8
    fns = {'1': 0x03CC5120, '2': 0x03CC6A10, '3': 0x03CC8184, '4': 0x03CC9794}     # drawer function starts

    def helper_stub(uc, a, sz, _):
        uc.reg_write(UC_ARM_REG_R0, 0x77)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
    hh = e.u.hook_add(UC_HOOK_CODE, helper_stub, begin=helper, end=helper)
    for n, v in log['lv_drawers'].items():
        site, k1_l, res_l = int(v['site'], 16), int(v['k1_local'], 16), int(v['helper_local'], 16)
        lo_r, hi_r = (REG[r] for r in v['row_regs'])
        parts = [int(q, 16) for q in v['provia_parts']]
        check(f'lv drawer {n}: entry patched', (e.r32(site), e.r32(site + 4)), (0xE51FF004, sym[f'lvent_{n}']))
        for row, hi, k1, before, want_part, want_regs in (
                (24, 0, 0x18, lv_provia, ra_lv, (0, 0, 1)), (25, 0, 0x19, lv_provia, nn_lv, (0, 0, 1)),
                (0, 0, 1, ra_lv, lv_provia, (0, 0, 1)), (3, 0, 4, nn_lv, lv_provia, (3, 0, 4)),
                (26, 0, 0x1A, lv_provia, lv_provia, (26, 0, 0x1A)), (24, 1, 0x18, lv_provia, lv_provia, (24, 1, 0x18))):
            for q in parts:
                e.u.mem_write(q, struct.pack('<I', before))
            e.u.reg_write(lo_r, row)
            e.u.reg_write(hi_r, hi)
            e.u.mem_write(fp - k1_l, struct.pack('<I', k1))
            e.u.reg_write(UC_ARM_REG_FP, fp)
            e.u.emu_start(site, site + 8, count=300)
            got = ([e.r32(q) for q in parts], (e.u.reg_read(lo_r), e.u.reg_read(hi_r), e.r32(fp - k1_l)),
                   e.u.reg_read(UC_ARM_REG_R0), e.r32(fp - res_l), e.u.reg_read(UC_ARM_REG_PC))
            check(f'lv drawer {n}, row {row} (high {hi}): parts, row, k1, call result, return', got,
                  ([want_part] * 2, want_regs, 0x77, 0x77, site + 8))
        for q in parts:
            e.u.mem_write(q, struct.pack('<I', lv_provia))
    e.u.hook_del(hh)
    for n, v in log['lv_drawers'].items():          # whole drawers, stubbed as for the bands, up to a return
        site, k1_l = int(v['site'], 16), int(v['k1_local'], 16)
        lo_r, hi_r = (REG[r] for r in v['row_regs'])
        parts = [int(q, 16) for q in v['provia_parts']]
        lo = fns[n]
        hi = next(a for a in range(lo + 4, lo + 0x4000, 4) if e.r32(a) & 0xFFFF4000 == 0xE92D4000)
        pops = [a for a in range(lo, hi, 4) if e.r32(a) & 0xFFFF8000 == 0xE8BD8000]
        for label, row, k1, want in (('PROVIA', 0, 1, lv_provia), ('RA', 24, 0x18, ra_lv), ('NN', 25, 0x19, nn_lv)):
            u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            u.mem_map(0, e.size)
            u.mem_write(0, image)
            u.mem_map(0x04E00000, 0x00200000)
            u.mem_write(fp - k1_l, struct.pack('<I', k1))
            u.reg_write(lo_r, row)
            u.reg_write(hi_r, 0)
            if lo_r != UC_ARM_REG_R4:                           # drawers 1, 2: r4 = "film item shown" (and sl = 0)
                u.reg_write(UC_ARM_REG_R4, 1)
            draws = []

            def stub(uc, a, sz, _):
                if lo <= a < hi or code_lo <= a < code_lo + 0x1000 or a == 0x03DD7F80:
                    return
                r0, r1 = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
                if a == 0x01023018:
                    uc.reg_write(UC_ARM_REG_R0, k1_rows.get(r1, 0xFFFFFFFF))
                elif a == 0x03A55160:
                    draws.append((r0, struct.unpack('<I', uc.mem_read(r0 + 4, 4))[0]))
                elif a != 0x03A8CBD8:
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_R1, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            u.hook_add(UC_HOOK_CODE, stub)
            for pa in pops:
                u.hook_add(UC_HOOK_CODE, lambda uc, a, sz, _: uc.emu_stop(), begin=pa, end=pa)
            u.reg_write(UC_ARM_REG_FP, fp)
            u.reg_write(UC_ARM_REG_SP, fp - 0x200)
            u.emu_start(site, 0xFFFFFFF0, count=200_000)
            icon = [i for p, i in draws if p + 4 in parts]
            check(f'lv drawer {n}, {label}: reaches a return; film icon drawn from a PROVIA part',
                  (u.reg_read(UC_ARM_REG_PC) in pops, icon), (True, [want]))

    print('== RAW conversion (v10)')
    R = log['raw']
    rsetp, rlist, rset, rget, rmenu, rawp, rstate = (int(R[k], 16) for k in
                                                     ('setp', 'list', 'setter', 'getter', 'menu_start', 'params', 'state'))
    check('RAW value space: rows 0, 6, 18, 19 -> film codes (PROVIA, CN, PROVIA, CN)',
          [e.call(VS_CONVERT, rsetp, r, 0, 3)[0] for r in (0, 6, 18, 19)], [0, 0xE, 0, 0xE])
    lp, rp = e.r32(rlist + 0x14), e.r32(rlist + 0x18)
    rvals = []
    while e.r32(lp + 8 * len(rvals)) != 0x7FFFFFFE:
        rvals.append(e.r32(lp + 8 * len(rvals)))
    check('RAW film list: 20 rows, RA / NN last', (len(rvals), rvals[-2:]), (20, [18, 19]))
    check('RAW film list: RA / NN records = their l36 icon and name', [e.r32(rp + 48 * k + 4 * j) for k in (18, 19) for j in (1, 3)],
          [int(R['list_icons']['RA'], 16), msg['RA_NAME'], int(R['list_icons']['NN'], 16), msg['NN_NAME']])
    check('RAW film list: rows 0..17 records unchanged',
          bytes(e.u.mem_read(rp, 48 * 18)) == bytes(image[0x014F180C:0x014F180C + 48 * 18]), True)

    def raw_state(session=None, chosen=None, code=None, mono=None):
        for a, v in ((rstate, session), (rstate + 1, chosen), (rawp + 9, code), (rawp + 0x20, mono)):
            if v is not None:
                e.w8(a, v)
        return e.r8(rstate), e.r8(rstate + 1), e.r8(rawp + 9), e.r8(rawp + 0x20)
    for row, mono0, want in ((0, 0, (0, 0, 0)), (6, 0, (0, 0xE, 0)), (3, 0, (0, 0xC, 0)), (13, 0, (0, 0, 0xA)),
                             (18, 0xA, (1, 0, 0)), (19, 0, (2, 0xE, 0)), (1, 0, (0, 5, 0))):
        raw_state(1, 2 if row != 19 else 0, 0x55, mono0)
        e.call(rset, rsetp, row)
        check(f'RAW setter, row {row}: choice, film code, monochrome kind', raw_state()[1:], want)
    raw_state(0, 1, 0x55, 0)
    e.call(rset, 0x67C, 2)
    check('RAW setter, another setting: session, choice and film untouched', raw_state()[:3], (0, 1, 0x55))
    e.call(rset, rsetp, 18)
    check('RAW setter, film committed outside a session: the session starts', raw_state()[:2], (1, 1))
    for n, a in R['ends'].items():
        a = int(a, 16)
        raw_state(1, 2, 0, 0)
        e.u.reg_write(UC_ARM_REG_R0, 0x33)
        e.u.reg_write(UC_ARM_REG_SP, STACK_TOP - 0x100)
        e.u.emu_start(a, a + 8, count=100)
        check(f'RAW session end at {n}: session off, choice kept, r0 kept, prologue done', (raw_state()[:2],
              e.u.reg_read(UC_ARM_REG_R0), STACK_TOP - 0x100 - e.u.reg_read(UC_ARM_REG_SP)),
              ((0, 2), 0x33, 16 if n == 'recinit' else 8))
    for st, want in (((1, 1, 0, 0), 18), ((1, 2, 0xE, 0), 19), ((0, 1, 0, 0), 0), ((1, 1, 5, 0), 1), ((1, 1, 0, 0xA), 13),
                     ((1, 0, 0, 0), 0), ((1, 2, 0, 0), 0), ((1, 2, 0xE, 0xE), 17), ((1, 1, 0xE, 0), 6)):
        raw_state(*st)
        check(f'RAW getter, session / choice / code / mono {st}: row', e.call(rget, rsetp, 0)[0], want)
    for st, want in (((0, 1, 0, 0), (0, (1, 0))), ((0, 2, 0xE, 0), (6, (1, 0))), ((1, 2, 0xE, 0), (19, (1, 2)))):
        raw_state(*st)
        check(f'RAW getter starts a session if none {st}: row, session / choice', (e.call(rget, rsetp, 0)[0], raw_state()[:2]), want)
    raw_state(0, 2, 0, 0)
    check('RAW getter, another setting: no session started', raw_state()[:2] if e.call(rget, 0x42D, 0) else raw_state()[:2], (0, 2))
    raw_state(0, 2, 0, 0)
    e.u.reg_write(UC_ARM_REG_R0, 0x11)
    e.u.reg_write(UC_ARM_REG_R1, 0x22)
    e.u.reg_write(UC_ARM_REG_SP, STACK_TOP - 0x100)
    e.u.emu_start(rmenu, rmenu + 8, count=100)
    check('RAW menu start: session on, choice cleared, r0 / r1 kept, prologue done',
          (raw_state()[:2], e.u.reg_read(UC_ARM_REG_R0), e.u.reg_read(UC_ARM_REG_R1), e.u.reg_read(UC_ARM_REG_SP)),
          ((1, 0), 0x11, 0x22, STACK_TOP - 0x108))
    am = sym['active_marker']
    setter(K['RA'])                                              # shooting setting RA
    for st, want in (((0, 0, 0, 0), 1), ((1, 0, 0, 0), 0), ((1, 1, 0, 0), 1), ((1, 2, 0xE, 0), 2), ((1, 1, 5, 0), 0),
                     ((1, 1, 0, 0xB), 0), ((1, 2, 0, 0), 0)):
        raw_state(*st)
        check(f'processing marker, session / choice / code / mono {st}', e.call(am)[0], want)
    setter(K['PROVIA'])
    raw_state(0, 0, 0, 0)
    check('processing marker, no session, shooting PROVIA', e.call(am)[0], 0)
    raw_state(1, 1, 0, 0)
    hh = e.u.hook_add(UC_HOOK_CODE, helper_stub, begin=helper, end=helper)
    v1 = log['lv_drawers']['1']
    e.u.reg_write(UC_ARM_REG_FP, fp)
    e.u.emu_start(int(v1['site'], 16), int(v1['site'], 16) + 8, count=300)
    e.u.hook_del(hh)
    check('shooting screen drawn: RAW-conversion session over', raw_state()[0], 0)
    raw_state(0, 0, 0, 0)

    print('== RAW conversion list (v11): names beside the list')
    lab = R['label']
    flags_fn = int(lab['flag_reader'], 16)
    sepia_name = e.r32(rp + 48 * 17 + 12)
    for sess in (0, 1):
        raw_state(sess, 0, 0, 0)
        check(f'line flag, session {sess}: RA / NN names, descriptions, other mode, stock name, stock glyph',
              [e.call(flags_fn, i, 0, m)[0] for i, m in ((msg['RA_NAME'], 1), (msg['NN_NAME'], 1), (msg['RA_DESC'], 1),
                                                         (msg['NN_DESC'], 1), (msg['RA_NAME'], 0), (sepia_name, 1), (0xA2, 1))],
              [lab['flag'] * sess, lab['flag'] * sess, 0, 0, 0, lab['flag'], 0])
        check(f'width, session {sess}: RA / NN names, descriptions, stock name',
              [e.call(TXT['width'], i)[0] for i in (msg['RA_NAME'], msg['NN_NAME'], msg['RA_DESC'], msg['NN_DESC'], sepia_name)],
              [lab['width'] if sess else 340, lab['width'] if sess else 400, 400, 400, lab['width']])
    raw_state(0, 0, 0, 0)

    print('== cfg reader, virtual offsets')
    vt = L['vtable']
    for k in (0, 1, 17, vlen - 1):
        check(f'virtual byte {k}', e.call(READER, vbase + k)[0], e.r8(vt + k))

    print('FAILED: ' + ', '.join(fails) if fails else 'all checks passed')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
