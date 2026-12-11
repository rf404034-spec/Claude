"""Build the X-E4 2.01 "add" card (v10): REALA ACE and NOSTALGIC Neg. as new rows at the end of the stills film menus.

Card boot only (FujiMod's recovery loader); nothing is written to the camera. Base: FujiMod's X-E4 2.01 recovery
ffboot.bin / ffinit.bin. Addresses and the reasoning are in NN可行性評估.md (sections from "新增版：設計與位址").

The film setting 0x42D has value spaces (table 0x1686384[0x42D], one 16-byte row {k1, k2, k3, k4} per menu value):
menu value = row index (what the film lists hold), k1 (what the settings store holds: PROVIA 1, CLASSIC Neg. 0x10),
k3 (camera layer 0x1A70054+0x79, what the image pipeline sees), k4 (PTP). Converter 0x1142AE4(setp, v, from, to),
space 0 = row index, 1..4 = k1..k4.

How it works
  * Rows 24 (REALA ACE) and 25 (NOSTALGIC Neg.) copy PROVIA's and CLASSIC Neg.'s rows except k1 = 0x18 / 0x19, and
    are appended to the four stills film lists (I.Q. menu 0x14DE9CC, icon list 0x14F8BEC, 0x1509CAC / 0x1509CCC).
  * Setting writer 0x10B6380: k1 0x18 stores PROVIA (1), 0x19 stores CLASSIC Neg. (0x10), plus a RAM-only marker
    per (bank a, slot c, edit d); any other value clears it. The store, and the settings the camera saves, only ever
    hold stock values, so a normal boot without the card never sees the new values.
  * Setting reader 0x1127328: stored 1 + RA marker reads 0x18, stored 0x10 + NN marker reads 0x19, so menus show
    the chosen row.
  * The active settings are bank 0, slot c = 0x117FF74(), edit d = [0x1AF35A8+0x7FD] (as the generic get / set
    0x113D298 / 0x112729C use them). Their validated marker decides:
      - the camera-layer -> menu conversions of the film (0x1FC8B00, 0x1177030, 0x1F4D6A4: k3 -> row) answer row
        24 / 25 for PROVIA's / CLASSIC Neg.'s k3 (0 / 0x13), so the shooting display shows the chosen film (any
        other k3, including unknown ones that the converter answers with row 0, stays as stock);
      - the image pipeline: where the profile reader 0x1FF3B1C and the matrix builder 0x1FF34B0 read the descriptors
        of film 0 (PROVIA) / film 7 (CLASSIC Neg.), they get X-M5 1.30's REALA ACE / NOSTALGIC Neg. instead (v5;
        v3 / v4 rewrote the tables, which lie in read-only memory on the camera: choosing RA / NN hung it).
  * Text: the language block at 0x8A0000 has 3517 entries, and ids 0xDBD-0xDC0 would read the line records that
    follow (entries 703, 0, 536). After every language load (tail of 0x3DA6750, and lazily in the three text
    accessors) those records (and the 0x200 bytes from them on) are copied to the block's erased tail (0x8DF000), the four ids get real entries, and the
    names and captions are X-M5 1.30's (English, Japanese, Simplified and Traditional Chinese; English elsewhere).
  * Icons: ids 0xFF000EC5-0xFF000ED0 are answered by hooks on the four icon accessors; ten id range checks
    (n <= 0xEC4) are raised to n <= 0xED0, which admits exactly these twelve ids.
  * cfg reader 0x1272730: only virtual offsets 0x7F000000 + k are answered (X-M5's exact matrix words); every other
    offset goes to the original reader. Matrix rows 18 / 20 and kind-0 records 116 / 118 / 119 carry X-M5's values
    (no stock film uses them).
  * Kept choice (v4): the markers of banks 0 / 1 sit in bytes of the settings bank no setting uses ([0xD74, 0x1034),
    block at 0xF80: signature 'XRN1' + 16 markers), so the camera's own save / load keeps RA / NN across power-off.
  * EXIF (v4): the FilmMode of an image (0x2167EBC) is X-M5's 0xB00 / 0xA00 for REALA ACE / NOSTALGIC Neg.
  * Film-name band (v7): RA / NN get their own coloured band behind the name on the film-sim screens (BG_FUNCS).
  * Value banners (v8): back to own ids (v6 / v7 borrowed stock ids via the resource-area icon table: no effect).
  * Shooting screen (v9): RA / NN show their small film icon like the stock films (LV_FUNCS).
  * RAW conversion (v10): RA / NN at the end of the RAW-conversion film list; converting uses their data (RAW_*).
  * RAW conversion list (v11): RA / NN show their film icon in that list and their name sits beside it like the stock
    names (TXT_FLAGS).
  * RAW conversion session (v12): also starts when the RAW-conversion UI reads its film setting, and no longer ends at
    the "playback ends" event (on the camera the v11 name was still at the far left: the session was off there).
History: v1 hung at start-up (the cfg reader took over offsets >= 0x80000, real ones reach 0x46FFBF). v2 booted
but the rows did nothing (it keyed on menu values 24 / 25, while the store holds k1) and the names read past the
language table.
New code and data live at 0x00800000 (gap after resources, RW + executable after the RTOS init).

Usage: <venv python> -I build_add.py <fujimod dir> <FWUP0026.DAT> <xm5 recording-app> <xm5 camera-app> <FWUP0034.DAT> <out dir>
"""
import hashlib
import importlib.util
import json
import struct
import sys
import zlib
from pathlib import Path

import capstone
import keystone

TOOLS = Path(__file__).resolve().parent


def _load(name, file):
    s = importlib.util.spec_from_file_location(name, TOOLS / file)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


ICONS = _load('xe4_icons', 'xe4_icons.py')

E_CFG, M_CFG = 0xC0274, 0x6602BC
PROFILE, MATRIX, FILM_MATRIX, FILMS = 0x024ED504, 0x024EDA54, 0x024EDEB0, 18
M_BASE, M_CAM = 0x2D9B000, 0x11C1000
M_MATRIX = 0x38BE8A8
M_PROFILE, M_FILMS = 0x38BDA88, 22
E_KIND0, E_KIND0_COUNT, M_KIND0 = 0x0169B458, 0x0169F610, 0x1DF0F78
NN_RECORDS = (116, 118, 119)

SETTER, GETTER, READER = 0x010B6380, 0x01127328, 0x01272730
ACTIVE_SLOT, SETTINGS_FLAGS = 0x0117FF74, 0x01AF35A8           # edit flag d = [SETTINGS_FLAGS + 0x7FD]
CONVERT, CONVERT_V = 0x01142AE4, 0x01023018
DISPLAY_SITES = (0x01FC8B00, 0x01177030, 0x01F4D6A4)           # 'bl CONVERT_V': film k3 -> menu value
PROFILE_FN, MATRIX_FN = 0x01FF3B1C, 0x01FF34B0
PIPE_SITES = {0x01FF3B3C: (0xE0201092, 'prof_desc', 'bl'), 0x01FF3B40: (0xE7930100, None, 0xE1A00000),   # mla; ldr -> bl; nop
              0x01FF3B64: (0xE0201093, 'prof7_desc', 'bl'), 0x01FF3B68: (0xE590501C, None, 0xE1A05000),  # mla; ldr r5 -> bl; mov r5, r0
              0x01FF3504: (0xE7930102, 'matx_desc', 'bl')}                                              # ldr r0, FILM_MATRIX[film]
FM_FN, FM_K3 = 0x02167EBC, 0x5C4                               # EXIF FilmMode of an image: f(ctx), ctx[0x5C4] = its film (k3)
FM_RA, FM_NN = 0xB00, 0xA00                                     # X-M5 1.30: k3 0x16 (REALA ACE) -> 0xB00, 0x15 (NOSTALGIC Neg.) -> 0xA00
PROLOGUE = {SETTER: 0xE92D4FF0, GETTER: 0xE92D4830, READER: 0xE92D4830, FM_FN: 0xE92D4830}
TXT = {'entry': 0x03DA6210, 'lines': 0x03DA5F7C, 'width': 0x03DA61A4}
STR_FN = 0x03DA6240                                            # string of (id, line); ids 0xDBD.. -> placeholder table 0x74013C
ICO = {'w': (0x03DA63CC, 'ldrh r0, [r3]'), 'h': (0x03DA6428, 'ldrh r0, [r3, #2]'),
       't': (0x03DA6484, 'ldrb r0, [r3, #4]'), 'p': (0x03DA64E0, 'ldr r0, [r3, #8]')}
ICON_RANGE_CHECKS = (0x03A52200, 0x03A5404C, 0x03A5438C, 0x03A545F4, 0x03A54D54,
                     0x03DA15D0, 0x03DA1658, 0x03DA615C, 0x03DA6640, 0x03DA6730)
VS_PTRS = 0x01686384
FILM_SETP = 0x42D
ROW_RA, ROW_NN, ROW_PROVIA, ROW_CN = 24, 25, 0, 15
K1_RA, K1_NN, K1_PROVIA, K1_CN = 0x18, 0x19, 0x01, 0x10
K3_PROVIA, K3_CN = 0x00, 0x13                                  # camera-layer values (space 3) of the host films
# Remembered choice: the markers of banks a 0 / 1 live inside the settings bank itself (0x1A4678C + a * 0xA72C), in
# bytes no setting uses. The camera saves bank 0's main area [8, 0x7ADC) whole (0x10B2F44 -> parameter writer
# 0x1278A0C -> image 0x1AF9C00 -> flash record) and reads it back whole at start-up (0x114253C -> 0x10B3038); bank 1
# is a whole-bank copy of bank 0. [0xD74, 0x1034): no setting writer or reader touches it, no code addresses it, the
# defaults are 0, and the settings-file import (version 2: 0x102C bytes) covers it too. Block: signature + 16 markers.
BANK0, BANK_SIZE = 0x01A4678C, 0xA72C
MARK_OFF, MARK_SIG = 0xF80, 0x314E5258                          # 'XRN1'
MARK_FREE = (0xD74, 0x1034)

# language blocks: 35 x 256 KiB at flash 0x1E80000 (FWUP0026.DAT, inverted, at +0x274), loaded to 0x8A0000
LANG_FLASH, LANG_N, LANG_LOAD, LANG_SIZE = 0x1E80000, 35, 0x008A0000, 0x40000
LANG_PTR, LANG_INDEX = 0x04078520, 0x01A6CC40 + 0x9F4           # base pointer; language index set by 0x3DA6750
LANG_TAIL_SITE = 0x03DA6814                                     # 'movw r3,#0x8520; movt r3,#0x407; ldr r0,[r3]; pop {fp,pc}'
TABLE_N = 3517                                                  # entries 0..0xDBC
MSG = {'RA_NAME': 0xDBD, 'RA_DESC': 0xDBE, 'NN_NAME': 0xDBF, 'NN_DESC': 0xDC0}
MOVED = {703: 0x008A6DE8, 0: 0x008A6DF4, 536: 0x008A6E00}        # one-line records under the new entries
MOVED_LO, MOVED_HI = 0x008A6DE8, 0x008A6E0C
TAIL = 0x008DF000                                               # erased (0xFF) in every language block
RELOC_LEN = 0x200                                               # copied from MOVED_LO: the 3 records and what follows them,
                                                                # so a line index past a moved text's end reads the same bytes
TAIL_RELOC, TAIL_SIG, TAIL_DATA = TAIL, TAIL + RELOC_LEN, TAIL + RELOC_LEN + 0x40
SIG = 0x4E4E4100                                                # + language set index
LINE_SLOTS = {'RA_NAME': (0, 1), 'RA_DESC': (12, 3), 'NN_NAME': (48, 1), 'NN_DESC': (60, 3)}   # offset, max lines
STR_AT = 96
WIDTH = {'RA_NAME': 340, 'NN_NAME': 400, 'RA_DESC': 400, 'NN_DESC': 400}
# X-M5 1.30's texts (its language blocks in FWUP0034.DAT), except where the X-E4 font for that language may lack a
# glyph (the character occurs in none of its own strings): zh_hans 忠 -> 真, 琥珀 -> 橙黄; zh_hant 琥珀 -> 黃褐,
# 印刷 -> 列印; ja: NN caption reworded without 乗 良 印 刷. The long Chinese RA caption is split in two lines.
LANG_SETS = {
    'en': {'RA_NAME': ['REALA ACE'],
           'RA_DESC': ['Faithful color reproduction', 'with hard tonality suitable', 'for various scenes'],
           'NN_NAME': ['NOSTALGIC Neg.'],
           'NN_DESC': ['Amber tinted highlights', 'and rich shadow tone', 'for printed photo look']},
    'ja': {'RA_NAME': ['REALA ACE'],
           'RA_DESC': ['標準的な発色と', 'メリハリのある階調で', 'あらゆるシーンに適します'],
           'NN_NAME': ['ノスタルジックネガ'],
           'NN_DESC': ['アンバーに味付けされた', 'ハイライトと色のりのよい', 'シャドウでプリント写真風に']},
    'zh_hans': {'RA_NAME': ['REALA ACE'],
                'RA_DESC': ['真实的色彩再现，', '硬色调适合多种场景'],
                'NN_NAME': ['NOSTALGIC Neg.'],
                'NN_DESC': ['橙黄色高光', '和丰富的阴影色调', '可用于打印照片']},
    'zh_hant': {'RA_NAME': ['REALA ACE'],
                'RA_DESC': ['忠實的色彩再現，', '硬色調適合各種場景'],
                'NN_NAME': ['NOSTALGIC Neg.'],
                'NN_DESC': ['高亮的黃褐色', '加上豐富的陰影層次', '適用於列印相片的質感']},
}
LANG_SETS['en_upper'] = {k: (v if k.endswith('NAME') else [t.upper() for t in v]) for k, v in LANG_SETS['en'].items()}
SET_ORDER = ['en', 'ja', 'zh_hans', 'zh_hant', 'en_upper']
LANG_SET_OF = {0: 'ja', 1: 'en', 5: 'zh_hans', 9: 'zh_hant'}    # language index (= block index) -> set

ICON_ORDER = [(f, k) for f in ('RA', 'NN') for k in ICONS.KINDS] + [('RA', 'bg'), ('NN', 'bg')]   # bg: v7 bands
ICON0 = 0xEC5                                                  # icon ids 0xFF000EC5 .. 0xFF000ED2
ICON_LIMIT = ICON0 + len(ICON_ORDER) - 1
# The 150x42 value banners ('sel' record r[1], shown as the film's value in the I.Q. menu) are our own ids, served by
# the accessor hooks like every other new icon. v6 / v7 had moved them to two unused stock ids (0x536 / 0x537) by
# rewriting their records in the stock icon table (0x1E896C, resource area); on the camera the stock images (green
# rings) showed instead, so edits to the resource area do not take effect there. v8 is back to the v5 way.
# v7: film-name band. The coloured band behind the film name on the film-sim screens is a GUI part per film
# (ICO_MENU_FILMNAMEBG_<film>_C2 / _C4, 350x68, type 2). Three drawers, one per copy of those parts in the GUI part
# table, pick the part by the film's menu row: rows 24 / 25 (RA / NN) have no case, so no band and the name in the dark
# colour. At each drawer's entry, after it read the row (64-bit local) and the stored k1 (local), the hook puts PROVIA's
# image back into PROVIA's C2 part and, for RA / NN, gives the drawer PROVIA's row and k1, so it takes PROVIA's path
# (band part, white name) with the RA / NN band in PROVIA's C2 part. Both locals are only compared there (every read
# is a cmp or a row conversion); a copy's C2 part is drawn only by its own drawer, which resets it on every entry.
BG_FUNCS = {1: (0x03BDEB6C, 0x34, 0x98, 2185),                 # entry site ('mov r0, #4; mov r1, #0'), row local,
            2: (0x03BD6A30, 0x3C, 0x10C, 2431),                # k1 local (fp - n), part index of the copy's AUTO_C2
            3: (0x03BE8C88, 0x2C, 0xAC, 2729)}
PARTS = 0x03EABEF8                                               # image id of GUI part k at PARTS + 84 * k
BG_AUTO_C2, BG_PROVIA_C2 = 0xFF00011A, 0xFF00011C
# Shooting-screen film icon (v9): four drawers (one per screen layout) read the row (register pair) and the stored k1
# (local), then pick the film's small icon part case by case (by the row, or in one mode by k1 turned into a row):
# rows 24 / 25 have no case, so no icon. Same idea as the bands: in place of 'bl 0x3aa3da8; str r0, [fp, #-s]' right
# after those reads, the hook makes that call, puts PROVIA's icon back into the drawer's two PROVIA parts and, for
# RA / NN, gives the drawer PROVIA's row and k1 with the RA / NN icon (m36, the _OL style) in those parts.
LV_FUNCS = {1: (0x03CC51B0, 'r8', 'sb', 0x40, 0x48, (0x03FB3F40, 0x03FB457C)),    # site, row low / high registers,
            2: (0x03CC6AA0, 'r8', 'sb', 0x40, 0x48, (0x03FB4C0C, 0x03FB5248)),    # k1 local, local of the call's
            3: (0x03CC8200, 'r4', 'r5', 0x38, 0x40, (0x03FB25A8, 0x03FB2BE4)),    # result, image ids of the two
            4: (0x03CC9810, 'r4', 'r5', 0x38, 0x40, (0x03FB3274, 0x03FB38B0))}    # PROVIA_OL parts
LV_PROVIA, LV_HELPER = 0xFF0003A9, 0x03AA3DA8                    # ICO_FILM_PROVIA_OL; 'row is 0x17' helper
# RAW conversion (v10). The RAW-conversion film menu (setting 0x67D, list struct 0x14F1B9C) shows rows 0..17. The UI
# commits a row through 0x1F9AC80(setting, row), which writes the RAW parameters at 0x1B1394C (+9 film code, +0x20
# monochrome kind 0xA..0xE), and reads it back through the UI getter 0x1FC4748 (case 0x67D: codes -> row); the RAW
# development takes the film from those parameters. RA / NN are rows 18 / 19: the setter hook commits PROVIA's /
# CLASSIC Neg.'s row instead and remembers RA / NN (RAM); the getter hook reports row 18 / 19 while that host film is
# still in the parameters. A RAW-conversion session starts with the menu (0x1E4FECC, which also forgets the last
# choice) and ends when the shooting screen draws; during it the profile / EXIF hooks follow the RAW-conversion
# choice (RA / NN only while the parameters hold the host film) instead of the shooting setting. A commit in the
# RAW-conversion film menu also starts a session; it ends with the UI event "shooting mode starts" (RAW_ENDS) and
# whenever the shooting screen draws its film icon. v12: on the camera the session was off while the RAW-conversion
# film list showed (v11's name stayed at the far left), so the UI getter for that setting starts a session too when
# none is on (no RA / NN chosen yet), and the "playback ends" event (0x1E30CE4), which may run while RAW conversion is
# open, no longer ends it.
RAW_SETP, RAW_LIST = 0x67D, 0x014F1B9C
RAW_SETTER, RAW_GETTER, RAW_MENU_START = 0x01F9AC80, 0x01FC4748, 0x01E4FECC
RAW_ENDS = {'recinit': (0x01E13FBC, ['push {r4, r5, fp, lr}', 'add fp, sp, #0xc'])}   # shooting mode starts
RAWP = 0x01B1394C                                                # RAW parameters: +9 film code, +0x20 monochrome kind
RAW_ROW_RA, RAW_ROW_NN, RAW_ROW_PROVIA, RAW_ROW_CN = 18, 19, 0, 6
RAW_CODE_PROVIA, RAW_CODE_CN = 0x0, 0xE
# v11: a stock row of the RAW-conversion film list shows an icon-font glyph (record r[1]) and, beside the list, the
# film's name (r[3]): a 440-wide text right-aligned by its line flag 2. The text drawers read that flag through
# 0x3DA62C4(id, line, 1), which gives 0 (left) for ids above 0xDBC, so v10's RA / NN name sat at the far left. Lists of
# the same style in that menu show images in r[1] (setting 0x679), so RA / NN get their l36 icon there. Their name keeps
# width 340 / 400 and flag 0 for the film-sim screens; while a RAW-conversion session is on, the width and flag readers
# give the stock names' width and flag for it.
TXT_FLAGS, TXT_FLAGS_HEAD = 0x03DA62C4, ['movw r3, #0xdc1', 'cmp r0, r3']
VBASE = 0x7F000000

MOD = 0x00800000
ROOM_LO, ROOM_HI = 0x007FBB10, 0x008A0000
DATA = MOD + 0x2000
ICON_DATA = MOD + 0x6000

MENUS = {
    'iq': {'structs': [0x014DE9CC], 'kind': 'full'},
    'icons': {'structs': [0x014F8BEC], 'kind': 'icon'},
    'sel': {'structs': [0x01509CAC, 0x01509CCC], 'kind': 'caption'},
}


class BuildError(Exception):
    pass


def need(ok, what):
    if not ok:
        raise BuildError(what)


def u32(b, a):
    return struct.unpack_from('<I', b, a)[0]


def m_row(mo, mcfg, r):
    offs = struct.unpack_from('<9I', mo, M_MATRIX - M_BASE + r * 36)
    return [(mcfg[o] | mcfg[o + 1] << 8) for o in offs]


def m_profile(mo, mcfg, film, mode, three):
    o = u32(mo, M_PROFILE - M_BASE + (mode * M_FILMS + film) * 4)
    return tuple(mcfg[o:o + 3]) if three else (mcfg[o],) * 3


class Image:
    def __init__(s, boot):
        s.b = boot
        s.log = []

    def put32(s, a, v, what):
        s.log.append({'ram': hex(a), 'old': hex(u32(s.b, a)), 'new': hex(v), 'what': what})
        struct.pack_into('<I', s.b, a, v)

    def put(s, a, data, what):
        need(ROOM_LO <= a and a + len(data) <= ROOM_HI, f'{what}: outside the mod area')
        need(not any(s.b[a:a + len(data)]), f'{what}: mod area not empty at {a:#x}')
        s.b[a:a + len(data)] = data
        s.log.append({'ram': hex(a), 'bytes': len(data), 'what': what})


def descriptor_sets(boot, ecfg, mo, mcfg):
    """Stock and alternative profile / matrix-id descriptors for film 0 (-> RA) and film 7 (-> NN)."""
    def prof(film, m):
        return u32(boot, PROFILE + (m * FILMS + film) * 4)
    sets = {'PROVIA': [u32(boot, FILM_MATRIX + 0)] + [prof(0, m) for m in range(12)],
            'CN': [u32(boot, FILM_MATRIX + 7 * 4)] + [prof(7, m) for m in range(12)]}
    ra, nn = [ecfg.find(bytes([21]))], [ecfg.find(bytes([19]))]
    need(ra[0] >= 0 and nn[0] >= 0, 'matrix id bytes')
    for m in range(12):
        t = m_profile(mo, mcfg, 10, m, True)                    # X-M5 film 10 = REALA ACE (three-byte film)
        need(t[0] == t[1] == t[2], f'RA profile mode {m} not uniform: {t}')
        o = prof(0, m)
        if ecfg[o] != t[0]:
            o = ecfg.find(bytes([t[0]]))
        ra.append(o)
        t = m_profile(mo, mcfg, 9, m, True)                     # X-M5 film 9 = NOSTALGIC Neg.
        o = prof(7, m)
        if tuple(ecfg[o:o + 3]) != t:
            o = ecfg.find(bytes(t))
            need(o >= 0, f'NN profile triple {t} not in the X-E4 parameter area')
        nn.append(o)
    sets['RA'], sets['NN'] = ra, nn
    return sets


# ---- language blocks --------------------------------------------------------------------------------------------
def lang_blocks(e_dat_raw):
    f = e_dat_raw.translate(bytes(255 - i for i in range(256)))
    blocks = [f[0x274 + LANG_FLASH + k * LANG_SIZE:0x274 + LANG_FLASH + (k + 1) * LANG_SIZE] for k in range(LANG_N)]
    for k, b in enumerate(blocks):
        need(u32(b, 0) == 0x10A00, f'language block {k}: header')
    return blocks


def block_text(b, mid):
    attr, p = struct.unpack_from('<II', b, 8 * mid)
    out = []
    for k in range(attr >> 16):
        sp = u32(b, p - LANG_LOAD + 12 * k)
        a = sp - LANG_LOAD
        if not 0 <= a < LANG_SIZE:
            continue
        e = a
        while e < min(a + 4000, LANG_SIZE) and b[e:e + 2] != b'\0\0':
            e += 2
        out.append(b[a:e].decode('utf-16-le', 'surrogatepass'))
    return attr, out


def check_blocks(blocks):
    """Every block: same records under the new entries and an erased tail. Returns the text set per language index:
    the one named for it, else English if that language's own strings use every character, else upper-case English.
    A chosen set must use only characters that occur in that language's strings (the font may be a subset)."""
    chosen = []
    for k, b in enumerate(blocks):
        ent = [struct.unpack_from('<II', b, 8 * i) for i in range(TABLE_N)]
        inside = {i: p for i, (a, p) in enumerate(ent) if MOVED_LO <= p < MOVED_HI}
        need(inside == MOVED and all(ent[i][0] >> 16 == 1 for i in MOVED), f'block {k}: records under the new entries {inside}')
        need(MOVED_LO == LANG_LOAD + 8 * TABLE_N == LANG_LOAD + 8 * min(MSG.values())
             and LANG_LOAD + 8 * (max(MSG.values()) + 1) <= MOVED_HI == max(MOVED.values()) + 12, 'moved range')
        need(set(b[TAIL - LANG_LOAD:]) == {0xFF}, f'block {k}: tail {TAIL:#x}.. not erased')
        chars = set()
        for i in range(TABLE_N):
            if ent[i][0] >> 16 and LANG_LOAD <= ent[i][1] < LANG_LOAD + LANG_SIZE:
                for t in block_text(b, i)[1]:
                    chars |= set(t)
        names = [LANG_SET_OF[k]] if k in LANG_SET_OF else ['en', 'en_upper']
        for n in names:
            missing = {c for v in LANG_SETS[n].values() for t in v for c in t} - chars - {' '}
            if not missing:
                chosen.append(n)
                break
        else:
            need(False, f'block {k}: no text set fits its glyphs ({names[-1]} lacks {sorted(missing)})')
    return chosen


def lang_set_data():
    """Per language set: 4 entries (attr, ptr) for ids 0xDBD..0xDC0, the blob that goes to TAIL_DATA, and for each
    message the offsets of its line strings inside the blob."""
    entries, blobs, offs = [], [], []
    for name in SET_ORDER:
        texts = LANG_SETS[name]
        lines, strings = bytearray(STR_AT), bytearray()
        ent, so = b'', {}
        for key in MSG:
            off, maxn = LINE_SLOTS[key]
            need(1 <= len(texts[key]) <= maxn, f'{name} {key}: line count')
            ent += struct.pack('<II', len(texts[key]) << 16 | WIDTH[key], TAIL_DATA + off)
            so[key] = []
            for j, t in enumerate(texts[key]):
                so[key].append(STR_AT + len(strings))
                struct.pack_into('<III', lines, off + 12 * j, TAIL_DATA + STR_AT + len(strings), 0x00640064, 0)
                s = t.encode('utf-16-le') + b'\0\0'
                strings += s + bytes(-len(s) % 4)
        blob = bytes(lines) + bytes(strings)
        need(TAIL_DATA + len(blob) <= LANG_LOAD + LANG_SIZE, f'{name}: texts do not fit the tail')
        entries.append(ent)
        blobs.append(blob)
        offs.append(so)
    return entries, blobs, offs


def read_list(boot, struct_at):
    begin, recs = u32(boot, struct_at + 0x14), u32(boot, struct_at + 0x18)
    items, a = [], begin
    while u32(boot, a) != 0x7FFFFFFE:
        items.append((u32(boot, a), u32(boot, a + 4)))
        a += 8
    need(recs == a + 8, f'list at {struct_at:#x}: records do not follow the terminator')
    records = [bytes(boot[recs + 48 * i:recs + 48 * i + 48]) for i in range(len(items))]
    return begin, items, records


def film_record(template, kind, film, icon_id):
    r = list(struct.unpack('<12I', template))
    if kind == 'icon':
        r[4] = icon_id(film, 'q80')
        return struct.pack('<12I', *r)
    name, desc = MSG[f'{film}_NAME'], MSG[f'{film}_DESC']
    r[2], r[3], r[7], r[10], r[11] = name, desc, name, desc, 0
    r[4], r[6], r[8], r[9] = icon_id(film, 'l36'), icon_id(film, 'm36'), icon_id(film, 't160'), icon_id(film, 'n60')
    if kind == 'caption':
        r[1] = icon_id(film, 'cap')
    return struct.pack('<12I', *r)


def no_branch_into(boot, t, what):
    for a in range(t - 0x404, t + 0x3FFC, 4):                   # nothing may branch onto an overwritten 2nd word
        w = u32(boot, a)
        if (w & 0x0E000000) == 0x0A000000 and w >> 28 != 0xF:
            off = w & 0xFFFFFF
            need(a + 8 + ((off - (1 << 24) if off & 0x800000 else off) << 2) != t, f'{what}: branch at {a:#x} into the site')


def b_to(src, dst, link=False):
    off = (dst - (src + 8)) >> 2
    need(-(1 << 23) <= off < (1 << 23), f'branch {src:#x} -> {dst:#x} out of range')
    return (0xEB000000 if link else 0xEA000000) | (off & 0xFFFFFF)


def movw_movt(reg, v):
    return f'    movw {reg}, #{v & 0xFFFF:#x}\n    movt {reg}, #{v >> 16:#x}\n'


def main():
    src, e_dat, m_rec, m_cam, m_dat, out = (Path(p) for p in sys.argv[1:7])
    boot = bytearray((src / 'ffboot.bin').read_bytes())
    init = bytearray((src / 'ffinit.bin').read_bytes())
    stock = bytes(boot)
    e_raw = e_dat.read_bytes()
    ecfg = bytes(255 - x for x in e_raw[E_CFG:E_CFG + 0x80000])
    mo, cam = m_rec.read_bytes(), m_cam.read_bytes()
    mcfg = bytes(255 - x for x in m_dat.read_bytes()[M_CFG:M_CFG + 0x80000])
    old_crc = zlib.crc32(boot)
    cfg_at = init.find(struct.pack('<III', 0, len(boot), old_crc))
    need(cfg_at > 0, 'ffinit is not the loader of this ffboot (size / CRC32 not found)')
    img = Image(boot)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)

    # ---- checks on the stock bytes we touch ------------------------------------------------------------------
    for a, w in PROLOGUE.items():
        need(u32(boot, a) == w, f'prologue at {a:#x}')
    for a in list(TXT.values()) + [v[0] for v in ICO.values()]:
        need(u32(boot, a) == 0xE52DB004 and u32(boot, a + 4) == 0xE28DB000, f'accessor prologue at {a:#x}')
    for a in ICON_RANGE_CHECKS:
        need(u32(boot, a) & 0xFFFF0FFF == 0xE3000EC4 and u32(boot, a - 4) & 0x0FF00FFF == 0x02800401,
             f'icon range check at {a:#x}')
    for a in DISPLAY_SITES:
        need(u32(boot, a) == b_to(a, CONVERT_V, link=True), f'display conversion call at {a:#x}')
    for a, (old, _, _) in PIPE_SITES.items():
        need(u32(boot, a) == old, f'pipeline descriptor read at {a:#x}')
    need([u32(boot, LANG_TAIL_SITE + 4 * i) for i in range(4)] == [0xE3083520, 0xE3403407, 0xE5930000, 0xE8BD8800],
         'language switch tail')
    need(u32(boot, STR_FN) == 0xE2402001 and u32(boot, STR_FN + 4) == 0xE3003DC1, 'string accessor start')
    for n, (site, row_l, k1_l, a0) in BG_FUNCS.items():
        got = [f'{m} {o}' for _, _, m, o in md.disasm_lite(bytes(boot[site - 0x1C:site + 8]), site - 0x1C)]
        need(got == ['movw r0, #0x42d', 'bl #0x3a89604', f'strd r0, r1, [fp, #-{row_l:#x}]', 'mov r1, #0',
                     'movw r0, #0x806', 'bl #0x3dd81e0', f'str r0, [fp, #-{k1_l:#x}]', 'mov r0, #4', 'mov r1, #0'],
             f'band drawer {n}: entry code {got}')
        need(u32(boot, PARTS + 84 * a0) == BG_AUTO_C2 and u32(boot, PARTS + 84 * (a0 + 2)) == BG_PROVIA_C2,
             f'band drawer {n}: AUTO / PROVIA C2 parts')
        no_branch_into(boot, site + 4, f'band drawer {n}')
    for n, (site, lo_r, hi_r, k1_l, res_l, parts) in LV_FUNCS.items():
        got = [f'{m} {o}' for _, _, m, o in md.disasm_lite(bytes(boot[site - 0x20:site + 8]), site - 0x20)]
        need(got == ['movw r0, #0x42d', 'bl #0x3a89604', f'mov {lo_r}, r0', f'mov {hi_r}, r1', 'mov r1, #0',
                     'movw r0, #0x806', 'bl #0x3dd81e0', f'str r0, [fp, #-{k1_l:#x}]', f'bl #{LV_HELPER:#x}',
                     f'str r0, [fp, #-{res_l:#x}]'], f'shooting-screen icon drawer {n}: entry code {got}')
        need(all(u32(boot, q) == LV_PROVIA for q in parts), f'shooting-screen icon drawer {n}: PROVIA parts')
        no_branch_into(boot, site + 4, f'shooting-screen icon drawer {n}')
    for site, want in ((RAW_SETTER, ['push {r4, r5, r6, r7, r8, sb, fp, lr}', 'add fp, sp, #0x1c', 'mov r4, r0', 'mov r5, r1']),
                       (RAW_GETTER, ['push {r4, r5, r6, r7, r8, sb, sl, fp, lr}', 'add fp, sp, #0x20', 'sub sp, sp, #0x24',
                                     'mov r4, r0']),
                       (RAW_MENU_START, ['push {fp, lr}', 'add fp, sp, #4', 'bl #0x1f1006c', 'cmp r0, #0']),
                       *((a_, w_) for a_, w_ in RAW_ENDS.values())):
        got = [f'{m} {o}' for _, _, m, o in md.disasm_lite(bytes(boot[site:site + 4 * len(want)]), site)]
        need(got == want, f'RAW conversion hook site {site:#x}: {got}')
        no_branch_into(boot, site + 4, f'RAW conversion hook site {site:#x}')
    need(u32(boot, RAW_LIST + 4) == RAW_SETP, 'RAW-conversion film list struct')
    got = [f'{m} {o}' for _, _, m, o in md.disasm_lite(bytes(boot[TXT_FLAGS:TXT_FLAGS + 8]), TXT_FLAGS)]
    need(got == TXT_FLAGS_HEAD, f'text line-flag reader {TXT_FLAGS:#x}: {got}')
    no_branch_into(boot, TXT_FLAGS + 4, 'text line-flag reader')
    need([MSG[k] - MSG['RA_NAME'] for k in ('RA_NAME', 'RA_DESC', 'NN_NAME', 'NN_DESC')] == [0, 1, 2, 3], 'message id order')
    need(not any(boot[ROOM_LO:ROOM_HI]), 'mod area not empty')
    need(MARK_FREE[0] <= MARK_OFF and MARK_OFF + 20 <= MARK_FREE[1] and MARK_OFF % 4 == 0, 'marker block outside the free range')
    need(not any(boot[0x0162B000 + MARK_OFF - 8:0x0162B000 + MARK_OFF + 12]), 'marker block defaults not zero')
    blocks = lang_blocks(e_raw)
    chosen_sets = check_blocks(blocks)
    label = set()                       # stock names of the RAW-conversion film list: (width, lines, line-0 flag)
    for b_ in blocks:
        for r_ in read_list(boot, RAW_LIST)[2]:
            attr, p_ = struct.unpack_from('<II', b_, 8 * u32(r_, 12))
            label.add((attr & 0xFFFF, attr >> 16, b_[p_ - LANG_LOAD + 8]))
    need(len(label) == 1 and next(iter(label))[1] == 1, f'RAW-list names: {sorted(label)}')
    raw_label_w, _, raw_label_flag = next(iter(label))

    # ---- data-level parts (unconditional) ---------------------------------------------------------------------
    vtable, vrows = b'', {}
    for name, r in (('RA', 20), ('NN', 18)):
        vrows[name] = len(vtable)
        vtable += b''.join(struct.pack('<H', w) for w in m_row(mo, mcfg, r))
    for name, r in (('RA', 20), ('NN', 18)):
        for k in range(9):
            img.put32(MATRIX + (r * 9 + k) * 4, VBASE + vrows[name] + 2 * k, f'{name} matrix row {r} [{k}] -> virtual')
    count = u32(boot, E_KIND0_COUNT)
    m_recs, a = {}, M_KIND0 - M_CAM
    while True:
        rid = u32(cam, a)
        if rid > 300 or rid in m_recs or (m_recs and rid == 0):
            break
        m_recs[rid] = cam[a + 4:a + 84]
        a += 0x54
    for i in range(count):
        ra_ = E_KIND0 + i * 0x54
        rid = u32(boot, ra_)
        if rid in NN_RECORDS:
            boot[ra_ + 4:ra_ + 84] = m_recs[rid]
            img.log.append({'ram': hex(ra_ + 4), 'what': f'NN kind-0 record {rid} = X-M5 (80 bytes)'})

    # ---- data in the mod area -------------------------------------------------------------------------------
    sets = descriptor_sets(boot, ecfg, mo, mcfg)
    layout = {}
    p = DATA
    layout['markers'] = p; p += 64                              # [(a * 8 + c) * 2 + d] for banks a 2 / 3 (RAM only)
    layout['vtable'] = p
    img.put(p, vtable, 'exact matrix values (X-M5 rows 20, 18)')
    p += (len(vtable) + 15) & ~15
    for k in ('RA', 'PROVIA', 'NN', 'CN'):
        layout['set_' + k] = p
        img.put(p, struct.pack('<13I', *sets[k]), f'descriptor set {k}')
        p += 13 * 4
    p = (p + 15) & ~15
    lang_map = bytes(SET_ORDER.index(n) for n in chosen_sets)
    layout['lang_map'] = p
    img.put(p, lang_map, 'language index -> text set')
    p = (p + len(lang_map) + 15) & ~15
    set_entries, set_blobs, set_offs = lang_set_data()
    layout['set_entries'] = p
    img.put(p, b''.join(set_entries), 'text entries per language set')
    p += 32 * len(set_entries)
    layout['set_blobs'] = p
    table_at, p = p, p + 8 * len(set_blobs)
    table, blob_at = b'', []
    for blob in set_blobs:
        table += struct.pack('<II', p, len(blob) // 4)
        blob_at.append(p)
        img.put(p, blob, 'text lines and strings (copied to the language block tail)')
        p = (p + len(blob) + 15) & ~15
    img.put(table_at, table, 'text blob table')
    # for the accessor hooks: line counts [set * 4 + msg], widths [msg], string pointers [(set * 4 + msg) * 4 + line]
    layout['set_lines'] = p
    lines_tab = bytes(len(LANG_SETS[n][key]) for n in SET_ORDER for key in MSG)
    img.put(p, lines_tab, 'text line counts per set and message')
    p = (p + len(lines_tab) + 15) & ~15
    layout['msg_width'] = p
    img.put(p, struct.pack('<4H', *(WIDTH[key] for key in MSG)), 'text widths per message')
    p += 16
    layout['set_strs'] = p
    strs = b''
    for si in range(len(SET_ORDER)):
        for key in MSG:
            o = set_offs[si][key]
            strs += b''.join(struct.pack('<I', blob_at[si] + x) for x in (o + [o[-1]] * (4 - len(o))))
    img.put(p, strs, 'text string pointers per set, message and line')
    p = (p + len(strs) + 15) & ~15

    icons = ICONS.make_all(stock)
    for film in ('RA', 'NN'):
        icons[(film, 'bg')] = ICONS.band_icon(stock, film)
    recs, q, blobs, icon_at = b'', ICON_DATA, b'', {}
    for film, kind in ICON_ORDER:
        w, h, g = icons[(film, kind)]
        recs += struct.pack('<III', w | h << 16, 2 if kind == 'bg' else 1, q)       # bands: type 2 like the stock ones
        icon_at[(film, kind)] = (w, h, q)
        g += bytes(-len(g) % 16)
        blobs += g
        q += len(g)
    layout['icon_records'] = p
    img.put(p, recs, 'icon records')
    p = (p + len(recs) + 15) & ~15
    img.put(ICON_DATA, blobs, f'{len(ICON_ORDER)} GVFF icons')


    def icon_id(film, kind):
        return 0xFF000000 | (ICON0 + ICON_ORDER.index((film, kind)))

    # value-space table for setp 0x42D: rows 0..23 copied; rows 24 / 25 = PROVIA's / CLASSIC Neg.'s with own k1
    vs_old = u32(boot, VS_PTRS + 4 * FILM_SETP)
    rows = [bytes(boot[vs_old + 16 * i:vs_old + 16 * i + 16]) for i in range(24)]
    need(bytes(boot[vs_old + 16 * 24:vs_old + 16 * 25]) == struct.pack('<4I', *[0xFFFF] * 4), 'value-space table length')
    k1_used = {u32(r, 0) for r in rows}
    need(u32(rows[ROW_PROVIA], 0) == K1_PROVIA and u32(rows[ROW_CN], 0) == K1_CN, 'host k1 values')
    need(u32(rows[ROW_PROVIA], 8) == K3_PROVIA and u32(rows[ROW_CN], 8) == K3_CN, 'host k3 values')
    need(K1_RA not in k1_used and K1_NN not in k1_used, 'new k1 values already used')
    rows += [struct.pack('<I', K1_RA) + rows[ROW_PROVIA][4:], struct.pack('<I', K1_NN) + rows[ROW_CN][4:],
             struct.pack('<4I', *[0xFFFF] * 4)]
    layout['value_space'] = p
    img.put(p, b''.join(rows), 'value-space table, setp 0x42D (26 rows)')
    img.put32(VS_PTRS + 4 * FILM_SETP, p, 'value-space table pointer for setp 0x42D')
    p = (p + 16 * len(rows) + 15) & ~15

    # RAW conversion: state bytes [session, chosen RA 1 / NN 2], value space and film list of setting 0x67D
    layout['raw_state'] = p
    img.put(p, bytes(16), 'RAW-conversion state (session, RA / NN choice; RAM)')
    p += 16
    vs_raw = u32(boot, VS_PTRS + 4 * RAW_SETP)
    rrows = [bytes(boot[vs_raw + 16 * i:vs_raw + 16 * i + 16]) for i in range(RAW_ROW_RA)]
    need(bytes(boot[vs_raw + 16 * RAW_ROW_RA:vs_raw + 16 * RAW_ROW_RA + 16]) == struct.pack('<4I', *[0xFFFF] * 4),
         'RAW value-space table length')
    need(u32(rrows[RAW_ROW_PROVIA], 8) == RAW_CODE_PROVIA and u32(rrows[RAW_ROW_CN], 8) == RAW_CODE_CN, 'RAW host codes')
    rrows += [rrows[RAW_ROW_PROVIA], rrows[RAW_ROW_CN], struct.pack('<4I', *[0xFFFF] * 4)]
    layout['raw_value_space'] = p
    img.put(p, b''.join(rrows), 'value-space table, setp 0x67D (20 rows)')
    img.put32(VS_PTRS + 4 * RAW_SETP, p, 'value-space table pointer for setp 0x67D')
    p = (p + 16 * len(rrows) + 15) & ~15
    begin, items, records = read_list(boot, RAW_LIST)
    need(sorted(v for v, _ in items) == list(range(RAW_ROW_RA)) and all(st == 0 for _, st in items), 'RAW list rows')
    rnew = []
    for f in ('RA', 'NN'):
        r = list(struct.unpack('<12I', records[0]))
        need(r[0] == r[2] == 0 and not any(r[4:]), 'RAW list record layout')
        r[1], r[3] = icon_id(f, 'l36'), MSG[f'{f}_NAME']
        rnew.append(struct.pack('<12I', *r))
    blob = b''.join(struct.pack('<II', v, s_) for v, s_ in items + [(RAW_ROW_RA, 0), (RAW_ROW_NN, 0)])
    blob += struct.pack('<II', 0x7FFFFFFE, 0)
    rec_at = p + len(blob)
    blob += b''.join(records + rnew)
    img.put(p, blob, 'RAW-conversion film list: 20 rows + records')
    img.put32(RAW_LIST + 0x14, p, 'RAW-conversion film list struct: list')
    img.put32(RAW_LIST + 0x18, rec_at, 'RAW-conversion film list struct: records')
    layout['list_raw'] = p
    p = (p + len(blob) + 15) & ~15

    # film lists: REALA ACE and NOSTALGIC Neg. appended at the end
    for name, menu in MENUS.items():
        begin, items, records = read_list(boot, menu['structs'][0])
        for s in menu['structs'][1:]:
            need(u32(boot, s + 0x14) == begin, f'{name}: structs do not share one list')
        new_items = items + [(ROW_RA, 0), (ROW_NN, 0)]
        new_recs = records + [film_record(records[0], menu['kind'], f, icon_id) for f in ('RA', 'NN')]
        blob = b''.join(struct.pack('<II', v, s_) for v, s_ in new_items) + struct.pack('<II', 0x7FFFFFFE, 0)
        rec_at = p + len(blob)
        blob += b''.join(new_recs)
        img.put(p, blob, f'film list {name}: {len(new_items)} rows + records')
        for s in menu['structs']:
            img.put32(s + 0x14, p, f'{name} struct {s:#x}: list')
            img.put32(s + 0x18, rec_at, f'{name} struct {s:#x}: records')
        layout['list_' + name] = p
        p = (p + len(blob) + 15) & ~15
    need(p < ICON_DATA, 'data overlaps icons')

    # ---- code -------------------------------------------------------------------------------------------------
    L = layout
    vt_n = len(vtable)
    entries = (['reader_hook', 'set_hook', 'get_hook'] + [f'txt_{n}' for n in TXT] + [f'ico_{n}' for n in ICO]
               + ['lang_tail', 'conv_disp', 'prof_desc', 'prof7_desc', 'matx_desc', 'txt_str', 'fm_hook']
               + [f'bgent_{n}' for n in BG_FUNCS] + [f'lvent_{n}' for n in LV_FUNCS]
               + ['rawset_hook', 'rawget_hook', 'rawmenu_hook', 'active_marker'] + [f'rawend_{n}' for n in RAW_ENDS]
               + ['txt_flags'])
    slot0 = 8 * MSG['RA_NAME']
    asm = ''.join(f'    b {e_}\n' for e_ in entries) + f"""
reader_hook:
{movw_movt('ip', VBASE)}    sub ip, r0, ip
    cmp ip, #{vt_n}
    blo reader_virt
    push {{r4, r5, fp, lr}}
    b {READER + 4:#x}
reader_virt:
{movw_movt('r1', L['vtable'])}    ldrb r0, [r1, ip]
    bx lr

set_hook:
    push {{r4, r5, r6, r7, r8, sb, sl, fp, lr}}
    movw r4, #{FILM_SETP:#x}
    cmp r0, r4
    bne set_cont
    mov r6, #0
    cmp r1, #{K1_RA:#x}
    moveq r6, #1
    moveq r1, #{K1_PROVIA:#x}
    cmp r1, #{K1_NN:#x}
    moveq r6, #2
    moveq r1, #{K1_CN:#x}
    ldrb r5, [sp, #36]
    push {{r0, r1, r2, r3}}
    mov r0, r2
    mov r1, r3
    mov r2, r5
    mov r3, r6
    bl mk_set
    pop {{r0, r1, r2, r3}}
set_cont:
    b {SETTER + 4:#x}

@ marker byte of (a r0, c r1, d r2): r0 = its address (0 if out of range), r1 = 1 for a persisted block (bank a 0 / 1,
@ needs the signature at r2 = block base), 0 for the RAM array (banks 2 / 3)
mk_addr:
    cmp r0, #4
    cmplo r1, #8
    cmplo r2, #2
    movhs r0, #0
    bxhs lr
    add r3, r2, r1, lsl #1
    cmp r0, #2
    bhs mk_ram
    movw ip, #{BANK_SIZE:#x}
    mul r2, r0, ip
{movw_movt('ip', BANK0 + MARK_OFF)}    add r2, r2, ip
    add r0, r2, #4
    add r0, r0, r3
    mov r1, #1
    bx lr
mk_ram:
{movw_movt('ip', L['markers'])}    add r0, ip, r0, lsl #4
    add r0, r0, r3
    mov r1, #0
    bx lr

@ r0 = marker of (a r0, c r1, d r2); 0 when out of range or the block has no signature
mk_get:
    push {{r4, lr}}
    bl mk_addr
    cmp r0, #0
    beq mg_out
    cmp r1, #0
    beq mg_load
    ldr r3, [r2]
{movw_movt('ip', MARK_SIG)}    cmp r3, ip
    movne r0, #0
    bne mg_out
mg_load:
    ldrb r0, [r0]
mg_out:
    pop {{r4, pc}}

@ store marker r3 for (a r0, c r1, d r2); a block without signature gets one (and zeroed markers) only for a nonzero
@ marker, so choosing stock films never writes a byte
mk_set:
    push {{r4, r5, r6, lr}}
    mov r6, r3
    bl mk_addr
    cmp r0, #0
    beq ms_out
    cmp r1, #0
    beq ms_store
    ldr r3, [r2]
{movw_movt('ip', MARK_SIG)}    cmp r3, ip
    beq ms_store
    cmp r6, #0
    beq ms_out
    str ip, [r2]
    mov r3, #0
    str r3, [r2, #4]
    str r3, [r2, #8]
    str r3, [r2, #12]
    str r3, [r2, #16]
ms_store:
    strb r6, [r0]
ms_out:
    pop {{r4, r5, r6, pc}}

get_hook:
    movw ip, #{FILM_SETP:#x}
    cmp r0, ip
    bne get_tramp
    push {{r4, r5, r6, r7, r8, lr}}
    mov r4, r1
    mov r5, r2
    mov r6, r3
    ldr r7, [sp, #24]
    sub sp, sp, #8
    str r7, [sp]
    bl get_tramp
    add sp, sp, #8
    cmp r5, #1
    beq get_out
    mov r8, r0
    mov r0, r4
    mov r1, r6
    mov r2, r7
    bl mk_get
    mov r3, r0
    mov r0, r8
    cmp r3, #1
    cmpeq r0, #{K1_PROVIA:#x}
    moveq r0, #{K1_RA:#x}
    cmp r3, #2
    cmpeq r0, #{K1_CN:#x}
    moveq r0, #{K1_NN:#x}
get_out:
    pop {{r4, r5, r6, r7, r8, pc}}
get_tramp:
    push {{r4, r5, fp, lr}}
    b {GETTER + 4:#x}

active_marker:                         @ processing: the RAW-conversion choice during a session, else the shooting one
{movw_movt('r3', L['raw_state'])}    ldrb r0, [r3]
    cmp r0, #0
    beq shoot_marker
    ldrb r0, [r3, #1]
{movw_movt('r3', RAWP)}    ldrsb r1, [r3, #0x20]
    sub r1, r1, #0xa
    cmp r1, #4
    bls am_raw_none
    ldrsb r1, [r3, #9]
    cmp r0, #1
    cmpeq r1, #{RAW_CODE_PROVIA}
    bxeq lr
    cmp r0, #2
    cmpeq r1, #{RAW_CODE_CN}
    bxeq lr
am_raw_none:
    mov r0, #0
    bx lr
shoot_marker:
    push {{r4, r5, r6, lr}}
    bl {ACTIVE_SLOT:#x}
{movw_movt('r3', SETTINGS_FLAGS)}    ldrb r1, [r3, #0x7fd]
    cmp r0, #8
    cmplo r1, #2
    movhs r0, #0
    bhs am_out
    mov r4, r0
    mov r5, r1
    sub sp, sp, #8
    str r5, [sp]
    mov r3, r4
    mov r2, #0
    mov r1, #0
    movw r0, #{FILM_SETP:#x}
    bl get_tramp
    add sp, sp, #8
    mov r6, r0
    mov r0, #0
    mov r1, r4
    mov r2, r5
    bl mk_get
    mov r3, r6
    mov r6, r0
    mov r0, #0
    cmp r6, #1
    cmpeq r3, #{K1_PROVIA:#x}
    moveq r0, #1
    cmp r6, #2
    cmpeq r3, #{K1_CN:#x}
    moveq r0, #2
am_out:
    pop {{r4, r5, r6, pc}}

conv_disp:
    push {{r4, r5, r6, r7, r8, lr}}
    mov r4, r0
    mov r5, r2
    mov r6, r3
    mov r7, r1
    bl {CONVERT:#x}
    movw r3, #{FILM_SETP:#x}
    cmp r4, r3
    cmpeq r5, #3
    cmpeq r6, #0
    bne cd_out
    mov r4, r0
    bl shoot_marker
    mov r3, r0
    mov r0, r4
    cmp r3, #1
    cmpeq r0, #{ROW_PROVIA}
    cmpeq r7, #{K3_PROVIA:#x}
    moveq r0, #{ROW_RA}
    cmp r3, #2
    cmpeq r0, #{ROW_CN}
    cmpeq r7, #{K3_CN:#x}
    moveq r0, #{ROW_NN}
cd_out:
    pop {{r4, r5, r6, r7, r8, pc}}

@ image pipeline, read side only. The descriptor tables (0x24ED504 / 0x24EDEB0) lie in block 6's read-only data
@ (0x2413000-0x25DD000, set_attr 1 by 0x1D94588): writing them faults and hangs the camera (v4 did). So the profile
@ reader 0x1FF3B1C and the matrix builder 0x1FF34B0 fetch the descriptors of film 0 / 7 through these, which answer
@ REALA ACE's / NOSTALGIC Neg.'s (X-M5) while that film is in use (validated marker), else the stock entry.
prof_desc:
    push {{r4, r5, r6, lr}}
    mov r4, r0
    mov r5, r1
    cmp r5, #0
    bne pd_stock
    cmp r4, #12
    bhs pd_stock
    bl active_marker
    cmp r0, #1
    bne pd_stock
{movw_movt('r3', L['set_RA'] + 4)}    ldr r0, [r3, r4, lsl #2]
    pop {{r4, r5, r6, pc}}
pd_stock:
{movw_movt('r3', PROFILE)}    mov r2, #{FILMS}
    mla r0, r2, r4, r5
    ldr r0, [r3, r0, lsl #2]
    pop {{r4, r5, r6, pc}}

prof7_desc:
    push {{r4, r5, r6, lr}}
    mov r4, r0
    cmp r4, #12
    bhs p7_stock
    bl active_marker
    cmp r0, #2
    bne p7_stock
{movw_movt('r3', L['set_NN'] + 4)}    ldr r0, [r3, r4, lsl #2]
    pop {{r4, r5, r6, pc}}
p7_stock:
{movw_movt('r3', PROFILE + 28)}    mov r2, #{FILMS * 4}
    mla r0, r2, r4, r3
    ldr r0, [r0]
    pop {{r4, r5, r6, pc}}

matx_desc:
    push {{r4, r5, r6, lr}}
    mov r4, r2
    cmp r4, #0
    cmpne r4, #7
    bne md_stock
    bl active_marker
    cmp r0, #1
    cmpeq r4, #0
    beq md_ra
    cmp r0, #2
    cmpeq r4, #7
    bne md_stock
{movw_movt('r3', L['set_NN'])}    ldr r0, [r3]
    pop {{r4, r5, r6, pc}}
md_ra:
{movw_movt('r3', L['set_RA'])}    ldr r0, [r3]
    pop {{r4, r5, r6, pc}}
md_stock:
{movw_movt('r3', FILM_MATRIX)}    ldr r0, [r3, r4, lsl #2]
    pop {{r4, r5, r6, pc}}

inject:
    push {{r4, r5, r6, r7, r8, lr}}
    mov r8, r0
{movw_movt('r3', LANG_PTR)}    ldr r3, [r3]
{movw_movt('r4', LANG_LOAD)}    cmp r3, r4
    bne inj_out
{movw_movt('r3', LANG_INDEX)}    ldrb r5, [r3]
    cmp r5, #{LANG_N}
    movhs r5, #1
{movw_movt('r3', L['lang_map'])}    ldrb r5, [r3, r5]
{movw_movt('r6', TAIL_SIG)}    cmp r8, #0
    bne inj_go
    ldr r3, [r6]
{movw_movt('r2', SIG)}    add r2, r2, r5
    cmp r3, r2
    bne inj_go
    movw r3, #{slot0 + 4:#x}
    ldr r3, [r4, r3]
{movw_movt('r2', TAIL_DATA)}    cmp r3, r2
    beq inj_out
inj_go:
    movw r0, #{703 * 8 + 4:#x}
    ldr r0, [r4, r0]
    ldr r1, [r4, #4]
    movw r2, #{536 * 8 + 4:#x}
    ldr r2, [r4, r2]
{movw_movt('r3', MOVED[703])}    cmp r0, r3
    addeq r3, r3, #12
    cmpeq r1, r3
    addeq r3, r3, #12
    cmpeq r2, r3
    beq inj_move
{movw_movt('r3', TAIL_RELOC)}    cmp r0, r3
    addeq r3, r3, #12
    cmpeq r1, r3
    addeq r3, r3, #12
    cmpeq r2, r3
    beq inj_write
    b inj_out
inj_move:
{movw_movt('r0', MOVED_LO)}{movw_movt('r1', TAIL_RELOC)}    mov r2, #{RELOC_LEN // 4}
mv_loop:
    ldr r3, [r0], #4
    str r3, [r1], #4
    subs r2, r2, #1
    bne mv_loop
{movw_movt('r3', TAIL_RELOC)}    movw r0, #{703 * 8 + 4:#x}
    str r3, [r4, r0]
    add r3, r3, #12
    str r3, [r4, #4]
    add r3, r3, #12
    movw r0, #{536 * 8 + 4:#x}
    str r3, [r4, r0]
inj_write:
{movw_movt('r0', L['set_blobs'])}    add r0, r0, r5, lsl #3
    ldr r1, [r0]
    ldr r2, [r0, #4]
{movw_movt('r0', TAIL_DATA)}cp_loop:
    ldr r3, [r1], #4
    str r3, [r0], #4
    subs r2, r2, #1
    bne cp_loop
{movw_movt('r0', L['set_entries'])}    add r0, r0, r5, lsl #5
    movw r1, #{slot0:#x}
    add r1, r4, r1
    mov r2, #8
en_loop:
    ldr r3, [r0], #4
    str r3, [r1], #4
    subs r2, r2, #1
    bne en_loop
{movw_movt('r2', SIG)}    add r2, r2, r5
    str r2, [r6]
inj_out:
    pop {{r4, r5, r6, r7, r8, pc}}

lang_tail:
    mov r0, #1
    bl inject
{movw_movt('r3', LANG_PTR)}    ldr r0, [r3]
    pop {{fp, pc}}

cur_set:
{movw_movt('r3', LANG_INDEX)}    ldrb r0, [r3]
    cmp r0, #{LANG_N}
    movhs r0, #1
{movw_movt('r3', L['lang_map'])}    ldrb r0, [r3, r0]
    bx lr

lazy_inject:
    push {{r0, r1, r2, r3, ip, lr}}
    mov r0, #0
    bl inject
    pop {{r0, r1, r2, r3, ip, lr}}
    bx lr

txt_entry:
    push {{r0, lr}}
    bl lazy_inject
    pop {{r0, lr}}
    str fp, [sp, #-4]!
    add fp, sp, #0
{movw_movt('ip', TXT['entry'] + 8)}    bx ip

txt_lines:
    push {{r0, lr}}
    bl lazy_inject
    pop {{r0, lr}}
    movw ip, #{MSG['RA_NAME']:#x}
    sub ip, r0, ip
    cmp ip, #{len(MSG)}
    bhs lines_orig
    push {{r4, lr}}
    mov r4, ip
    bl cur_set
    add r0, r4, r0, lsl #2
{movw_movt('r3', L['set_lines'])}    ldrb r0, [r3, r0]
    pop {{r4, pc}}
lines_orig:
    str fp, [sp, #-4]!
    add fp, sp, #0
{movw_movt('ip', TXT['lines'] + 8)}    bx ip

txt_width:
    push {{r0, lr}}
    bl lazy_inject
    pop {{r0, lr}}
    movw ip, #{MSG['RA_NAME']:#x}
    sub ip, r0, ip
    cmp ip, #{len(MSG)}
    bhs width_orig
    tst ip, #1
    bne width_tab
{movw_movt('r3', L['raw_state'])}    ldrb r3, [r3]
    cmp r3, #0
    movwne r0, #{raw_label_w}
    bxne lr
width_tab:
{movw_movt('r3', L['msg_width'])}    lsl ip, ip, #1
    ldrsh r0, [r3, ip]
    bx lr
width_orig:
    str fp, [sp, #-4]!
    add fp, sp, #0
{movw_movt('ip', TXT['width'] + 8)}    bx ip

@ line flag (0x3DA62C4): RA / NN names while a RAW-conversion session is on -> the stock RAW-list names' flag
txt_flags:
    movw ip, #{MSG['RA_NAME']:#x}
    sub ip, r0, ip
    cmp ip, #{len(MSG)}
    bhs flags_orig
    tst ip, #1
    bne flags_orig
    cmp r2, #1
    bne flags_orig
{movw_movt('r3', L['raw_state'])}    ldrb r3, [r3]
    cmp r3, #0
    movne r0, #{raw_label_flag}
    bxne lr
flags_orig:
    {TXT_FLAGS_HEAD[0]}
    {TXT_FLAGS_HEAD[1]}
{movw_movt('ip', TXT_FLAGS + 8)}    bx ip

@ EXIF FilmMode: the stock code says 0x000 for PROVIA's k3 and 0x800 for CLASSIC Neg.'s; with REALA ACE / NOSTALGIC
@ Neg. in use (validated marker of the active settings) the image gets X-M5's codes 0xB00 / 0xA00
fm_hook:
    push {{r4, r5, r6, lr}}
    ldrb r4, [r0, #{FM_K3:#x}]
    bl fm_tramp
    mov r5, r0
    cmp r4, #{K3_PROVIA:#x}
    cmpeq r5, #0
    beq fm_check
    cmp r4, #{K3_CN:#x}
    bne fm_out
    cmp r5, #0x800
    bne fm_out
fm_check:
    bl active_marker
    cmp r0, #1
    cmpeq r4, #{K3_PROVIA:#x}
    moveq r5, #{FM_RA:#x}
    cmp r0, #2
    cmpeq r4, #{K3_CN:#x}
    moveq r5, #{FM_NN:#x}
fm_out:
    mov r0, r5
    pop {{r4, r5, r6, pc}}
fm_tramp:
    push {{r4, r5, fp, lr}}
    b {FM_FN + 4:#x}

txt_str:
    push {{r0, r1, r2, lr}}
    bl lazy_inject
    pop {{r0, r1, r2, lr}}
    movw ip, #{MSG['RA_NAME']:#x}
    sub ip, r0, ip
    cmp ip, #{len(MSG)}
    bhs str_orig
    push {{r4, r5, r6, lr}}
    mov r4, ip
    mov r5, r1
    bl cur_set
    add r6, r4, r0, lsl #2
{movw_movt('r3', L['set_lines'])}    ldrb r3, [r3, r6]
    cmp r5, r3
    subhs r5, r3, #1
    add r6, r5, r6, lsl #2
{movw_movt('r3', L['set_strs'])}    ldr r0, [r3, r6, lsl #2]
    pop {{r4, r5, r6, pc}}
str_orig:
    sub r2, r0, #1
    movw r3, #0xdc1
{movw_movt('ip', STR_FN + 8)}    bx ip
"""
    for name, (site, op) in ICO.items():
        asm += f"""
ico_{name}:
    add ip, r0, #0x1000000
    sub ip, ip, #{ICON0 & 0xFF00:#x}
    sub ip, ip, #{ICON0 & 0xFF:#x}
    cmp ip, #{len(ICON_ORDER)}
    bhs ico_{name}_orig
{movw_movt('r3', L['icon_records'])}    mov r2, #12
    mla r3, r2, ip, r3
    {op}
    bx lr
ico_{name}_orig:
    str fp, [sp, #-4]!
    add fp, sp, #0
{movw_movt('ip', site + 8)}    bx ip
"""
    need(icon_id('NN', 'bg') == icon_id('RA', 'bg') + 1 and ROW_NN == ROW_RA + 1, 'band ids / rows not consecutive')
    for n, (site, row_l, k1_l, a0) in BG_FUNCS.items():         # r0, r1, ip and flags are free here (a bl follows)
        asm += f"""
bgent_{n}:
{movw_movt('ip', PARTS + 84 * (a0 + 2))}{movw_movt('r1', BG_PROVIA_C2)}    str r1, [ip]
    ldr r0, [fp, #-{row_l:#x}]
    sub r0, r0, #{ROW_RA}
    cmp r0, #1
    bhi bgent_{n}_out
    ldr r1, [fp, #-{row_l - 4:#x}]
    cmp r1, #0
    bne bgent_{n}_out
{movw_movt('r1', icon_id('RA', 'bg'))}    add r1, r1, r0
    str r1, [ip]
    mov r0, #{ROW_PROVIA}
    str r0, [fp, #-{row_l:#x}]
    mov r0, #{K1_PROVIA}
    str r0, [fp, #-{k1_l:#x}]
bgent_{n}_out:
    mov r0, #4
    mov r1, #0
{movw_movt('ip', site + 8)}    bx ip
"""
    d_lv = icon_id('NN', 'm36') - icon_id('RA', 'm36')
    need(0 < d_lv < 256, 'm36 ids')
    for n, (site, lo_r, hi_r, k1_l, res_l, parts) in LV_FUNCS.items():   # r0-r3, ip are free after the call
        asm += f"""
lvent_{n}:
{movw_movt('ip', LV_HELPER)}    blx ip
    str r0, [fp, #-{res_l:#x}]
{movw_movt('ip', L['raw_state'])}    mov r1, #0
    strb r1, [ip]
{movw_movt('r1', LV_PROVIA)}{movw_movt('r2', parts[0])}{movw_movt('r3', parts[1])}    str r1, [r2]
    str r1, [r3]
    sub ip, {lo_r}, #{ROW_RA}
    cmp ip, #1
    bhi lvent_{n}_out
    cmp {hi_r}, #0
    bne lvent_{n}_out
{movw_movt('r1', icon_id('RA', 'm36'))}    cmp ip, #0
    addne r1, r1, #{d_lv}
    str r1, [r2]
    str r1, [r3]
    mov {lo_r}, #{ROW_PROVIA}
    mov r1, #{K1_PROVIA}
    str r1, [fp, #-{k1_l:#x}]
lvent_{n}_out:
{movw_movt('ip', site + 8)}    bx ip
"""
    asm += f"""
rawset_hook:                            @ 0x1F9AC80(setting, row): RA / NN rows commit their host row
    movw ip, #{RAW_SETP:#x}
    cmp r0, ip
    bne rs_orig
    mov r2, #0
    cmp r1, #{RAW_ROW_RA}
    moveq r2, #1
    moveq r1, #{RAW_ROW_PROVIA}
    cmp r1, #{RAW_ROW_NN}
    moveq r2, #2
    moveq r1, #{RAW_ROW_CN}
{movw_movt('ip', L['raw_state'])}    strb r2, [ip, #1]
    mov r3, #1                          @ a commit here means a RAW-conversion session (r3 is set again below)
    strb r3, [ip]
rs_orig:
    push {{r4, r5, r6, r7, r8, sb, fp, lr}}
    add fp, sp, #0x1c
{movw_movt('ip', RAW_SETTER + 8)}    bx ip

rawget_hook:                            @ UI getter: row 18 / 19 while the chosen RA / NN host film is in the parameters
    movw ip, #{RAW_SETP:#x}
    cmp r0, ip
    beq rg_film
rg_orig:
    push {{r4, r5, r6, r7, r8, sb, sl, fp, lr}}
    add fp, sp, #0x20
{movw_movt('ip', RAW_GETTER + 8)}    bx ip
rg_film:
    push {{r4, lr}}
    push {{r0, r1, r2, r3}}
{movw_movt('r3', L['raw_state'])}    ldrb r2, [r3]
    cmp r2, #0
    moveq r2, #1
    strheq r2, [r3]
    pop {{r0, r1, r2, r3}}
    bl rg_orig
{movw_movt('r3', L['raw_state'])}    ldrb r2, [r3]
    cmp r2, #0
    beq rg_out
    ldrb r2, [r3, #1]
{movw_movt('r3', RAWP)}    ldrsb ip, [r3, #0x20]
    sub ip, ip, #0xa
    cmp ip, #4
    bls rg_out
    ldrsb ip, [r3, #9]
    cmp r2, #1
    cmpeq r0, #{RAW_ROW_PROVIA}
    cmpeq ip, #{RAW_CODE_PROVIA}
    moveq r0, #{RAW_ROW_RA}
    beq rg_out
    cmp r2, #2
    cmpeq r0, #{RAW_ROW_CN}
    cmpeq ip, #{RAW_CODE_CN}
    moveq r0, #{RAW_ROW_NN}
rg_out:
    pop {{r4, pc}}

rawmenu_hook:                           @ RAW-conversion menu start: a session begins, no RA / NN chosen yet
{movw_movt('ip', L['raw_state'])}    push {{r0, r1}}
    mov r0, #1
    strb r0, [ip]
    mov r0, #0
    strb r0, [ip, #1]
    pop {{r0, r1}}
    push {{fp, lr}}
    add fp, sp, #4
{movw_movt('ip', RAW_MENU_START + 8)}    bx ip
"""
    for n, (site, want) in RAW_ENDS.items():                   # session over; then the handler's own 2-word prologue
        asm += f"""
rawend_{n}:
{movw_movt('ip', L['raw_state'])}    push {{r0}}
    mov r0, #0
    strb r0, [ip]
    pop {{r0}}
    {want[0]}
    {want[1]}
{movw_movt('ip', site + 8)}    bx ip
"""
    ks = keystone.Ks(keystone.KS_ARCH_ARM, keystone.KS_MODE_ARM)
    code = bytes(ks.asm(asm, MOD)[0])
    need(MOD + len(code) <= L['markers'], 'code overlaps data')
    syms = {e_: MOD + 4 * i for i, e_ in enumerate(entries)}     # fixed jump table at the start of the code
    # every branch out of the code must land on an intended address (keystone once got data-shifted targets wrong)
    ins = list(md.disasm_lite(code, MOD))
    need(len(ins) * 4 == len(code), 'code does not disassemble cleanly')
    out_b, backs, consts = set(), set(), set()
    for k, (a, _, m, o) in enumerate(ins):
        if m.split('.')[0] in ('b', 'bl', 'bne', 'beq', 'bhs', 'blo', 'bhi', 'bls') and o.startswith('#'):
            t = int(o[1:], 0)
            if MOD <= t < MOD + len(code):
                need((t - MOD) % 4 == 0, f'branch at {a:#x} to {t:#x} not aligned')
            else:
                out_b.add(t)
        if m == 'movt' and o.startswith('ip,') and ins[k - 1][2] == 'movw' and ins[k - 1][3].startswith('ip,'):
            v = int(ins[k - 1][3].split('#')[1], 0) | int(o.split('#')[1], 0) << 16
            if k + 1 < len(ins) and ins[k + 1][2] == 'bx' and ins[k + 1][3] == 'ip':
                backs.add(v)
            else:
                consts.add(v)
    need(out_b == {READER + 4, SETTER + 4, GETTER + 4, FM_FN + 4, ACTIVE_SLOT, CONVERT},
         f'external branch targets {sorted(hex(t) for t in out_b)}')
    need(backs == {s + 8 for s in TXT.values()} | {TXT_FLAGS + 8} | {v[0] + 8 for v in ICO.values()} | {STR_FN + 8}
         | {v[0] + 8 for v in BG_FUNCS.values()} | {v[0] + 8 for v in LV_FUNCS.values()}
         | {RAW_SETTER + 8, RAW_GETTER + 8, RAW_MENU_START + 8} | {v[0] + 8 for v in RAW_ENDS.values()}, f'section 7 return targets {sorted(map(hex, backs))}')
    need(consts == {VBASE, BANK0 + MARK_OFF, MARK_SIG, L['markers']} | {PARTS + 84 * (v[3] + 2) for v in BG_FUNCS.values()} | {LV_HELPER, L['raw_state']},
         f'ip constants {sorted(map(hex, consts))}')
    img.put(MOD, code, f'hook code ({len(code)} bytes)')

    # ---- hooks into stock code -----------------------------------------------------------------------------
    img.put32(READER, b_to(READER, syms['reader_hook']), 'cfg reader -> reader_hook')
    img.put32(SETTER, b_to(SETTER, syms['set_hook']), 'setting writer -> set_hook')
    img.put32(GETTER, b_to(GETTER, syms['get_hook']), 'setting reader -> get_hook')
    for a, (old, sym, new) in PIPE_SITES.items():
        img.put32(a, b_to(a, syms[sym], link=True) if sym else new,
                  f'pipeline descriptor read at {a:#x} -> ' + (f'bl {sym}' if sym else f'{new:#010x}'))
    for a in DISPLAY_SITES:
        img.put32(a, b_to(a, syms['conv_disp'], link=True), 'film k3 -> menu value: bl conv_disp')
    img.put32(LANG_TAIL_SITE, 0xE51FF004, 'language switch tail: ldr pc, [pc, #-4]')
    img.put32(LANG_TAIL_SITE + 4, syms['lang_tail'], 'language switch tail: -> lang_tail')
    for n, site in TXT.items():
        img.put32(site, 0xE51FF004, f'text {n}: ldr pc, [pc, #-4]')
        img.put32(site + 4, syms[f'txt_{n}'], f'text {n}: -> txt_{n}')
    img.put32(STR_FN, 0xE51FF004, 'text string: ldr pc, [pc, #-4]')
    img.put32(STR_FN + 4, syms['txt_str'], 'text string: -> txt_str')
    img.put32(TXT_FLAGS, 0xE51FF004, 'text line flag: ldr pc, [pc, #-4]')
    img.put32(TXT_FLAGS + 4, syms['txt_flags'], 'text line flag: -> txt_flags')
    img.put32(FM_FN, b_to(FM_FN, syms['fm_hook']), 'EXIF FilmMode -> fm_hook (0xB00 / 0xA00 for RA / NN)')
    for n, (site, _) in ICO.items():
        img.put32(site, 0xE51FF004, f'icon {n}: ldr pc, [pc, #-4]')
        img.put32(site + 4, syms[f'ico_{n}'], f'icon {n}: -> ico_{n}')
    for n, (site, _, _, _) in BG_FUNCS.items():
        img.put32(site, 0xE51FF004, f'film-name band drawer {n}: ldr pc, [pc, #-4]')
        img.put32(site + 4, syms[f'bgent_{n}'], f'film-name band drawer {n}: -> bgent_{n}')
    for n, v in LV_FUNCS.items():
        img.put32(v[0], 0xE51FF004, f'shooting-screen film icon drawer {n}: ldr pc, [pc, #-4]')
        img.put32(v[0] + 4, syms[f'lvent_{n}'], f'shooting-screen film icon drawer {n}: -> lvent_{n}')
    for name, site in (('rawset_hook', RAW_SETTER), ('rawget_hook', RAW_GETTER), ('rawmenu_hook', RAW_MENU_START),
                       *((f'rawend_{n}', v[0]) for n, v in RAW_ENDS.items())):
        img.put32(site, 0xE51FF004, f'RAW conversion {site:#x}: ldr pc, [pc, #-4]')
        img.put32(site + 4, syms[name], f'RAW conversion {site:#x}: -> {name}')
    for a in ICON_RANGE_CHECKS:                                 # movw rZ, #imm16: imm4 in bits 19-16, imm12 in 11-0
        w = u32(boot, a)
        new = (w & 0xFFF0F000) | ((ICON_LIMIT >> 12) << 16) | (ICON_LIMIT & 0xFFF)
        (_, _, m0, o0), = md.disasm_lite(struct.pack('<I', w), a)
        (_, _, m1, o1), = md.disasm_lite(struct.pack('<I', new), a)
        need(m0 == m1 == 'movw' and o0.split(',')[0] == o1.split(',')[0] and int(o1.split('#')[1], 0) == ICON_LIMIT,
             f'icon range check at {a:#x}: {m0} {o0} -> {m1} {o1}')
        img.put32(a, new, f'icon id range check 0xEC4 -> {ICON_LIMIT:#x}')

    # ---- outputs --------------------------------------------------------------------------------------------
    listing = [f'{a:08x}  {m:7} {o}' for a, _, m, o in md.disasm_lite(code, MOD)]
    new_crc = zlib.crc32(boot)
    struct.pack_into('<I', init, cfg_at + 8, new_crc)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffboot.bin').write_bytes(boot)
    (out / 'ffinit.bin').write_bytes(init)
    info = {'base_sha256': {'ffboot.bin': hashlib.sha256(stock).hexdigest(),
                            'ffinit.bin': hashlib.sha256((src / 'ffinit.bin').read_bytes()).hexdigest()},
            'layout': {k: hex(v) for k, v in layout.items()}, 'symbols': {k: hex(v) for k, v in syms.items()},
            'icon_ids': {f'{f} {k}': hex(icon_id(f, k)) for f, k in ICON_ORDER}, 'msg_ids': {k: hex(v) for k, v in MSG.items()},
            'k1': {'RA': hex(K1_RA), 'NN': hex(K1_NN), 'PROVIA': hex(K1_PROVIA), 'CN': hex(K1_CN)},
            'rows': {'RA': ROW_RA, 'NN': ROW_NN, 'PROVIA': ROW_PROVIA, 'CN': ROW_CN},
            'lang': {'sets': SET_ORDER, 'set_of_index': chosen_sets, 'texts': LANG_SETS,
                     'tail': hex(TAIL), 'tail_data': hex(TAIL_DATA), 'tail_sig': hex(TAIL_SIG), 'sig': hex(SIG),
                     'reloc': hex(TAIL_RELOC), 'reloc_len': RELOC_LEN, 'moved_lo': hex(MOVED_LO),
                     'moved': {str(k): hex(v) for k, v in MOVED.items()}},
            'sets': {k: [hex(x) for x in v] for k, v in sets.items()},
            'patches': img.log, 'code': listing,
            'ffboot_sha256': hashlib.sha256(boot).hexdigest(), 'ffinit_sha256': hashlib.sha256(init).hexdigest(),
            'crc32': hex(new_crc), 'vbase': hex(VBASE), 'vtable_len': vt_n, 'icon_limit': hex(ICON_LIMIT),
            'band_drawers': {n: {'site': hex(v[0]), 'row_local': hex(v[1]), 'k1_local': hex(v[2]), 'provia_c2_part': hex(PARTS + 84 * (v[3] + 2))} for n, v in BG_FUNCS.items()},
            'lv_drawers': {n: {'site': hex(v[0]), 'row_regs': [v[1], v[2]], 'k1_local': hex(v[3]), 'helper_local': hex(v[4]),
                               'provia_parts': [hex(q) for q in v[5]]} for n, v in LV_FUNCS.items()},
            'raw': {'setp': hex(RAW_SETP), 'list': hex(RAW_LIST), 'setter': hex(RAW_SETTER), 'getter': hex(RAW_GETTER),
                    'menu_start': hex(RAW_MENU_START), 'params': hex(RAWP), 'state': hex(L['raw_state']),
                    'ends': {n: hex(v[0]) for n, v in RAW_ENDS.items()},
                    'rows': {'RA': RAW_ROW_RA, 'NN': RAW_ROW_NN},
                    'label': {'width': raw_label_w, 'flag': raw_label_flag, 'flag_reader': hex(TXT_FLAGS)},
                    'list_icons': {f: hex(icon_id(f, 'l36')) for f in ('RA', 'NN')}},
            'persist': {'bank0': hex(BANK0), 'bank_size': hex(BANK_SIZE), 'offset': hex(MARK_OFF), 'sig': hex(MARK_SIG),
                        'free': [hex(x) for x in MARK_FREE]}}
    (out / 'build-log.json').write_text(json.dumps(info, indent=1, ensure_ascii=False), encoding='utf-8')
    print(f'code {len(code)} bytes at {MOD:#x}; data {DATA:#x}..{p:#x}; icons {ICON_DATA:#x}..{q:#x}')
    print('symbols', {k: hex(v) for k, v in syms.items()})
    print('ffboot', hashlib.sha256(boot).hexdigest(), '\nffinit', hashlib.sha256(init).hexdigest(), 'crc', hex(new_crc))


if __name__ == '__main__':
    try:
        main()
    except BuildError as e:
        print('refused:', e)
        sys.exit(1)
