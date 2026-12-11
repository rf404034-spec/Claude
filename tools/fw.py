"""Static-analysis helpers for an XP4 RAM image (file offset = RAM address), ARM mode.

    from fw import FW
    f = FW('work/fm-recovery/ffboot.bin')
    f.dis(0x01272730, 20); f.callers(0x01272730); f.lit_refs(0x0173A9A0); f.ldr_users(lit_addr)

Indexes are built once per process with numpy (BL targets, literal-load sources, MOVW/MOVT values).
"""
import struct

import capstone
import numpy as np

MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
MD.detail = False


class FW:
    def __init__(self, path, lo=0, hi=None):
        self.b = open(path, 'rb').read()
        n = len(self.b) // 4
        self.w = np.frombuffer(self.b[:n * 4], dtype='<u4')
        self.lo, self.hi = lo, hi or n * 4
        self._bl = self._ldr = self._mov = None

    # --- raw reads
    def u8(self, a): return self.b[a]
    def u16(self, a): return struct.unpack_from('<H', self.b, a)[0]
    def s16(self, a): return struct.unpack_from('<h', self.b, a)[0]
    def u32(self, a): return struct.unpack_from('<I', self.b, a)[0]
    def words(self, a, n): return list(struct.unpack_from(f'<{n}I', self.b, a))

    def cstr(self, a, n=200):
        e = self.b.find(b'\0', a, a + n)
        return self.b[a:e if e >= 0 else a + n].decode('latin1')

    # --- disassembly
    def dis(self, a, n=30, show=True):
        out = []
        for ins in MD.disasm_lite(self.b[a:a + 4 * n], a):
            out.append(ins)
        if show:
            for addr, size, mn, op in out:
                extra = ''
                if mn.startswith('ldr') and '[pc, #' in op:
                    imm = int(op.split('#')[-1].rstrip(']'), 0)
                    la = addr + 8 + imm
                    v = self.u32(la)
                    extra = f'   ; [{la:08x}] = {v:08x}'
                print(f'{addr:08x}  {mn:8} {op}{extra}')
        return out

    # --- indexes
    def _range(self):
        i0, i1 = self.lo // 4, self.hi // 4
        return i0, self.w[i0:i1].astype(np.int64)

    def bl_index(self):
        if self._bl is None:
            i0, w = self._range()
            m = ((w & 0x0F000000) == 0x0B000000) & ((w >> 28) == 0xE)
            m |= (w & 0xFE000000) == 0xFA000000  # BLX imm
            idx = np.nonzero(m)[0]
            off = w[idx] & 0xFFFFFF
            off = np.where(off & 0x800000, off - (1 << 24), off)
            src = (idx + i0) * 4
            tgt = src + 8 + (off << 2)
            self._bl = (src, tgt)
        return self._bl

    def callers(self, target):
        src, tgt = self.bl_index()
        return [int(s) for s in src[tgt == target]]

    def ldr_index(self):
        """ARM LDR (literal): cond 0101 U001 1111 Rt imm12 -> (instruction address, literal address)."""
        if self._ldr is None:
            i0, w = self._range()
            m = (w & 0x0F7F0000) == 0x051F0000
            idx = np.nonzero(m)[0]
            imm = w[idx] & 0xFFF
            up = (w[idx] >> 23) & 1
            src = (idx + i0) * 4
            lit = src + 8 + np.where(up == 1, imm, -imm)
            self._ldr = (src, lit)
        return self._ldr

    def ldr_users(self, lit_addr):
        src, lit = self.ldr_index()
        return [int(s) for s in src[lit == lit_addr]]

    def lit_refs(self, value, lo=None, hi=None):
        """Word-aligned words equal to value (in [lo, hi))."""
        i0 = (lo if lo is not None else self.lo) // 4
        i1 = (hi if hi is not None else self.hi) // 4
        idx = np.nonzero(self.w[i0:i1] == value)[0]
        return [int(i + i0) * 4 for i in idx]

    def code_refs(self, value):
        """Instructions that load value: LDR literal users of every literal equal to value, plus MOVW/MOVT pairs."""
        out = []
        for la in self.lit_refs(value):
            out += self.ldr_users(la)
        out += self.movwt(value)
        return sorted(set(out))

    def mov_index(self):
        if self._mov is None:
            i0, w = self._range()
            movw = (w & 0x0FF00000) == 0x03000000
            movt = (w & 0x0FF00000) == 0x03400000
            imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
            rd = (w >> 12) & 0xF
            self._mov = (i0, movw, movt, imm, rd)
        return self._mov

    def movwt(self, value, window=8):
        i0, movw, movt, imm, rd = self.mov_index()
        lo_, hi_ = value & 0xFFFF, value >> 16
        cand = np.nonzero(movw & (imm == lo_))[0]
        out = []
        for c in cand:
            r = rd[c]
            for k in range(1, window):
                j = c + k
                if j >= len(movt):
                    break
                if movt[j] and rd[j] == r and imm[j] == hi_:
                    out.append(int(c + i0) * 4)
                    break
            # also MOVT before MOVW is unusual; ignore
        if hi_ == 0:
            out += [int(c + i0) * 4 for c in cand]
        return sorted(set(out))

    def movw_imm(self, value):
        """MOVW rX,#value (any register), e.g. small ids."""
        i0, movw, movt, imm, rd = self.mov_index()
        return [int(c + i0) * 4 for c in np.nonzero(movw & (imm == value))[0]]

    def func_start(self, a, limit=0x4000):
        """Walk back to the nearest push {..., lr} (stmdb sp!, {...lr})."""
        for x in range(a & ~3, max(a - limit, 0), -4):
            w = self.u32(x)
            if (w & 0xFFFF4000) == 0xE92D4000:
                return x
        return None

    def find(self, pat, lo=0, hi=None):
        out, i = [], lo
        hi = hi or len(self.b)
        while True:
            i = self.b.find(pat, i, hi)
            if i < 0:
                return out
            out.append(i)
            i += 1


def xe4():
    return FW('work/fm-recovery/ffboot.bin', 0x1021000, 0x16BD1D0)
