"""Unpack the packed objects of a Fujifilm X-Processor 4 firmware file into <out dir>/obj_<flash offset>.bin,
and write the de-inverted whole file as <out dir>/flash.bin.

decode_packed() follows xt3-cfw's tools/xt3_build.py (MIT): method 4, literal runs and back references
in 16 KiB input blocks, bytes stored inverted. Usage: py -I unpack.py <DAT> <new out dir>
"""
import struct
import sys
from pathlib import Path

INV = bytes(255 - i for i in range(256))
HDR = 0x274


def decode_packed(buf):
    dlen, clen, count, block, method = struct.unpack_from('<5I', buf)
    assert method == 4 and block == 0x4000 and count == (clen + block - 1) // block, 'packed object header'
    out, c = bytearray(), 20
    while c < clen:
        t = buf[c]; c += 1
        if t < 128:
            assert t and c + t <= clen, 'literal'
            out += buf[c:c + t]; c += t
        else:
            w = (t & 127) << 8 | buf[c]; c += 1
            n, d = w & 15, w >> 4
            assert n and 0 < d <= len(out), 'reference'
            if d >= n:
                out += out[-d:len(out) - d + n]
            else:
                for _ in range(n):
                    out.append(out[-d])
    assert len(out) == dlen, f'size {len(out)} != {dlen}'
    return bytes(out)


def main():
    dat, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=False)
    flash = dat.read_bytes().translate(INV)
    (out / 'flash.bin').write_bytes(flash)
    for f in range(0, len(flash) - HDR - 20, 0x1000):
        dlen, clen, count, block, method = struct.unpack_from('<5I', flash, HDR + f)
        if method == 4 and block == 0x4000 and 20 <= clen and count == (clen + block - 1) // block and dlen >= clen // 2:
            obj = decode_packed(flash[HDR + f:HDR + f + clen])
            (out / f'obj_{f:07x}.bin').write_bytes(obj)
            print(f'obj_{f:07x}.bin  {len(obj)} bytes')


if __name__ == '__main__':
    main()
