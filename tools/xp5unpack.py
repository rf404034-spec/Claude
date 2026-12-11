"""Unpack an X-Processor 5 update file using FujiMod's streams.toml section list.
Sections are stored inverted (xor 0xFF); 'method4' sections use the same packed format as XP4.
Each section is written to <out dir>/<name>.bin and checked against the SHA-256 in streams.toml.

Usage: py -I xp5unpack.py <DAT> <streams.toml> <new out dir>
"""
import hashlib
import struct
import sys
import tomllib
from pathlib import Path

INV = bytes(255 - i for i in range(256))


def decode_packed(buf):
    dlen, clen, count, block, method = struct.unpack_from('<5I', buf)
    assert method == 4 and block == 0x4000, f'header {dlen} {clen} {count} {block} {method}'
    out, c = bytearray(), 20
    while c < clen:
        t = buf[c]; c += 1
        if t < 128:
            out += buf[c:c + t]; c += t
        else:
            w = (t & 127) << 8 | buf[c]; c += 1
            n, d = w & 15, w >> 4
            if d >= n:
                out += out[-d:len(out) - d + n]
            else:
                for _ in range(n):
                    out.append(out[-d])
    assert len(out) == dlen, f'size {len(out)} != {dlen}'
    return bytes(out)


def main():
    dat = Path(sys.argv[1]).read_bytes()
    spec = tomllib.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
    out = Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=False)
    for s in spec['sections']:
        o = s['dat_offset']
        if s['encoding'] == 'raw':
            data = dat[o:o + s['size']].translate(INV)
        else:
            dlen, clen = struct.unpack_from('<2I', dat[o:o + 8].translate(INV))
            data = decode_packed(dat[o:o + clen].translate(INV))
        ok = hashlib.sha256(data).hexdigest() == s['sha256']
        (out / f"{s['name']}.bin").write_bytes(data)
        print(f"{s['name']:18} RAM 0x{s['address']:08x}  {len(data):>9} bytes  sha256 {'OK' if ok else 'MISMATCH'}")


if __name__ == '__main__':
    main()
