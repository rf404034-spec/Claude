"""Build an SD transport test for an XP4 FujiMod recovery card.

ffinit.bin: FujiMod's full ffinit with its config set for a new payload
            (config words 1-3: size, CRC32, workspace; FujiMod's xp4.rs ffinit()).
ffboot.bin: FujiMod's green-LED program (position independent: `add r0, pc, #0`
            then a GPIO table walk) at RAM 0, padded with zeros to SIZE bytes.

ffinit loads ffboot.bin to RAM 0, checks size and CRC32, then `bx 0`. A green
lamp therefore means the whole ffinit path (DDR setup, card mount, open,
read, CRC, RAM entry) worked for a SIZE-byte file. Any failure halts silently.

Usage: <venv python> -I build_transport_test.py <fujimod ffinit.bin> <green-led ffinit.bin> <size hex> <out dir>
"""
import struct
import sys
import zlib
from pathlib import Path

CONFIG = 0x4000 + 1920      # ffinit_config (sd-boot-v1-xp4-loader.generated.json)


def main():
    init = bytearray(Path(sys.argv[1]).read_bytes())
    led = Path(sys.argv[2]).read_bytes()
    size = int(sys.argv[3], 16)
    out = Path(sys.argv[4])
    old = struct.unpack_from('<9I', init, CONFIG)
    assert old[0] == 0 and old[3] == (old[1] + 0xFFFF) & ~0xFFFF, old
    assert led[:4] == bytes.fromhex('00008fe2'), led[:4].hex()   # add r0, pc, #0
    payload = led + bytes(size - len(led))
    crc = zlib.crc32(payload)
    workspace = (size + 0xFFFF) & ~0xFFFF
    struct.pack_into('<3I', init, CONFIG + 4, size, crc, workspace)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'ffinit.bin').write_bytes(init)
    (out / 'ffboot.bin').write_bytes(payload)
    print(f'{out.name}: ffboot {size} bytes (0x{size:x}), crc32 0x{crc:08x}, workspace 0x{workspace:08x}')


if __name__ == '__main__':
    main()
