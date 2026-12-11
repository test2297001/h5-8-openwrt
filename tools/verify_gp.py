#!/usr/bin/env python3
"""Verify a zxic_boot GP-wrapped image (the format written to kernel1).

Checks every field that the H5-8 bootloader inspects, and both CRCs:
    0x54 mtd_length, 0x58 uImage size, 0x5c uImage offset,
    0x60 CRC32(uImage), 0x110 CRC32(header[0x14:0x110])

Exits non-zero (AssertionError) when anything is off, so CI fails loudly
instead of shipping a non-bootable image.

Usage: python verify_gp.py <image.bin> [--md5]
"""
import hashlib
import struct
import sys
import zlib

MAGIC = bytes.fromhex("999999994444444455555555aaaaaaaa")
UIMAGE_MAGIC = b"\x27\x05\x19\x56"


def verify(path):
    d = open(path, "rb").read()
    assert d[:16] == MAGIC, "GP magic mismatch: %s" % d[:16].hex()

    mtd_len, usize, off = struct.unpack_from("<III", d, 0x54)
    crc_u = struct.unpack_from("<I", d, 0x60)[0]
    hdrcrc = struct.unpack_from("<I", d, 0x110)[0]

    assert off == 0x1E0, "uImage offset must be 0x1e0, got 0x%x" % off
    assert 0 < usize <= len(d) - off, "uImage size 0x%x does not fit file" % usize
    assert d[off:off + 4] == UIMAGE_MAGIC, \
        "no uImage magic at 0x1e0: %s" % d[off:off + 4].hex()

    uimg = d[off:off + usize]
    assert crc_u == zlib.crc32(uimg) & 0xFFFFFFFF, \
        "0x60 mismatch: stored 0x%08x, computed 0x%08x" % (crc_u, zlib.crc32(uimg) & 0xFFFFFFFF)
    assert hdrcrc == zlib.crc32(d[0x14:0x110]) & 0xFFFFFFFF, \
        "0x110 mismatch: stored 0x%08x, computed 0x%08x" % (hdrcrc, zlib.crc32(d[0x14:0x110]) & 0xFFFFFFFF)
    assert mtd_len >= 0x1E0 + usize, "0x54 (0x%x) smaller than header+uImage" % mtd_len
    assert mtd_len % 2048 == 0, "0x54 (0x%x) not 2048-aligned" % mtd_len

    print("file        : %s (%d bytes, 0x%x)" % (path, len(d), len(d)))
    print("md5         : %s" % hashlib.md5(d).hexdigest())
    print("sha256      : %s" % hashlib.sha256(d).hexdigest())
    print("0x54 mtd_len: 0x%x" % mtd_len)
    print("0x58 uImage : 0x%x" % usize)
    print("0x5c offset : 0x%x" % off)
    print("0x60 crc    : 0x%08x  (CRC32 of uImage)      OK" % crc_u)
    print("0x110 hdrcrc: 0x%08x  (CRC32 of hdr[0x14:0x110])  OK" % hdrcrc)
    print("0x1e0 magic : %s  OK" % d[off:off + 4].hex())
    print("RESULT: GP image is valid for zxic_boot")


if __name__ == "__main__":
    verify(sys.argv[1])
