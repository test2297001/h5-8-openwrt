#!/usr/bin/env python3
"""Wrap an OpenWrt uImage into the ZTE zxic_boot "GP header" container that the
ZXHN H5-8 bootloader scans for in the kernel0/kernel1 slots.

Layout produced:
    [0x1e0 bytes GP header][uImage][0xFF padding to 2048]

GP header fields (verified byte-for-byte against the vendor kernel0 on the
real board on 2026-12-10):

    0x000  magic 99 99 99 99 44 44 44 44 55 55 55 55 aa aa aa aa
    0x020  "V32.AA1.01"                     (board-loader version string)
    0x054  mtd_length  = align2048(0x1e0 + uImage_size)
    0x058  uImage size = len(uImage)
    0x05c  uImage offset = 0x1e0
    0x060  CRC32(uImage)
    0x110  CRC32(header[0x14:0x110])        computed LAST
    0x1e0  uImage magic 27 05 19 56

Usage:
    python wrap_gp_header.py <input.uImage> <output.bin>
        [--template gp_header_template.bin]

The 0x1e0-byte vendor template is embedded (base64) so the wrapper works on a
CI runner without the 32 MiB kernel0 dump; pass --template to override.
"""
import argparse
import base64
import os
import struct
import sys
import zlib

TEMPLATE_B64 = """
mZmZmURERERVVVVVqqqqqgAAAAAAAAAAAAAAAAAAAAAAAAAAVjMyLkFBMS4wMQAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAUECOAWM+jgHgAQAASWfcqAAAAABQQI4BAAAAAAAA
IAAAAAACAAAgAgAAAAAAACACAAAAAgAAIAQAAAAAWlhJQyAxR1BPTiBVTkkgVjMyLkFBMS4wMQAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAC7sD+5MjAyNDEwMjkx
NzM5MDEAAAAAAAD//////////wAAABD//wEAVjEuMAAAAAAAAAAAAAAAADFHUE9OAAAAAAAAAAAA
AAAVViRWWlgwMQMwAAAA4AACWkRGVzI0MTAyOWUxMjVkYv//////////////////////////////
////////////////////////////////////////////////////////////////////////////
////////////////////////////////
"""

F_MTD_LEN = 0x54
F_UIMAGE_SIZE = 0x58
F_UIMAGE_OFF = 0x5C
F_CRC_UIMAGE = 0x60
F_HDR_CRC = 0x110
HDR_SIZE = 0x1E0
ALIGN = 2048


def load_template(path):
    if path:
        with open(path, "rb") as f:
            t = f.read()
        if len(t) < HDR_SIZE:
            raise SystemExit("template %s shorter than 0x1e0" % path)
        return bytearray(t[:HDR_SIZE])
    t = base64.b64decode("".join(TEMPLATE_B64.split()))
    if len(t) != HDR_SIZE:
        raise SystemExit("embedded template corrupt (%d bytes)" % len(t))
    return bytearray(t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("uimage")
    ap.add_argument("output")
    ap.add_argument("--template", default=None)
    args = ap.parse_args()

    with open(args.uimage, "rb") as f:
        uimg = f.read()
    if len(uimg) < 64 or uimg[:4] != b"\x27\x05\x19\x56":
        raise SystemExit("%s is not a Legacy uImage (magic %s)"
                         % (args.uimage, uimg[:4].hex()))

    hdr = load_template(args.template)
    total = HDR_SIZE + len(uimg)
    aligned = (total + ALIGN - 1) // ALIGN * ALIGN

    struct.pack_into("<I", hdr, F_MTD_LEN, aligned)
    struct.pack_into("<I", hdr, F_UIMAGE_SIZE, len(uimg))
    struct.pack_into("<I", hdr, F_UIMAGE_OFF, HDR_SIZE)
    struct.pack_into("<I", hdr, F_CRC_UIMAGE, zlib.crc32(uimg) & 0xFFFFFFFF)
    # 0x110 covers 0x14..0x110, so it must be computed after the fields above
    struct.pack_into("<I", hdr, F_HDR_CRC, zlib.crc32(bytes(hdr[0x14:0x110])) & 0xFFFFFFFF)

    out = bytes(hdr) + uimg
    out += b"\xff" * (aligned - len(out))
    with open(args.output, "wb") as f:
        f.write(out)

    print("uImage      : %s (%d bytes)" % (args.uimage, len(uimg)))
    print("output      : %s (%d bytes, 0x%x)" % (args.output, len(out), len(out)))
    print("0x54 mtd_len: 0x%x" % aligned)
    print("0x58 uimg   : 0x%x" % len(uimg))
    print("0x5c offset : 0x%x" % HDR_SIZE)
    print("0x60 crc    : 0x%08x (CRC32 of uImage)" % (struct.unpack_from("<I", out, F_CRC_UIMAGE)[0]))
    print("0x110 hdrcrc: 0x%08x (CRC32 of header[0x14:0x110])" % (struct.unpack_from("<I", out, F_HDR_CRC)[0]))
    print("0x1e0 magic : %s" % out[HDR_SIZE:HDR_SIZE + 4].hex())


if __name__ == "__main__":
    main()
