#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""A fabricated QR of the made-up link https://phishing-ejemplo.test/ (version 3, error correction M), written as a PNG
from its 29 rows of modules in hex. Standard library only.

Usage: qr_image.py <file.png>
"""
import struct
import sys
import zlib

LINK = "https://phishing-ejemplo.test/"
SIZE, QUIET, SCALE = 29, 4, 24
ROWS = [int(r, 16) for r in """
    1fd9ef7f 10519d41 1745125d 175e695d 174d525d 1040bf41 1fd5557f 00183c00 16eaa84b 1f0eeff1
    01739456 0d241341 14f7682c 12835e47 13f4b627 1c205602 03ec77ba 0601512e 1451f154 0493cc74
    0b68dffc 0019311f 1fdb635a 105fe518 174e09f5 17598fba 175f8525 1047d51a 1fd221ea
""".split()]


def _line(y):
    row = ROWS[y - QUIET] if QUIET <= y < QUIET + SIZE else 0
    return b"\0" + b"".join(
        (b"\0" if QUIET <= x < QUIET + SIZE and row >> (SIZE - 1 - (x - QUIET)) & 1 else bytes([255])) * SCALE
        for x in range(SIZE + 2 * QUIET))


def _chunk(kind, data):
    return struct.pack("!I", len(data)) + kind + data + struct.pack("!I", zlib.crc32(kind + data))


def png():
    side = (SIZE + 2 * QUIET) * SCALE
    return (bytes.fromhex("89504e470d0a1a0a") + _chunk(b"IHDR", struct.pack("!IIBBBBB", side, side, 8, 0, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(b"".join(_line(y) * SCALE for y in range(SIZE + 2 * QUIET))))
            + _chunk(b"IEND", b""))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: qr_image.py <file.png>")
    with open(sys.argv[1], "wb") as out:
        out.write(png())
