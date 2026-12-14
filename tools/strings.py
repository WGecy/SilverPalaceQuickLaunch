#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dump ASCII + UTF-16LE strings from a binary with file offsets.

Used to grep the launcher / game executables for the handshake strings.

Usage: python strings.py <binary> <out.txt> [minlen]
"""

import re
import sys


def strings(path, minlen=6):
    data = open(path, "rb").read()
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        out.append((m.start(), m.group().decode("ascii")))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data):
        out.append((m.start(), m.group().decode("utf-16-le")))
    out.sort()
    return out


if __name__ == "__main__":
    src = sys.argv[1]
    dst = sys.argv[2]
    minlen = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    hits = strings(src, minlen)
    with open(dst, "w", encoding="utf-8", errors="replace") as f:
        for off, text in hits:
            f.write("%08x\t%s\n" % (off, text))
    print("%d strings -> %s" % (len(hits), dst))
