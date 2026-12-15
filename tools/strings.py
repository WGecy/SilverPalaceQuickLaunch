#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dump printable ASCII and UTF-16LE strings from a binary with file offsets.

The UTF-16LE pass covers ASCII, general punctuation, CJK symbols/kana,
CJK ideographs and fullwidth forms, so Chinese UI text is included.

Usage: python strings.py <binary> <out.txt> [minlen]
"""

import mmap
import re
import sys


def extract_strings(data, minlen=6):
    """Return sorted (offset, text) pairs from an in-memory byte buffer."""
    if minlen < 1:
        raise ValueError("minlen must be >= 1")
    out = []
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % minlen)
    for m in ascii_re.finditer(data):
        out.append((m.start(), m.group().decode("ascii")))
    wide_re = re.compile(
        rb"(?:[\x20-\x7e]\x00|[\x00-\xff][\x20\x30\x4e-\x9f\xff]){%d,}" % minlen)
    for m in wide_re.finditer(data):
        out.append((m.start(), m.group().decode("utf-16-le", errors="replace")))
    out.sort()
    return out


def strings(path, minlen=6):
    with open(path, "rb") as fh:
        try:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return extract_strings(data, minlen)
        except ValueError:      # empty file
            return []


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    src = argv[1]
    dst = argv[2]
    minlen = int(argv[3]) if len(argv) > 3 else 6
    if minlen < 1:
        raise SystemExit("minlen must be >= 1")
    hits = strings(src, minlen)
    with open(dst, "w", encoding="utf-8", errors="replace") as f:
        for off, text in hits:
            f.write("%08x\t%s\n" % (off, text))
    print("%d strings -> %s" % (len(hits), dst))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
