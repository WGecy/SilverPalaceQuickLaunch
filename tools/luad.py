#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Disassembler for the customised Lua 5.4 bytecode used by Silver Palace.

The game ships precompiled scripts in SilverPalace/Content/ScriptBytecode/PC/*.luac.
They are Lua 5.4 bytecode with a modified string encoding (no trailing NUL) and a
re-ordered opcode table, which is why stock luac -l refuses to load them.

This is the tool that recovered LuaBoot/LuaApp.lua -> DetectWindowsLauncher(),
the function responsible for the "instant crash" when the game is started
without the official launcher.

Usage: python luad.py <file.luac> [> out.txt]
"""

import json
import struct
import sys

OPS = (
    "MOVE LOADI LOADF LOADK LOADKX LOADFALSE LFALSESKIP LOADTRUE LOADNIL GETUPVAL "
    "SETUPVAL GETTABUP GETTABLE GETI GETFIELD SETTABUP SETTABLE SETI SETFIELD NEWTABLE "
    "SELF ADDI ADDK SUBK MULK MODK POWK DIVK IDIVK BANDK BORK BXORK SHRI SHLI ADD SUB "
    "MUL MOD POW DIV IDIV BAND BOR BXOR SHL SHR MMBIN MMBINI MMBINK UNM BNOT NOT LEN "
    "CONCAT CLOSE TBC JMP EQ LT LE EQK EQI LTI LEI GTI GEI TEST TESTSET CALL TAILCALL "
    "RETURN RETURN0 RETURN1 FORLOOP FORPREP TFORPREP TFORCALL TFORLOOP SETLIST CLOSURE "
    "VARARG VARARGPREP EXTRAARG"
).split()

MAX_PROTO_DEPTH = 200


class LuaFormatError(Exception):
    """Raised when a .luac file is malformed or truncated."""


class Reader:
    def __init__(self, buf, off=0):
        self.b = buf
        self.o = off

    def need(self, n):
        if n < 0 or self.o + n > len(self.b):
            raise LuaFormatError("truncated file at offset %d (need %d bytes)" % (self.o, n))

    def u8(self):
        self.need(1)
        v = self.b[self.o]
        self.o += 1
        return v

    def u32(self):
        self.need(4)
        v = struct.unpack_from("<I", self.b, self.o)[0]
        self.o += 4
        return v

    def uns(self):
        x = 0
        for _ in range(5):
            byte = self.u8()
            x = (x << 7) | (byte & 0x7F)
            if byte & 0x80:
                return x
        raise LuaFormatError("integer too large at offset %d" % self.o)

    def i64(self):
        self.need(8)
        v = struct.unpack_from("<q", self.b, self.o)[0]
        self.o += 8
        return v

    def dbl(self):
        self.need(8)
        v = struct.unpack_from("<d", self.b, self.o)[0]
        self.o += 8
        return v

    def string(self):
        n = self.uns()
        if n == 0:
            return None
        self.need(n - 1)
        v = self.b[self.o:self.o + n - 1]
        self.o += n - 1          # this build omits the trailing NUL
        return v.decode("utf-8", "replace")


def load_function(r, name, depth=0):
    if depth > MAX_PROTO_DEPTH:
        raise LuaFormatError("prototype nesting too deep")
    f = {"name": name}
    f["source"] = r.string()
    f["ld"] = r.uns()
    f["lld"] = r.uns()
    f["np"] = r.u8()
    f["va"] = r.u8()
    f["ms"] = r.u8()

    n = r.uns()
    f["code"] = [r.u32() for _ in range(n)]

    consts = []
    for _ in range(r.uns()):
        t = r.u8()
        if t == 0:
            consts.append(("nil", None))
        elif t == 1:
            consts.append(("bool", False))
        elif t == 17:
            consts.append(("bool", True))
        elif t == 3:
            consts.append(("int", r.uns()))
        elif t == 19:
            consts.append(("flt", r.dbl()))
        elif t in (4, 20):
            consts.append(("str", r.string()))
        else:
            raise LuaFormatError("unknown constant type %d at %d" % (t, r.o))
    f["K"] = consts

    f["ups"] = [(r.u8(), r.u8(), r.u8()) for _ in range(r.uns())]
    f["protos"] = [load_function(r, "%s.p%d" % (name, i), depth + 1)
                   for i in range(r.uns())]

    for _ in range(r.uns()):
        r.u8()
    for _ in range(r.uns()):
        r.uns()
        r.uns()
    for _ in range(r.uns()):
        r.string()
        r.uns()
        r.uns()
    f["upnames"] = [r.string() for _ in range(r.uns())]
    return f


def load(path):
    with open(path, "rb") as fh:
        b = fh.read()
    if b[:4] != b"\x1bLua":
        raise LuaFormatError("not a Lua bytecode file: %s" % path)
    r = Reader(b, 4)
    version = r.u8()
    fmt = r.u8()
    if version != 0x54:
        raise LuaFormatError("unsupported bytecode version 0x%02x (expected 0x54)" % version)
    if fmt != 0:
        raise LuaFormatError("unsupported bytecode format %d" % fmt)
    r.o += 6        # LUAC_DATA
    r.need(0)
    if r.u8() != 4:
        raise LuaFormatError("unsupported instruction size")
    if r.u8() != 8:
        raise LuaFormatError("unsupported lua_Integer size")
    if r.u8() != 8:
        raise LuaFormatError("unsupported lua_Number size")
    r.i64()         # LUAC_INT
    r.dbl()         # LUAC_NUM
    r.u8()          # number of upvalues of main
    return load_function(r, "main")


def decode(i):
    op = i & 0x7F
    A = (i >> 7) & 0xFF
    k = (i >> 15) & 1
    B = (i >> 16) & 0xFF
    C = (i >> 24) & 0xFF
    Bx = (i >> 15) & 0x1FFFF
    sBx = Bx - 65535
    Ax = (i >> 7) & 0x1FFFFFF
    sJ = Ax - 16777215
    return op, A, k, B, C, Bx, sBx, Ax, sJ


def const(f, i):
    if 0 <= i < len(f["K"]):
        t, v = f["K"][i]
        if t == "str":
            return json.dumps(v, ensure_ascii=False)
        return str(v)
    return "<K%d>" % i


def disassemble(f, out, depth=0):
    pad = "  " * depth
    out.append("%s==== %s  params=%d vararg=%d maxstk=%d lines=%d-%d"
               % (pad, f["name"], f["np"], f["va"], f["ms"], f["ld"], f["lld"]))
    if f["upnames"]:
        out.append("%s     upvals: %s" % (pad, ", ".join(str(x) for x in f["upnames"])))

    for pc, ins in enumerate(f["code"]):
        op, A, k, B, C, Bx, sBx, Ax, sJ = decode(ins)
        name = OPS[op] if op < len(OPS) else "OP%d" % op
        extra = ""
        if name == "LOADK":
            extra = const(f, Bx)
        elif name == "LOADI":
            extra = "int %d" % sBx
        elif name == "LOADF":
            extra = "flt %d" % sBx
        elif name == "GETTABUP":
            extra = "%s[%s]" % (const(f, B), const(f, C))
        elif name == "SETTABUP":
            extra = "%s[%s]" % (const(f, B), const(f, C))
        elif name in ("GETFIELD", "SETFIELD"):
            extra = const(f, C)
        elif name == "GETTABLE":
            extra = "R%d[%s]" % (B, const(f, C) if k else "R%d" % C)
        elif name == "SETTABLE":
            extra = "R%d[%s]" % (A, const(f, C) if k else "R%d" % C)
        elif name == "SELF":
            extra = "%s:%s" % (const(f, B), const(f, C))
        elif name in ("GETUPVAL", "SETUPVAL"):
            extra = "up%d" % B
        elif name == "JMP":
            extra = "-> %d" % (pc + 1 + sJ)
        elif name in ("EQ", "LT", "LE"):
            extra = "%s %s" % (("K" + str(B)) if k else "R" + str(B), "R" + str(C))
        elif name == "EQK":
            extra = "R%d %s" % (A, const(f, B))
        elif name == "EQI":
            extra = "R%d int %d" % (A, sBx)
        elif name == "CALL":
            extra = "nargs=%s nres=%s" % (B - 1 if B else "top", C - 1 if C else "top")
        elif name == "TAILCALL":
            extra = "nargs=%s" % (B - 1 if B else "top")
        elif name == "RETURN":
            extra = "base=%d n=%s" % (A, B - 1 if B else "top")
        elif name in ("ADDK", "SUBK", "MULK", "MODK", "POWK", "DIVK", "IDIVK",
                      "BANDK", "BORK", "BXORK", "SHRI", "SHLI"):
            extra = const(f, C)
        elif name in ("ADDI", "MMBINI"):
            extra = "int %d" % sBx
        elif name == "CLOSURE":
            extra = "proto#%d" % Bx
        elif name == "SETLIST":
            extra = "n=%d" % C
        elif name == "NEWTABLE":
            extra = "%d/%d" % (B, C)
        elif name == "CONCAT":
            extra = "n=%d" % (C - B + 1)
        elif name == "VARARG":
            extra = "nres=%s" % (C - 1 if C else "top")
        elif name in ("TEST", "TESTSET"):
            extra = "R%d k=%d" % (A, k)
        elif name == "TFORCALL":
            extra = "nres=%d" % (C - 1)

        out.append("%s  %3d  %-10s %-3s %s"
                   % (pad, pc, name, ("R%d" % A) if A else "", extra))

    for p in f["protos"]:
        disassemble(p, out, depth + 1)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    out = []
    try:
        disassemble(load(argv[1]), out)
    except (LuaFormatError, OSError) as exc:
        print("luad: %s" % exc, file=sys.stderr)
        return 1
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
