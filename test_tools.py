#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for tools/luad.py and tools/strings.py."""

import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))


def load_module(name, rel):
    path = os.path.join(ROOT, rel)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


luad = load_module("luad", os.path.join("tools", "luad.py"))
strings_mod = load_module("strings_tool", os.path.join("tools", "strings.py"))


class LuadTests(unittest.TestCase):
    def test_const_escapes_strings(self):
        f = {"K": [("str", 'a"b\nc')]}
        self.assertEqual(luad.const(f, 0), '"a\\"b\\nc"')

    def test_reader_rejects_truncated_input(self):
        r = luad.Reader(b"\x01\x02", 0)
        self.assertEqual(r.u8(), 1)
        with self.assertRaises(luad.LuaFormatError):
            r.u32()

    def test_uns_rejects_oversized_integer(self):
        r = luad.Reader(b"\x00\x00\x00\x00\x00\x00", 0)
        with self.assertRaises(luad.LuaFormatError):
            r.uns()

    def test_load_rejects_bad_magic(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.luac")
            with open(path, "wb") as f:
                f.write(b"not lua")
            with self.assertRaises(luad.LuaFormatError):
                luad.load(path)


class StringsTests(unittest.TestCase):
    def test_extracts_ascii_and_cjk_utf16(self):
        ascii_text = b"HelloWorld"
        cjk = "白银之城启动器"
        data = (b"\x00" * 4 + ascii_text + b"\x00\x00" +
                cjk.encode("utf-16-le") + b"\x00\x00")
        hits = strings_mod.extract_strings(data, minlen=4)
        texts = [t for _, t in hits]
        self.assertIn("HelloWorld", texts)
        self.assertIn(cjk, texts)

    def test_file_roundtrip_and_empty_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sample.bin")
            with open(path, "wb") as f:
                f.write(b"ABCDEF" + b"\x00\x00" + "测试字符串".encode("utf-16-le"))
            hits = strings_mod.strings(path, 4)
            self.assertTrue(any(t == "ABCDEF" for _, t in hits))
            self.assertTrue(any(t == "测试字符串" for _, t in hits))
            empty = os.path.join(d, "empty.bin")
            with open(empty, "wb"):
                pass
            self.assertEqual(strings_mod.strings(empty, 4), [])


if __name__ == "__main__":
    unittest.main()
