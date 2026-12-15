#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the Python reference launcher.

Run from the project root:  python -m unittest discover -s . -p "test_*.py" -v
"""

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


ql = load_module("silverpalace_quick_launch",
                 os.path.join("python", "silverpalace_quick_launch.py"))


class ConfigTests(unittest.TestCase):
    def test_parse_exact_keys(self):
        text = "games=bad\n game = \"C:\\Game\\Shipping.exe\" \n" \
               "device_udid=0123456789abcdef0123456789abcdef\n"
        values = ql.parse_config_text(text)
        self.assertEqual(values["game"], "C:\\Game\\Shipping.exe")
        self.assertEqual(values["device_udid"], "0123456789abcdef0123456789abcdef")
        self.assertNotIn("games", values)

    def test_protocol_constants_match_c_source(self):
        with open(os.path.join(ROOT, "src", "dlauncher.c"), "r", encoding="utf-8") as f:
            c_src = f.read()
        self.assertIn(ql.KEY_B64, c_src)
        self.assertIn(ql.IV_B64, c_src)
        self.assertIn(ql.TICKET_TAIL, c_src)
        self.assertIn("#define MAX_JSON       1535", c_src)

    def test_config_roundtrip_and_utf16_read(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "SilverPalaceQuickLaunch.ini")
            orig = ql.config_path
            ql.config_path = lambda: path
            try:
                game = "D:\\Games\\白银之城\\SilverPalaceClient-Win64-Shipping.exe"
                ql.config_save(game, "a" * 32)
                data = ql.config_load()
                self.assertEqual(data["game"], game)
                self.assertEqual(data["device_udid"], "a" * 32)
                with open(path, "w", encoding="utf-16") as f:
                    f.write("game=D:\\x\\SilverPalaceClient-Win64-Shipping.exe\r\n")
                data = ql.config_load()
                self.assertEqual(data["game"], "D:\\x\\SilverPalaceClient-Win64-Shipping.exe")
            finally:
                ql.config_path = orig


class PathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.win64 = os.path.join(self.root, "SilverPalace", "Binaries", "Win64")
        os.makedirs(self.win64)
        self.ship = os.path.join(self.win64, ql.SHIP_NAME)
        with open(self.ship, "wb") as f:
            f.write(b"MZ")
        self.shell = os.path.join(self.root, ql.SHELL_NAME)
        with open(self.shell, "wb") as f:
            f.write(b"MZ")

    def tearDown(self):
        self.tmp.cleanup()

    def test_accepts_canonical_forms(self):
        for raw in (self.ship, self.root, self.win64, self.shell,
                    '"%s"' % self.root):
            self.assertEqual(ql.resolve_shipping_exe(raw), os.path.abspath(self.ship))

    def test_rejects_unrelated_shipping_exe(self):
        other = os.path.join(self.win64, "Other-Shipping.exe")
        with open(other, "wb") as f:
            f.write(b"MZ")
        with self.assertRaises(SystemExit):
            ql.resolve_shipping_exe(other)

    def test_derive_game_dir(self):
        self.assertEqual(ql.derive_game_dir(self.ship), os.path.abspath(self.root))

    def test_forward_slash_path(self):
        if os.sep != "\\":
            self.skipTest("Windows path semantics")
        raw = self.root.replace("\\", "/")
        self.assertEqual(ql.resolve_shipping_exe(raw), os.path.abspath(self.ship))


class PayloadTests(unittest.TestCase):
    def test_json_size_limit_rejects_before_encrypt(self):
        # build_payload checks the JSON size before calling encrypt(), so this
        # works without pycryptodome installed.
        huge = "x" * (ql.MAX_JSON + 1)
        with self.assertRaises(SystemExit):
            ql.build_payload(huge, "a|b|c|d|" + ql.TICKET_TAIL, "1" * 32, "2" * 32)

    def test_max_json_fits_section(self):
        import base64
        padded = ((ql.MAX_JSON // 16) + 1) * 16
        self.assertLessEqual(len(base64.b64encode(b"x" * padded)), ql.SECTION_SIZE)
        padded_too_big = ((ql.MAX_JSON // 16) + 2) * 16
        self.assertGreater(len(base64.b64encode(b"x" * padded_too_big)), ql.SECTION_SIZE)

    def test_encrypt_roundtrip(self):
        try:
            from Crypto.Cipher import AES
            from Crypto.Util.Padding import unpad
        except ImportError:
            self.skipTest("pycryptodome not installed")
        raw = b'{"hello":"world"}'
        enc = ql.encrypt(raw)
        dec = unpad(AES.new(ql.KEY, AES.MODE_CBC, ql.IV).decrypt(ql.base64.b64decode(enc)), 16)
        self.assertEqual(dec, raw)


if __name__ == "__main__":
    unittest.main()
