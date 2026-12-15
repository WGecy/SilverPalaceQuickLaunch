#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI integration tests for the prebuilt C launcher (skipped if missing)."""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(ROOT, "SilverPalaceQuickLaunch.exe")


@unittest.skipUnless(os.name == "nt" and os.path.isfile(EXE),
                     "prebuilt Windows exe not available")
class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.exe = os.path.join(self.dir, "SilverPalaceQuickLaunch.exe")
        shutil.copy2(EXE, self.exe)
        self.root = os.path.join(self.dir, "Silver Palace")
        self.win64 = os.path.join(self.root, "SilverPalace", "Binaries", "Win64")
        os.makedirs(self.win64)
        self.ship = os.path.join(self.win64, "SilverPalaceClient-Win64-Shipping.exe")
        with open(self.ship, "wb") as f:
            f.write(b"MZ")
        self.ini = os.path.join(self.dir, "SilverPalaceQuickLaunch.ini")

    def tearDown(self):
        self.tmp.cleanup()

    def run_exe(self, *args):
        return subprocess.run(
            [self.exe, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, timeout=15)

    def test_help_output_is_visible_when_piped(self):
        res = self.run_exe("-h")
        self.assertEqual(res.returncode, 0)
        out = res.stdout.decode("utf-8", errors="replace")
        self.assertIn("用法", out)

    def test_set_missing_argument_is_reported(self):
        res = self.run_exe("-set")
        self.assertEqual(res.returncode, 1)
        out = res.stdout.decode("utf-8", errors="replace")
        self.assertIn("缺少路径参数", out)

    def test_unknown_option_and_invalid_path_fail(self):
        res = self.run_exe("--bogus")
        self.assertEqual(res.returncode, 1)
        res = self.run_exe(os.path.join(self.dir, "missing", "SilverPalaceClient-Win64-Shipping.exe"))
        self.assertEqual(res.returncode, 1)

    def test_set_writes_config_and_persists_device_id(self):
        res = self.run_exe("-set", self.root)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with open(self.ini, "rb") as f:
            text = f.read().decode("utf-8-sig")
        self.assertIn("game=" + self.ship, text)
        device = [line for line in text.splitlines() if line.startswith("device_udid=")]
        self.assertEqual(len(device), 1)
        self.assertEqual(len(device[0].split("=", 1)[1]), 32)
        # A second run must keep the same device id.
        res = self.run_exe("-set", self.ship)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with open(self.ini, "rb") as f:
            text2 = f.read().decode("utf-8-sig")
        device2 = [line for line in text2.splitlines() if line.startswith("device_udid=")]
        self.assertEqual(device, device2)

    def test_c_with_path_is_rejected(self):
        res = self.run_exe("-c", self.root)
        self.assertEqual(res.returncode, 1)


if __name__ == "__main__":
    unittest.main()
