#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Silver Palace direct launcher -- reference implementation.

Reproduces the handshake the official SilverPalaceLauncherCN performs so that
the game's LuaBoot/LuaApp.lua -> DetectWindowsLauncher() check passes and the
game does not call UWindowsLauncherExt:ExitGame().

See ../README.md for the full analysis.

Requires: pip install pycryptodome
Usage:    python silverpalace_quick_launch.py ["<game dir>"]
"""

import base64
import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys
import time
import uuid
from ctypes import wintypes

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad
except ImportError:
    sys.exit("missing dependency: pip install pycryptodome")

# ---------------------------------------------------------------- constants

SECTION_SIZE = 0x800

KEY_B64 = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo"
IV_B64 = "MWFPUkZnNXRDMkFUNU1CTQ=="

# The final token check in the game compares the fifth '|' separated field
# against this literal string.
TICKET_TAIL = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo"

KEY = base64.b64decode(KEY_B64)   # 24 bytes
IV = base64.b64decode(IV_B64)     # 16 bytes

DEFAULT_GAME_DIR = r"D:\Games\SilverPalaceGames\Silver Palace"

# ---------------------------------------------------------------- win32 glue

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileMappingW.restype = wintypes.HANDLE
k32.CreateFileMappingW.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
    wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR,
]
k32.MapViewOfFile.restype = ctypes.c_void_p
k32.MapViewOfFile.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
    wintypes.DWORD, ctypes.c_size_t,
]

PAGE_READWRITE = 0x04
FILE_MAP_ALL_ACCESS = 0x000F001F
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1)


def encrypt(data: bytes) -> bytes:
    """AES-CBC + PKCS7, then base64."""
    return base64.b64encode(AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(data, 16)))


# ---------------------------------------------------------------- main logic

def build_payload(game_dir: str, ticket: str, click_id: str, device_udid: str) -> bytes:
    obj = {
        "InstallDir": game_dir,
        "Ticket": ticket,
        "env": "official_cn_release",
        "account": "",
        "SubPlatform": "windows_release",
        "TrackId": "",
        "DeviceUDID": device_udid,
        "IpcPipeName": "",
        "ClickId": click_id,
        "heEpicEnv": "",
    }
    js = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(js) + 16 > SECTION_SIZE:
        raise SystemExit("JSON payload too large: %d bytes" % len(js))
    return encrypt(js)


def main(argv):
    game_dir = argv[1] if len(argv) > 1 else os.environ.get("SILVERPALACE_DIR", DEFAULT_GAME_DIR)
    game_dir = game_dir.rstrip("\\")

    win64 = os.path.join(game_dir, "SilverPalace", "Binaries", "Win64")
    ship = os.path.join(win64, "SilverPalaceClient-Win64-Shipping.exe")
    if not os.path.isfile(ship):
        raise SystemExit("game executable not found:\n  %s" % ship)

    # Five fields, last one must be TICKET_TAIL.
    ticket = "|".join([
        str(int(time.time())),
        uuid.uuid4().hex,
        uuid.uuid4().hex,
        uuid.uuid4().hex,
        TICKET_TAIL,
    ])
    click_id = uuid.uuid4().hex
    device_udid = uuid.uuid4().hex          # any stable-looking value works
    section_name = "SilverPalace_" + uuid.uuid4().hex

    payload = build_payload(game_dir, ticket, click_id, device_udid)

    hmap = k32.CreateFileMappingW(
        INVALID_HANDLE_VALUE, None, PAGE_READWRITE, 0, SECTION_SIZE, section_name)
    if not hmap:
        raise SystemExit("CreateFileMapping failed: %d" % ctypes.get_last_error())

    view = k32.MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, SECTION_SIZE)
    if not view:
        raise SystemExit("MapViewOfFile failed: %d" % ctypes.get_last_error())

    ctypes.memset(view, 0, SECTION_SIZE)
    ctypes.memmove(view, payload, len(payload))

    # -Key carries the encrypted section name.
    key_arg = encrypt(section_name.encode()).decode()

    print("section :", section_name)
    print("payload :", len(payload), "bytes (base64)")
    print("exe     :", ship)

    proc = subprocess.Popen(
        [ship, "SilverPalace", "-Key=" + key_arg],
        cwd=win64,
    )
    print("started : pid", proc.pid)

    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.kill()
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv) or 0)
