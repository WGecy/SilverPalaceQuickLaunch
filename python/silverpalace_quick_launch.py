#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Silver Palace direct launcher -- reference implementation.

Reproduces the handshake the official SilverPalaceLauncherCN performs so that
the game's LuaBoot/LuaApp.lua -> DetectWindowsLauncher() check passes and the
game does not call UWindowsLauncherExt:ExitGame().

Shares SilverPalaceQuickLaunch.ini with the C launcher, so you can configure
once with either one.

See ../README.md and ../docs/ANALYSIS.md for the full analysis.

Requires: pip install pycryptodome
Usage:    python silverpalace_quick_launch.py ["<game dir or Shipping.exe>"]
"""

import base64
import ctypes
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

KEY = base64.b64decode(KEY_B64)   # 24 bytes -> AES-192
IV = base64.b64decode(IV_B64)     # 16 bytes

CONFIG_NAME = "SilverPalaceQuickLaunch.ini"
SHIP_REL = os.path.join("SilverPalace", "Binaries", "Win64",
                        "SilverPalaceClient-Win64-Shipping.exe")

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


# ---------------------------------------------------------------- config

def config_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), CONFIG_NAME)


def config_load():
    p = config_path()
    if not os.path.isfile(p):
        return None
    with open(p, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.lower().startswith("game"):
                _, _, value = line.partition("=")
                value = value.strip().strip('"')
                if value:
                    return value
    return None


def config_save(exe_path: str) -> None:
    text = (
        "# SilverPalaceQuickLaunch\r\n"
        "# 白银之城 / Silver Palace 免启动器直启配置文件\r\n"
        "#\r\n"
        "# game 指向 SilverPalaceClient-Win64-Shipping.exe 的完整路径。\r\n"
        "# 换机器/搬目录后直接改这一行即可；删除本文件则会重新询问。\r\n"
        "game=%s\r\n" % exe_path
    )
    with open(config_path(), "w", encoding="utf-8-sig", newline="") as f:
        f.write(text)


# ---------------------------------------------------------------- paths

def resolve_shipping_exe(raw: str) -> str:
    """Accept the Shipping exe, the game root, or the SilverPalaceClient.exe shell."""
    p = raw.strip().strip('"').rstrip("\\")
    if not p:
        raise SystemExit("路径为空。")

    if os.path.isdir(p):
        for cand in (os.path.join(p, SHIP_REL),
                     os.path.join(p, "SilverPalaceClient-Win64-Shipping.exe")):
            if os.path.isfile(cand):
                return os.path.abspath(cand)
        raise SystemExit("在这个目录下找不到 " + SHIP_REL)

    if os.path.isfile(p):
        low = p.lower()
        if low.endswith("-shipping.exe"):
            return os.path.abspath(p)
        if low.endswith("silverpalaceclient.exe"):
            cand = os.path.join(os.path.dirname(p), SHIP_REL)
            if os.path.isfile(cand):
                return os.path.abspath(cand)
            raise SystemExit("从 SilverPalaceClient.exe 推出的路径不存在：\n  " + cand)
        raise SystemExit("这个文件不是 SilverPalaceClient-Win64-Shipping.exe。")

    raise SystemExit("路径不存在。请检查是否复制完整（含盘符和 .exe）。")


def derive_game_dir(exe_path: str) -> str:
    """<root>\\SilverPalace\\Binaries\\Win64\\X.exe -> <root>"""
    d = exe_path
    for _ in range(4):
        d = os.path.dirname(d)
    return d if os.path.isdir(d) else os.path.dirname(exe_path)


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
    # --- figure out where the game lives ------------------------------
    if len(argv) > 1 and not argv[1].startswith("-"):
        ship = resolve_shipping_exe(argv[1])
        config_save(ship)
        print("配置已保存:", config_path())
    else:
        stored = config_load()
        if stored:
            try:
                ship = resolve_shipping_exe(stored)
            except SystemExit as e:
                raise SystemExit("配置文件里的路径无效：%s\n%s" % (stored, e))
        elif len(argv) > 1 and argv[1] in ("-c", "--config"):
            raise SystemExit("请用: python %s \"<游戏路径>\"" % os.path.basename(argv[0]))
        else:
            raise SystemExit(
                "还没有配置文件。请先运行一次：\n"
                "  python %s \"D:\\Games\\SilverPalaceGames\\Silver Palace\"" % sys.argv[0])

    game_dir = derive_game_dir(ship)
    win64 = os.path.dirname(ship)

    # Five fields, last one must be TICKET_TAIL.
    ticket = "|".join([
        str(int(time.time())),
        uuid.uuid4().hex,
        uuid.uuid4().hex,
        uuid.uuid4().hex,
        TICKET_TAIL,
    ])
    click_id = uuid.uuid4().hex
    device_udid = uuid.uuid4().hex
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

    print("游戏程序:", ship)

    proc = subprocess.Popen([ship, "SilverPalace", "-Key=" + key_arg], cwd=win64)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.kill()
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv) or 0)
