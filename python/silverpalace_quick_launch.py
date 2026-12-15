#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Silver Palace direct launcher -- reference implementation.

Reproduces the handshake the official SilverPalaceLauncherCN performs so that
the game's LuaBoot/LuaApp.lua -> DetectWindowsLauncher() check passes and the
game does not call UWindowsLauncherExt:ExitGame().

Shares SilverPalaceQuickLaunch.ini with the C launcher, so you can configure
once with either one.

See ../README.md and ../docs/ANALYSIS.md for the full analysis.

Requires: pip install pycryptodome (only when actually launching)
Usage:    python silverpalace_quick_launch.py ["<game dir or Shipping.exe>"]
"""

import base64
import ctypes
import json
import os
import re
import subprocess
import sys
import time
import uuid

SECTION_SIZE = 0x800
# 1535 bytes -> 1536 after PKCS7 padding -> exactly 2048 base64 characters.
MAX_JSON = 1535

KEY_B64 = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo"
IV_B64 = "MWFPUkZnNXRDMkFUNU1CTQ=="

# The final token check in the game compares the fifth '|' separated field
# against this literal string.
TICKET_TAIL = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo"

KEY = base64.b64decode(KEY_B64)   # 24 bytes -> AES-192
IV = base64.b64decode(IV_B64)     # 16 bytes

CONFIG_NAME = "SilverPalaceQuickLaunch.ini"
SHIP_NAME = "SilverPalaceClient-Win64-Shipping.exe"
SHELL_NAME = "SilverPalaceClient.exe"
SHIP_REL = os.path.join("SilverPalace", "Binaries", "Win64", SHIP_NAME)
DEVICE_ID_RE = re.compile(r"^[0-9a-f]{32}$")

# ---------------------------------------------------------------- win32 glue

PAGE_READWRITE = 0x04
FILE_MAP_ALL_ACCESS = 0x000F001F
ERROR_ALREADY_EXISTS = 183

if os.name == "nt":
    from ctypes import wintypes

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
    k32.UnmapViewOfFile.restype = wintypes.BOOL
    k32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1)
else:
    k32 = None
    INVALID_HANDLE_VALUE = None


def encrypt(data: bytes) -> bytes:
    """AES-CBC + PKCS7, then base64."""
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad
    except ImportError as exc:
        raise SystemExit("missing dependency: pip install pycryptodome") from exc
    return base64.b64encode(AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(data, 16)))


# ---------------------------------------------------------------- config

def config_path() -> str:
    if getattr(sys, "frozen", False):
        base = os.path.dirname(os.path.abspath(sys.executable))
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, CONFIG_NAME)


def parse_config_text(text: str) -> dict:
    """Parse only the exact keys we know about."""
    values = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line[0] in "#;":
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip().lower()
        if key not in ("game", "device_udid"):
            continue
        value = value.strip().strip('"')
        if value:
            values[key] = value
    return values


def config_load() -> dict:
    path = config_path()
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return {}
    if data.startswith(b"\xff\xfe"):
        text = data[2:].decode("utf-16-le", errors="replace")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            encoding = "mbcs" if os.name == "nt" else "latin-1"
            text = data.decode(encoding, errors="replace")
    return parse_config_text(text)


def config_save(exe_path: str, device_udid: str) -> None:
    text = (
        "# SilverPalaceQuickLaunch\r\n"
        "# 白银之城 / Silver Palace 免启动器直启配置文件\r\n"
        "#\r\n"
        "# game 指向 SilverPalaceClient-Win64-Shipping.exe 的完整路径。\r\n"
        "# 换机器/搬目录后直接改这一行即可；删除本文件则会重新询问。\r\n"
        "game=%s\r\n"
        "device_udid=%s\r\n" % (exe_path, device_udid)
    )
    path = config_path()
    tmp = "%s.%d.tmp" % (path, os.getpid())
    try:
        with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- paths

def _clean_path(raw: str) -> str:
    p = raw.strip()
    if len(p) >= 2 and p[0] == '"' and p[-1] == '"':
        p = p[1:-1].strip()
    return p


def resolve_shipping_exe(raw: str) -> str:
    """Accept the Shipping exe, the game root, or the SilverPalaceClient.exe shell."""
    p = _clean_path(raw)
    if not p:
        raise SystemExit("路径为空。")
    p = os.path.abspath(p)

    if os.path.isdir(p):
        for cand in (os.path.join(p, SHIP_REL), os.path.join(p, SHIP_NAME)):
            if os.path.isfile(cand):
                return os.path.abspath(cand)
        raise SystemExit("在这个目录下找不到 " + SHIP_REL)

    if os.path.isfile(p):
        base = os.path.basename(p).lower()
        if base == SHIP_NAME.lower():
            return os.path.abspath(p)
        if base == SHELL_NAME.lower():
            cand = os.path.join(os.path.dirname(p), SHIP_REL)
            if os.path.isfile(cand):
                return os.path.abspath(cand)
            raise SystemExit("从 SilverPalaceClient.exe 推出的路径不存在：\n  " + cand)
        raise SystemExit("这个文件不是 " + SHIP_NAME + "。")

    raise SystemExit("路径不存在。请检查是否复制完整（含盘符和 .exe）。")


def derive_game_dir(exe_path: str) -> str:
    """<root>\\SilverPalace\\Binaries\\Win64\\X.exe -> <root>"""
    exe = os.path.abspath(exe_path)
    marker = os.sep + SHIP_REL
    idx = exe.lower().rfind(marker.lower())
    if idx >= 0:
        root = exe[:idx]
        if len(root) == 2 and root[1] == ":":
            root += os.sep
        if root and os.path.isdir(root):
            return root
    d = exe
    for _ in range(4):
        d = os.path.dirname(d)
    if d and os.path.isdir(d):
        return d
    raise SystemExit("无法从游戏程序路径推导出游戏根目录：" + exe_path)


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
    if len(js) > MAX_JSON:
        raise SystemExit("JSON payload too large: %d bytes (max %d)" % (len(js), MAX_JSON))
    payload = encrypt(js)
    if len(payload) > SECTION_SIZE:
        raise SystemExit("encoded payload too large: %d bytes" % len(payload))
    return payload


def create_shared_memory(payload: bytes, attempts: int = 16):
    if k32 is None:
        raise SystemExit("this launcher only runs on Windows")
    if len(payload) > SECTION_SIZE:
        raise SystemExit("encoded payload too large: %d bytes" % len(payload))
    for _ in range(attempts):
        section_name = "SilverPalace_" + uuid.uuid4().hex
        ctypes.set_last_error(0)
        hmap = k32.CreateFileMappingW(
            INVALID_HANDLE_VALUE, None, PAGE_READWRITE, 0, SECTION_SIZE, section_name)
        if not hmap:
            raise SystemExit("CreateFileMapping failed: %d" % ctypes.get_last_error())
        if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
            k32.CloseHandle(hmap)
            continue
        view = k32.MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, SECTION_SIZE)
        if not view:
            err = ctypes.get_last_error()
            k32.CloseHandle(hmap)
            raise SystemExit("MapViewOfFile failed: %d" % err)
        ctypes.memset(view, 0, SECTION_SIZE)
        ctypes.memmove(view, payload, len(payload))
        return hmap, view, section_name
    raise SystemExit("could not create a unique shared memory section")


def print_banner() -> None:
    print()
    print("  ============================================================")
    print("   白银之城 / Silver Palace  免启动器直启")
    print("   SilverPalaceQuickLaunch")
    print("  ============================================================")
    print()


def print_usage() -> None:
    print("  用法:")
    print("    python silverpalace_quick_launch.py              用配置启动（无配置则询问）")
    print("    python silverpalace_quick_launch.py -c           重新配置游戏路径")
    print("    python silverpalace_quick_launch.py -set <路径>  直接写入配置，不启动")
    print("    python silverpalace_quick_launch.py <路径>       用指定路径启动并保存")
    print("    python silverpalace_quick_launch.py -h           显示帮助")
    print("  别名: --config, --set, --path, /config, /?")


def print_help_text() -> None:
    print("  请粘贴 SilverPalaceClient-Win64-Shipping.exe 的完整路径，例如：")
    print("    D:\\Games\\SilverPalaceGames\\Silver Palace\\SilverPalace\\Binaries\\Win64\\"
          "SilverPalaceClient-Win64-Shipping.exe")
    print("  也可以直接粘贴游戏根目录（含 SilverPalaceClient.exe 的那一层），")
    print("  或者把文件/文件夹直接拖进本窗口。")
    print()


def ask_for_path(device_udid: str, intro: str) -> str:
    print_banner()
    print("  " + intro)
    print()
    print_help_text()
    for _ in range(5):
        try:
            line = input("  游戏路径: ")
        except EOFError:
            print("\n  没有输入，已取消。")
            raise SystemExit(1)
        line = line.strip()
        if not line:
            print("  没有输入，已取消。")
            raise SystemExit(1)
        try:
            ship = resolve_shipping_exe(line)
        except SystemExit as exc:
            print("  [错误] %s\n" % exc)
            continue
        try:
            config_save(ship, device_udid)
        except OSError as exc:
            print("  警告: 配置文件写入失败：%s" % exc)
        else:
            print("  配置已保存:", config_path())
        print("  游戏程序:", ship)
        return ship
    raise SystemExit("  尝试次数过多，已退出。")


def main(argv) -> int:
    args = argv[1:]
    force_config = False
    set_only = False
    cli_path = None
    i = 0
    while i < len(args):
        a = args[i]
        low = a.lower()
        if low in ("-h", "--help", "/?"):
            print_banner()
            print_usage()
            return 0
        if low in ("-c", "--config", "/config"):
            force_config = True
            i += 1
            continue
        if low in ("-set", "--set", "--path"):
            if i + 1 >= len(args) or not args[i + 1]:
                raise SystemExit("缺少路径参数：%s <路径>" % a)
            if cli_path is not None:
                raise SystemExit("只能指定一个路径。")
            cli_path = args[i + 1]
            set_only = True
            i += 2
            continue
        if a.startswith("-") or a.startswith("/"):
            raise SystemExit("未知参数：%s\n使用 -h 查看帮助。" % a)
        if cli_path is not None:
            raise SystemExit("只能指定一个路径。")
        cli_path = a
        i += 1

    if force_config and cli_path is not None:
        raise SystemExit("-c 不能与路径参数同时使用。")

    config = config_load()
    device_udid = config.get("device_udid", "").lower()
    need_save = False
    if not DEVICE_ID_RE.match(device_udid):
        device_udid = uuid.uuid4().hex
        need_save = True

    ship = None
    interactive = False
    stale = False

    if cli_path is not None:
        try:
            ship = resolve_shipping_exe(cli_path)
        except SystemExit as exc:
            raise SystemExit("[错误] %s" % exc)
        if set_only:
            try:
                config_save(ship, device_udid)
            except OSError as exc:
                raise SystemExit("[错误] 配置文件写入失败：%s" % exc)
            print("配置已保存:", config_path())
            print("游戏程序:", ship)
            return 0
        need_save = True
    elif not force_config:
        stored = config.get("game")
        if stored:
            try:
                ship = resolve_shipping_exe(stored)
            except SystemExit:
                interactive = True
                stale = True
        else:
            interactive = True
    else:
        interactive = True

    if interactive:
        if force_config:
            intro = "重新配置游戏路径。"
        elif stale:
            intro = "配置文件里的游戏路径已失效，请重新指定。"
        else:
            intro = "首次运行，需要记录游戏位置。"
        ship = ask_for_path(device_udid, intro)
        need_save = False

    if need_save:
        try:
            config_save(ship, device_udid)
        except OSError as exc:
            print("警告: 配置文件写入失败：%s" % exc, file=sys.stderr)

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
    payload = build_payload(game_dir, ticket, click_id, device_udid)

    hmap, view, section_name = create_shared_memory(payload)
    try:
        key_arg = encrypt(section_name.encode("ascii")).decode("ascii")
        print("游戏程序:", ship)
        proc = subprocess.Popen([ship, "SilverPalace", "-Key=" + key_arg], cwd=win64)
        try:
            return proc.wait()
        except KeyboardInterrupt:
            proc.kill()
            return 130
    finally:
        k32.UnmapViewOfFile(view)
        k32.CloseHandle(hmap)


if __name__ == "__main__":
    sys.exit(main(sys.argv) or 0)
