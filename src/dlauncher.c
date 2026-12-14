/*
 * SilverPalaceQuickLaunch - Silver Palace direct launcher
 *
 * Reproduces the handshake the official launcher performs so the game's
 * LuaBoot/LuaApp.lua -> DetectWindowsLauncher() check passes and the game does
 * not call UWindowsLauncherExt:ExitGame() ("instant crash" without launcher).
 *
 * What it does:
 *   1. shared memory section  SilverPalace_<32 hex>, 0x800 bytes, holding
 *      base64( AES-CBC(KEY, IV) + PKCS7( JSON ) )
 *   2. CreateProcess "<Shipping.exe>" SilverPalace -Key=<base64(AES(section name))>
 *
 * Configuration:
 *   On first run (no config file next to the exe) a console window appears and
 *   asks for the path of SilverPalaceClient-Win64-Shipping.exe.  The path is
 *   saved to SilverPalaceQuickLaunch.ini in the exe's own directory.  Later runs
 *   read that file and start the game without showing any window at all.
 *
 * Build:  gcc -O2 -mwindows -o SilverPalaceQuickLaunch.exe src\dlauncher.c -lbcrypt
 * Usage:  SilverPalaceQuickLaunch.exe [-c | --config | -set "<path>" | "<path>"]
 */

#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <time.h>

#define SECTION_SIZE   0x800
#define MAX_PAYLOAD    (SECTION_SIZE - 1)
#define PATH_BUF       (MAX_PATH * 2)

#define CONFIG_NAME    L"SilverPalaceQuickLaunch.ini"
#define APP_TITLE      L"SilverPalaceQuickLaunch"

/* Relative location of the real game executable inside the install root. */
#define SHIP_REL       L"\\SilverPalace\\Binaries\\Win64\\SilverPalaceClient-Win64-Shipping.exe"

/* Hardcoded crypto material shared by the launcher and the game. */
static const char *KEY_B64     = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo";
static const char *IV_B64      = "MWFPUkZnNXRDMkFUNU1CTQ==";
static const char *TICKET_TAIL = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo";

/* ================================================================== */
/* base64                                                             */
/* ================================================================== */

static int b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char *src, unsigned char *dst, int cap)
{
    int acc = 0, bits = 0, n = 0;

    for (; *src; ++src) {
        int v = b64_val((unsigned char)*src);
        if (v < 0) {
            if (*src == '=') break;
            continue;
        }
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= cap) return -1;
            dst[n++] = (unsigned char)((acc >> bits) & 0xFF);
        }
        acc &= (bits > 0) ? ((1 << bits) - 1) : 0;
    }
    return n;
}

static int b64_encode(const unsigned char *src, int len, char *dst, int cap)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i, n = 0;

    for (i = 0; i + 2 < len; i += 3) {
        unsigned v = ((unsigned)src[i] << 16) | ((unsigned)src[i + 1] << 8) | src[i + 2];
        if (n + 4 >= cap) return -1;
        dst[n++] = tbl[(v >> 18) & 63];
        dst[n++] = tbl[(v >> 12) & 63];
        dst[n++] = tbl[(v >> 6) & 63];
        dst[n++] = tbl[v & 63];
    }
    if (i < len) {
        unsigned v = (unsigned)src[i] << 16;
        if (i + 1 < len) v |= (unsigned)src[i + 1] << 8;
        if (n + 4 >= cap) return -1;
        dst[n++] = tbl[(v >> 18) & 63];
        dst[n++] = tbl[(v >> 12) & 63];
        dst[n++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        dst[n++] = '=';
    }
    dst[n] = '\0';
    return n;
}

/* ================================================================== */
/* AES-CBC + PKCS7 (CNG / bcrypt.dll, ships with Windows)             */
/* ================================================================== */

static int aes_cbc_encrypt(const unsigned char *key, int key_len,
                           const unsigned char *iv,
                           const unsigned char *plain, int plain_len,
                           unsigned char *out, int out_cap)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE hkey = NULL;
    unsigned char *obj = NULL;
    ULONG obj_len = 0, got = 0, written = 0;
    int result = -1;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) < 0)
        return -1;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                          (ULONG)sizeof(BCRYPT_CHAIN_MODE_CBC), 0) < 0)
        goto done;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                          (PUCHAR)&obj_len, sizeof(obj_len), &got, 0) < 0)
        goto done;
    obj = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, obj_len);
    if (!obj) goto done;
    if (BCryptGenerateSymmetricKey(alg, &hkey, obj, obj_len,
                                   (PUCHAR)key, (ULONG)key_len, 0) < 0)
        goto done;
    if (BCryptSetProperty(hkey, BCRYPT_INITIALIZATION_VECTOR,
                          (PUCHAR)iv, 16, 0) < 0)
        goto done;
    if (BCryptEncrypt(hkey, (PUCHAR)plain, (ULONG)plain_len, NULL, NULL, 0,
                      out, (ULONG)out_cap, &written, 0) < 0)
        goto done;
    result = (int)written;

done:
    if (hkey) BCryptDestroyKey(hkey);
    if (obj) HeapFree(GetProcessHeap(), 0, obj);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return result;
}

/* ================================================================== */
/* wide string helpers                                                */
/* ================================================================== */

static void wcopy(wchar_t *dst, int cap, const wchar_t *src)
{
    int i = 0;
    if (cap <= 0) return;
    if (!src) { dst[0] = 0; return; }
    for (; src[i] && i < cap - 1; ++i) dst[i] = src[i];
    dst[i] = 0;
}

static void wfmt(wchar_t *dst, int cap, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(dst, (size_t)cap, fmt, ap);
    va_end(ap);
    dst[cap - 1] = 0;
}

static int wide_to_utf8(const wchar_t *src, char *dst, int cap)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, cap, NULL, NULL);
    if (n <= 0) return -1;
    return n - 1;
}

static void trim_w(wchar_t *s)
{
    size_t n;
    wchar_t *p = s;

    while (*p == L' ' || *p == L'\t' || *p == L'\r' || *p == L'\n' || *p == L'"')
        ++p;
    if (p != s)
        memmove(s, p, (wcslen(p) + 1) * sizeof(wchar_t));

    n = wcslen(s);
    while (n > 0) {
        wchar_t c = s[n - 1];
        if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == L'"')
            s[--n] = 0;
        else
            break;
    }
    /* drop a trailing separator, but never break a drive root like D:\ */
    while (n > 3 && s[n - 1] == L'\\')
        s[--n] = 0;
}

static int is_dir(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static int is_file(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static int ends_with_ci(const wchar_t *s, const wchar_t *suffix)
{
    size_t ls = wcslen(s), lf = wcslen(suffix);
    if (lf > ls) return 0;
    return _wcsicmp(s + ls - lf, suffix) == 0;
}

/* ================================================================== */
/* console I/O                                                        */
/* ================================================================== */

static int  g_have_console = 0;      /* we own / are attached to a console */
static int  g_quiet        = 0;      /* scripted run: print nothing unless needed */
static HANDLE g_out = INVALID_HANDLE_VALUE;
static HANDLE g_in  = INVALID_HANDLE_VALUE;

/*
 * Make the prompt window look like a deliberate tool rather than a raw dump:
 * readable title, room for the banner, no scrollbar leftovers.
 */
static void tune_console(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info;
    COORD size;
    SMALL_RECT rect;

    SetConsoleTitleW(L"\u767d\u94f6\u4e4b\u57ce - \u514d\u542f\u52a8\u5668\u76f4\u542f");

    if (!hOut || hOut == INVALID_HANDLE_VALUE) return;
    if (!GetConsoleScreenBufferInfo(hOut, &info)) return;

    /*
     * The window can never be larger than the buffer, so shrink the window
     * first, then resize the buffer, then grow the window to the target.
     */
    rect.Left = 0;
    rect.Top = 0;
    rect.Right = 0;
    rect.Bottom = 0;
    SetConsoleWindowInfo(hOut, TRUE, &rect);

    /* 100 columns x 30 rows fits the banner without wrapping on any DPI. */
    size.X = 100;
    size.Y = 30;
    SetConsoleScreenBufferSize(hOut, size);

    rect.Left = 0;
    rect.Top = 0;
    rect.Right = 99;
    rect.Bottom = 29;
    SetConsoleWindowInfo(hOut, TRUE, &rect);
}

/*
 * Decide where messages go.
 *
 *   double-clicked GUI app  -> no std handles, allocate a console window
 *   launched from a console -> attach to the parent console
 *   run with piped / file stdio (automation) -> talk to those handles, no window
 */
static void setup_console(void)
{
    HANDLE hIn  = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  tIn  = (hIn  && hIn  != INVALID_HANDLE_VALUE) ? GetFileType(hIn)  : FILE_TYPE_UNKNOWN;
    DWORD  tOut = (hOut && hOut != INVALID_HANDLE_VALUE) ? GetFileType(hOut) : FILE_TYPE_UNKNOWN;

    g_quiet = (tOut == FILE_TYPE_PIPE || tOut == FILE_TYPE_DISK) ||
              (tIn  == FILE_TYPE_PIPE || tIn  == FILE_TYPE_DISK);

    if (GetConsoleWindow()) {
        g_have_console = 1;
    } else if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        g_have_console = 1;
    } else if (!g_quiet && AllocConsole()) {
        g_have_console = 1;
    } else {
        g_have_console = 0;
    }

    if (g_have_console) {
        g_out = GetStdHandle(STD_OUTPUT_HANDLE);
        g_in  = GetStdHandle(STD_INPUT_HANDLE);
        if (!g_out || g_out == INVALID_HANDLE_VALUE)
            g_out = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, 0, NULL);
        if (!g_in || g_in == INVALID_HANDLE_VALUE)
            g_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_EXISTING, 0, NULL);
        tune_console();
    } else {
        g_out = hOut;
        g_in  = hIn;
    }
}

static void out_w(const wchar_t *s)
{
    if (!s || !*s) return;
    if (g_quiet && !g_have_console) return;

    if (g_have_console && g_out && g_out != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        if (WriteConsoleW(g_out, s, (DWORD)wcslen(s), &n, NULL)) return;
    }
    if (g_out && g_out != INVALID_HANDLE_VALUE) {
        char buf[8192];
        int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, sizeof(buf), NULL, NULL);
        DWORD w = 0;
        if (n > 1) WriteFile(g_out, buf, (DWORD)(n - 1), &w, NULL);
    }
}

static void out_fmt(const wchar_t *fmt, ...)
{
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 2048, fmt, ap);
    va_end(ap);
    buf[2047] = 0;
    out_w(buf);
}

static int read_line_w(wchar_t *buf, int cap)
{
    if (cap <= 0) return 0;
    buf[0] = 0;

    if (g_have_console && g_in && g_in != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        if (ReadConsoleW(g_in, buf, (DWORD)(cap - 1), &n, NULL)) {
            while (n > 0) {
                wchar_t c = buf[n - 1];
                if (c == L'\r' || c == L'\n' || c == L' ' || c == L'\t') --n;
                else break;
            }
            buf[n] = 0;
            return (int)n;
        }
    }

    if (g_in && g_in != INVALID_HANDLE_VALUE) {
        char line[8192];
        int i, len = 0;

        /* read one byte at a time so we never consume past the newline */
        for (i = 0; i < (int)sizeof(line) - 1; ++i) {
            char c = 0;
            DWORD r = 0;
            if (!ReadFile(g_in, &c, 1, &r, NULL) || r == 0) break;
            if (c == '\n') break;
            if (c == '\r') continue;
            line[len++] = c;
        }
        line[len] = 0;
        if (len == 0) return 0;

        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, line, -1, buf, cap) <= 0) {
            if (MultiByteToWideChar(CP_ACP, 0, line, -1, buf, cap) <= 0) return 0;
        }
        {
            size_t l = wcslen(buf);
            while (l > 0 && (buf[l - 1] == L'\r' || buf[l - 1] == L'\n')) buf[--l] = 0;
        }
        return (int)wcslen(buf);
    }
    return 0;
}

/* ================================================================== */
/* config file                                                        */
/* ================================================================== */

static int config_path(wchar_t *out, int cap)
{
    wchar_t dir[PATH_BUF];
    wchar_t *slash;

    if (!GetModuleFileNameW(NULL, dir, PATH_BUF)) return 0;
    slash = wcsrchr(dir, L'\\');
    if (!slash) return 0;
    *slash = 0;
    wfmt(out, cap, L"%s\\%s", dir, CONFIG_NAME);
    return 1;
}

static int config_save(const wchar_t *exe_path)
{
    wchar_t cfg[PATH_BUF];
    wchar_t text[PATH_BUF * 2];
    char utf8[PATH_BUF * 4];
    int len;
    HANDLE h;
    DWORD written = 0;

    if (!config_path(cfg, PATH_BUF)) return 0;

    wfmt(text, PATH_BUF * 2,
         L"# SilverPalaceQuickLaunch\r\n"
         L"# 白银之城 / Silver Palace 免启动器直启配置文件\r\n"
         L"#\r\n"
         L"# game 指向 SilverPalaceClient-Win64-Shipping.exe 的完整路径。\r\n"
         L"# 换机器/搬目录后直接改这一行即可；删除本文件则会重新询问。\r\n"
         L"game=%s\r\n",
         exe_path);

    len = wide_to_utf8(text, utf8, sizeof(utf8));
    if (len < 0) return 0;

    h = CreateFileW(cfg, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;

    /* UTF-8 BOM so Notepad edits round-trip correctly. */
    {
        static const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        WriteFile(h, bom, 3, &written, NULL);
    }
    WriteFile(h, utf8, (DWORD)len, &written, NULL);
    CloseHandle(h);
    return 1;
}

static int config_load(wchar_t *exe_out, int cap)
{
    wchar_t cfg[PATH_BUF];
    char raw[16384];
    wchar_t wbuf[8192];
    DWORD got = 0;
    HANDLE h;
    wchar_t *line, *next;

    if (!config_path(cfg, PATH_BUF)) return 0;

    h = CreateFileW(cfg, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, raw, sizeof(raw) - 1, &got, NULL)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    raw[got] = 0;

    if (got >= 3 && (unsigned char)raw[0] == 0xEF &&
        (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        if (MultiByteToWideChar(CP_UTF8, 0, raw + 3, -1, wbuf, 8192) <= 0)
            return 0;
    } else if (got >= 2 && (unsigned char)raw[0] == 0xFF &&
               (unsigned char)raw[1] == 0xFE) {
        int n = (int)((got - 2) / 2);
        if (n > 8191) n = 8191;
        memcpy(wbuf, raw + 2, (size_t)n * 2);
        wbuf[n] = 0;
    } else {
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw, -1, wbuf, 8192) <= 0) {
            if (MultiByteToWideChar(CP_ACP, 0, raw, -1, wbuf, 8192) <= 0)
                return 0;
        }
    }

    for (line = wbuf; line && *line; line = next) {
        next = wcschr(line, L'\n');
        if (next) *next++ = 0;

        {
            wchar_t *p = line;
            while (*p == L' ' || *p == L'\t' || *p == L'\r') ++p;
            if (*p == L'#' || *p == L';' || *p == 0) continue;

            if (_wcsnicmp(p, L"game", 4) == 0) {
                wchar_t *eq = wcschr(p, L'=');
                if (!eq) continue;
                wcopy(exe_out, cap, eq + 1);
                trim_w(exe_out);
                if (exe_out[0]) return 1;
            }
        }
    }
    return 0;
}

/* ================================================================== */
/* path resolution                                                    */
/* ================================================================== */

/*
 * Accepts any of:
 *   ...\SilverPalaceClient-Win64-Shipping.exe        (what we ask for)
 *   ...\SilverPalaceClient.exe                       (the UE shell at the root)
 *   <game root directory>
 *   <...\Binaries\Win64 directory>
 * Returns the full path of the real game executable.
 */
static int resolve_shipping_exe(const wchar_t *raw, wchar_t *out, int cap,
                                wchar_t *why, int whycap)
{
    wchar_t p[PATH_BUF];

    wcopy(p, PATH_BUF, raw);
    trim_w(p);

    if (!p[0]) {
        wcopy(why, whycap, L"路径为空。");
        return 0;
    }

    if (is_dir(p)) {
        wfmt(out, cap, L"%s" SHIP_REL, p);
        if (is_file(out)) return 1;
        /* maybe they pasted the Win64 folder itself */
        wfmt(out, cap, L"%s\\SilverPalaceClient-Win64-Shipping.exe", p);
        if (is_file(out)) return 1;
        wcopy(why, whycap,
              L"在这个目录下找不到 SilverPalace\\Binaries\\Win64\\"
              L"SilverPalaceClient-Win64-Shipping.exe。");
        return 0;
    }

    if (is_file(p)) {
        if (ends_with_ci(p, L"-Shipping.exe")) {
            wcopy(out, cap, p);
            return 1;
        }
        if (ends_with_ci(p, L"SilverPalaceClient.exe")) {
            wchar_t dir[PATH_BUF];
            wchar_t *slash;
            wcopy(dir, PATH_BUF, p);
            slash = wcsrchr(dir, L'\\');
            if (slash) *slash = 0;
            wfmt(out, cap, L"%s" SHIP_REL, dir);
            if (is_file(out)) return 1;
            wcopy(why, whycap,
                  L"从 SilverPalaceClient.exe 推出的 Shipping 路径不存在：\r\n");
            wcopy(why + wcslen(why), whycap - (int)wcslen(why), out);
            return 0;
        }
        wcopy(why, whycap, L"这个文件不是 SilverPalaceClient-Win64-Shipping.exe。");
        return 0;
    }

    wcopy(why, whycap, L"路径不存在。请检查是否复制完整（含盘符和 .exe）。");
    return 0;
}

/* <root>\SilverPalace\Binaries\Win64\X.exe  ->  <root> */
static int derive_game_dir(const wchar_t *exe, wchar_t *out, int cap)
{
    wchar_t t[PATH_BUF];
    int i;

    wcopy(t, PATH_BUF, exe);
    for (i = 0; i < 4; ++i) {
        wchar_t *s = wcsrchr(t, L'\\');
        if (!s || s == t) return 0;
        *s = 0;
    }
    if (!is_dir(t)) return 0;
    wcopy(out, cap, t);
    return 1;
}

/* ================================================================== */
/* game start                                                         */
/* ================================================================== */

static void json_escape(const char *src, char *dst, int cap)
{
    int n = 0;
    for (; *src && n < cap - 8; ++src) {
        unsigned char c = (unsigned char)*src;
        if (c == '\\' || c == '"') { dst[n++] = '\\'; dst[n++] = (char)c; }
        else if (c == '\n')        { dst[n++] = '\\'; dst[n++] = 'n'; }
        else if (c == '\r')        { dst[n++] = '\\'; dst[n++] = 'r'; }
        else if (c == '\t')        { dst[n++] = '\\'; dst[n++] = 't'; }
        else if (c >= 0x20)        { dst[n++] = (char)c; }
    }
    dst[n] = '\0';
}

static void random_hex(char *out, int bytes)
{
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = 0; i < bytes; ++i) {
        unsigned r = (unsigned)(rand() & 0xFF);
        out[i * 2]     = hex[r >> 4];
        out[i * 2 + 1] = hex[r & 0x0F];
    }
    out[bytes * 2] = '\0';
}

static DWORD start_game(const wchar_t *ship_exe, const wchar_t *game_dir,
                        wchar_t *err, int errcap)
{
    char game_utf8[PATH_BUF * 2];
    char json[PATH_BUF * 4];
    char json_game[PATH_BUF * 3];
    char section_name[128];
    char ticket[512];
    char click_id[64];
    char id_a[64], id_b[64], id_c[64];
    char key_arg[512];
    unsigned char key[32], iv[32];
    unsigned char plain[SECTION_SIZE];
    unsigned char cipher[SECTION_SIZE];
    char payload[SECTION_SIZE];
    char name_plain[256], name_cipher[256];
    wchar_t win64_dir[PATH_BUF];
    wchar_t cmdline[PATH_BUF * 2];
    int key_len, iv_len, plain_len, cipher_len, payload_len;
    int i, pad, name_len, name_pad;
    HANDLE hmap;
    void *view;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t *slash;

    if (wide_to_utf8(game_dir, game_utf8, sizeof(game_utf8)) < 0) {
        wcopy(err, errcap, L"游戏目录转 UTF-8 失败。");
        return 0;
    }

    key_len = b64_decode(KEY_B64, key, sizeof(key));
    iv_len  = b64_decode(IV_B64,  iv,  sizeof(iv));
    if (key_len != 24 || iv_len != 16) {
        wcopy(err, errcap, L"内置密钥长度异常。");
        return 0;
    }

    srand((unsigned)time(NULL) ^ GetTickCount());
    random_hex(id_a, 16);
    random_hex(id_b, 16);
    random_hex(id_c, 16);

    wsprintfA(section_name, "SilverPalace_%s", id_a);
    lstrcpynA(click_id, id_b, sizeof(click_id));

    /* Ticket must be exactly five "|" separated fields, the last one being
       the literal key text -- that is what the final check compares against. */
    wsprintfA(ticket, "%lu|%s|%s|%s|%s",
              (unsigned long)time(NULL), id_a, id_b, id_c, TICKET_TAIL);

    json_escape(game_utf8, json_game, sizeof(json_game));

    wsprintfA(json,
        "{\"InstallDir\":\"%s\","
        "\"Ticket\":\"%s\","
        "\"env\":\"official_cn_release\","
        "\"account\":\"\","
        "\"SubPlatform\":\"windows_release\","
        "\"TrackId\":\"\","
        "\"DeviceUDID\":\"%s\","
        "\"IpcPipeName\":\"\","
        "\"ClickId\":\"%s\","
        "\"heEpicEnv\":\"\"}",
        json_game, ticket, id_c, click_id);

    plain_len = (int)strlen(json);
    if (plain_len + 16 > (int)sizeof(plain)) {
        wcopy(err, errcap, L"共享内存载荷过大。");
        return 0;
    }
    memcpy(plain, json, plain_len);

    pad = 16 - (plain_len % 16);
    for (i = 0; i < pad; ++i) plain[plain_len + i] = (unsigned char)pad;
    plain_len += pad;

    cipher_len = aes_cbc_encrypt(key, key_len, iv, plain, plain_len,
                                 cipher, sizeof(cipher));
    if (cipher_len <= 0) {
        wcopy(err, errcap, L"AES 加密失败。");
        return 0;
    }
    payload_len = b64_encode(cipher, cipher_len, payload, sizeof(payload));
    if (payload_len <= 0 || payload_len > MAX_PAYLOAD) {
        wcopy(err, errcap, L"编码后的载荷放不进共享内存。");
        return 0;
    }

    hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                              0, SECTION_SIZE, section_name);
    if (!hmap) {
        wfmt(err, errcap, L"CreateFileMapping 失败（%lu）。", GetLastError());
        return 0;
    }
    view = MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, SECTION_SIZE);
    if (!view) {
        wfmt(err, errcap, L"MapViewOfFile 失败（%lu）。", GetLastError());
        CloseHandle(hmap);
        return 0;
    }
    ZeroMemory(view, SECTION_SIZE);
    memcpy(view, payload, payload_len);

    /* -Key is base64(AES(section name)) */
    name_len = (int)strlen(section_name);
    name_pad = 16 - (name_len % 16);
    memcpy(name_plain, section_name, name_len);
    for (i = 0; i < name_pad; ++i) name_plain[name_len + i] = (char)name_pad;
    name_len += name_pad;

    i = aes_cbc_encrypt(key, key_len, iv, (unsigned char *)name_plain, name_len,
                        (unsigned char *)name_cipher, sizeof(name_cipher));
    if (i <= 0 || b64_encode((unsigned char *)name_cipher, i, key_arg, sizeof(key_arg)) <= 0) {
        wcopy(err, errcap, L"构造 -Key 参数失败。");
        UnmapViewOfFile(view);
        CloseHandle(hmap);
        return 0;
    }

    /* cwd = ...\Binaries\Win64 */
    wcopy(win64_dir, PATH_BUF, ship_exe);
    slash = wcsrchr(win64_dir, L'\\');
    if (slash) *slash = 0;

    wfmt(cmdline, PATH_BUF * 2, L"\"%s\" SilverPalace -Key=%hs", ship_exe, key_arg);

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL,
                        win64_dir, &si, &pi)) {
        wfmt(err, errcap, L"CreateProcess 失败（%lu）。", GetLastError());
        UnmapViewOfFile(view);
        CloseHandle(hmap);
        return 0;
    }

    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hProcess);

    UnmapViewOfFile(view);
    CloseHandle(hmap);
    return pi.dwProcessId;
}

/* ================================================================== */
/* prompt                                                             */
/* ================================================================== */

static void print_banner(void)
{
    out_w(L"\r\n");
    out_w(L"  ============================================================\r\n");
    out_w(L"   白银之城 / Silver Palace  免启动器直启\r\n");
    out_w(L"   SilverPalaceQuickLaunch\r\n");
    out_w(L"  ============================================================\r\n");
    out_w(L"\r\n");
}

static void print_help_text(void)
{
    out_w(L"  请粘贴 SilverPalaceClient-Win64-Shipping.exe 的完整路径，例如：\r\n");
    out_w(L"\r\n");
    out_w(L"    D:\\Games\\SilverPalaceGames\\Silver Palace\\SilverPalace\\\r\n");
    out_w(L"      Binaries\\Win64\\SilverPalaceClient-Win64-Shipping.exe\r\n");
    out_w(L"\r\n");
    out_w(L"  也可以直接粘贴游戏根目录（含 SilverPalaceClient.exe 的那一层），\r\n");
    out_w(L"  或者把文件/文件夹直接拖进本窗口。\r\n");
    out_w(L"\r\n");
}

/* intro: one-line reason shown above the help text. NULL means "first run". */
static int ask_for_path(wchar_t *ship_out, int cap, int attempts,
                        const wchar_t *intro)
{
    wchar_t line[PATH_BUF];
    wchar_t why[512];
    wchar_t cfg[PATH_BUF];
    int i;

    print_banner();
    out_w(L"  ");
    out_w(intro ? intro : L"首次运行，需要记录游戏位置。");
    out_w(L"\r\n\r\n");
    print_help_text();

    for (i = 0; i < attempts; ++i) {
        out_w(L"  游戏路径: ");
        if (!read_line_w(line, PATH_BUF) || !line[0]) {
            out_w(L"\r\n");
            out_w(L"  没有输入，已取消。\r\n");
            return 0;
        }
        out_w(L"\r\n");

        if (resolve_shipping_exe(line, ship_out, cap, why, 512)) {
            if (!config_save(ship_out)) {
                out_w(L"  警告: 配置文件写入失败，本次仍会启动，但下次还需要重新输入。\r\n");
            } else if (config_path(cfg, PATH_BUF)) {
                out_w(L"  配置已保存: ");
                out_w(cfg);
                out_w(L"\r\n");
            }
            out_w(L"\r\n");
            out_w(L"  游戏程序: ");
            out_w(ship_out);
            out_w(L"\r\n\r\n");
            return 1;
        }

        out_w(L"  [错误] ");
        out_w(why);
        out_w(L"\r\n\r\n");
        if (i + 1 < attempts) print_help_text();
    }

    out_w(L"  尝试次数过多，已退出。\r\n");
    return 0;
}

/* ================================================================== */
/* main                                                               */
/* ================================================================== */

static int has_flag(int argc, wchar_t **argv, const wchar_t *a, const wchar_t *b)
{
    int i;
    for (i = 1; i < argc; ++i) {
        if ((a && _wcsicmp(argv[i], a) == 0) || (b && _wcsicmp(argv[i], b) == 0))
            return 1;
    }
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    wchar_t ship_exe[PATH_BUF];
    wchar_t game_dir[PATH_BUF];
    wchar_t err[1024];
    wchar_t why[512];
    wchar_t cfg[PATH_BUF];
    int force_config = 0;
    int have_ship = 0;
    int interactive = 0;
    int stale = 0;

    /* Allow "SilverPalaceQuickLaunch.exe -set <path>" for scripted setup and
       "--path <path>" / plain "<path>" for drag & drop. */
    {
        int i;
        for (i = 1; i < argc; ++i) {
            if (_wcsicmp(argv[i], L"-c") == 0 ||
                _wcsicmp(argv[i], L"--config") == 0 ||
                _wcsicmp(argv[i], L"/config") == 0) {
                force_config = 1;
            }
        }
    }

    if (has_flag(argc, argv, L"-h", L"--help")) {
        setup_console();
        print_banner();
        out_w(L"  用法:\r\n");
        out_w(L"    SilverPalaceQuickLaunch.exe              用配置启动（无配置则询问）\r\n");
        out_w(L"    SilverPalaceQuickLaunch.exe -c           重新配置游戏路径\r\n");
        out_w(L"    SilverPalaceQuickLaunch.exe -set <路径>  直接写入配置，不启动\r\n");
        out_w(L"    SilverPalaceQuickLaunch.exe <路径>       用指定路径启动并保存\r\n");
        return 0;
    }

    /* --- explicit path on the command line wins ------------------- */
    {
        int i;
        for (i = 1; i < argc; ++i) {
            const wchar_t *a = argv[i];
            const wchar_t *val = NULL;

            if (_wcsicmp(a, L"-set") == 0 || _wcsicmp(a, L"--set") == 0 ||
                _wcsicmp(a, L"--path") == 0) {
                if (i + 1 < argc) val = argv[i + 1];
                if (val && resolve_shipping_exe(val, ship_exe, PATH_BUF, why, 512)) {
                    have_ship = 1;
                    if (!config_save(ship_exe)) {
                        setup_console();
                        out_fmt(L"配置文件写入失败。\r\n");
                        return 1;
                    }
                    setup_console();
                    if (config_path(cfg, PATH_BUF)) {
                        out_fmt(L"配置已保存: %s\r\n", cfg);
                    }
                    out_fmt(L"游戏程序: %s\r\n", ship_exe);
                    return 0;
                }
                setup_console();
                out_fmt(L"[错误] %s\r\n", why);
                return 1;
            }

            if (a[0] != L'-' && a[0] != L'/') {
                if (resolve_shipping_exe(a, ship_exe, PATH_BUF, why, 512)) {
                    have_ship = 1;
                    break;
                }
            }
        }
    }

    /* --- otherwise use the config file ---------------------------- */
    if (!have_ship && !force_config) {
        wchar_t stored[PATH_BUF];
        if (config_load(stored, PATH_BUF)) {
            if (resolve_shipping_exe(stored, ship_exe, PATH_BUF, why, 512)) {
                have_ship = 1;
            } else {
                interactive = 1;   /* stale config -> ask again */
                stale = 1;
            }
        } else {
            interactive = 1;       /* first run */
        }
    } else if (force_config) {
        interactive = 1;
    }

    if (have_ship && !interactive) {
        /* silent path: no console, no window */
        if (config_save(ship_exe)) { /* keep the file in canonical form */ }
    }

    if (!have_ship) {
        setup_console();
        if (!g_have_console) {
            MessageBoxW(NULL,
                        L"找不到可用的游戏路径，且无法打开命令行窗口进行配置。\r\n"
                        L"请删除配置文件后重新运行，或使用 -c 参数。",
                        APP_TITLE, MB_ICONERROR | MB_OK);
            return 1;
        }
        if (!ask_for_path(ship_exe, PATH_BUF, 5,
                         force_config ? L"重新配置游戏路径。"
                                      : (stale ? L"配置文件里的游戏路径已失效，请重新指定。"
                                               : NULL))) {
            if (g_have_console) {
                out_w(L"\r\n  按回车键退出...\r\n");
                read_line_w(err, 16);
            }
            return 1;
        }
        have_ship = 1;
        interactive = 1;
    }

    if (!derive_game_dir(ship_exe, game_dir, PATH_BUF)) {
        wcopy(game_dir, PATH_BUF, ship_exe);
        {
            wchar_t *s = wcsrchr(game_dir, L'\\');
            if (s) *s = 0;
        }
        if (interactive) {
            out_w(L"  警告: 无法从路径推出游戏根目录，仍按默认方式启动。\r\n\r\n");
        }
    }

    if (interactive) {
        out_w(L"  正在启动游戏...\r\n");
    }

    /* Release the console before the game window shows up, so the first run
       looks exactly like every later run: no extra window. */
    if (interactive && g_have_console) {
        FreeConsole();
        g_have_console = 0;
    }

    if (!start_game(ship_exe, game_dir, err, 1024)) {
        MessageBoxW(NULL, err, APP_TITLE, MB_ICONERROR | MB_OK);
        return 1;
    }

    return 0;
}
