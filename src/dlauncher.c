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
 * Build:  gcc -O2 -s -Wall -Wextra -municode -mwindows -o SilverPalaceQuickLaunch.exe src\dlauncher.c -lbcrypt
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
/* JSON must fit after PKCS7 padding + base64 into the 0x800-byte section. */
#define MAX_JSON       1535
#define PATH_BUF       (MAX_PATH * 2)
#define BIG_BUF        (PATH_BUF * 2)

#define CONFIG_NAME    L"SilverPalaceQuickLaunch.ini"
#define APP_TITLE      L"SilverPalaceQuickLaunch"
#define SHIP_NAME      L"SilverPalaceClient-Win64-Shipping.exe"
#define SHELL_NAME     L"SilverPalaceClient.exe"
#define SHIP_REL       L"SilverPalace\\Binaries\\Win64\\SilverPalaceClient-Win64-Shipping.exe"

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

    if (cap <= 0) return -1;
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
    if (cap <= 0) return;
    va_start(ap, fmt);
    _vsnwprintf(dst, (size_t)cap, fmt, ap);
    va_end(ap);
    dst[cap - 1] = 0;
}

static int wide_to_utf8(const wchar_t *src, char *dst, int cap)
{
    int n;
    if (cap <= 0) return -1;
    n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, cap, NULL, NULL);
    if (n <= 0) return -1;
    return n - 1;
}

static void ascii_to_wide(const char *src, wchar_t *dst, int cap)
{
    int i = 0;
    if (cap <= 0) return;
    for (; src[i] && i < cap - 1; ++i) dst[i] = (wchar_t)(unsigned char)src[i];
    dst[i] = 0;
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
    /* drop trailing separators, but never break a drive root like D:\ */
    while (n > 3 && (s[n - 1] == L'\\' || s[n - 1] == L'/'))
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

static const wchar_t *path_basename(const wchar_t *p)
{
    const wchar_t *s = wcsrchr(p, L'\\');
    return s ? s + 1 : p;
}

static void path_join(wchar_t *out, int cap, const wchar_t *dir, const wchar_t *rel)
{
    size_t n = wcslen(dir);
    while (*rel == L'\\' || *rel == L'/') ++rel;
    if (n > 0 && (dir[n - 1] == L'\\' || dir[n - 1] == L'/'))
        wfmt(out, cap, L"%s%s", dir, rel);
    else
        wfmt(out, cap, L"%s\\%s", dir, rel);
}

static void collapse_separators(wchar_t *s)
{
    wchar_t *src = s, *dst = s;
    int i;
    for (i = 0; i < 2 && *src == L'\\'; ++i) *dst++ = *src++;
    while (*src) {
        if (*src == L'\\' && dst > s && dst[-1] == L'\\') { ++src; continue; }
        *dst++ = *src++;
    }
    *dst = 0;
}

static int make_full_path(const wchar_t *in, wchar_t *out, int cap)
{
    wchar_t tmp[BIG_BUF];
    DWORD n;
    size_t len;
    wchar_t *p;

    if (!in || !in[0] || cap <= 0) return 0;
    n = GetFullPathNameW(in, (DWORD)(sizeof(tmp) / sizeof(tmp[0])), tmp, NULL);
    if (n == 0 || n >= (DWORD)(sizeof(tmp) / sizeof(tmp[0]))) return 0;
    for (p = tmp; *p; ++p)
        if (*p == L'/') *p = L'\\';
    collapse_separators(tmp);
    len = wcslen(tmp);
    while (len > 3 && tmp[len - 1] == L'\\') tmp[--len] = 0;
    wcopy(out, cap, tmp);
    return 1;
}

/* ================================================================== */
/* console I/O                                                        */
/* ================================================================== */

static int    g_console_ready = 0;   /* setup_console already ran */
static int    g_have_console  = 0;   /* we have a console window */
static int    g_console_owned = 0;   /* we created it with AllocConsole */
static HANDLE g_out = INVALID_HANDLE_VALUE;
static HANDLE g_in  = INVALID_HANDLE_VALUE;
static int    g_own_out = 0;
static int    g_own_in  = 0;

/*
 * Make a console window we own look like a deliberate tool.  Never touch a
 * console that belongs to the parent terminal (AttachConsole case).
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
 *   launched from a console -> attach to the parent console (leave it alone)
 *   run with piped / file stdio (automation) -> talk to those handles, no window
 */
static void setup_console(void)
{
    HANDLE hIn, hOut;
    DWORD tIn, tOut;
    int redirected;

    if (g_console_ready) return;
    g_console_ready = 1;

    hIn  = GetStdHandle(STD_INPUT_HANDLE);
    hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    tIn  = (hIn  && hIn  != INVALID_HANDLE_VALUE) ? GetFileType(hIn)  : FILE_TYPE_UNKNOWN;
    tOut = (hOut && hOut != INVALID_HANDLE_VALUE) ? GetFileType(hOut) : FILE_TYPE_UNKNOWN;
    redirected = (tOut == FILE_TYPE_PIPE || tOut == FILE_TYPE_DISK ||
                  tIn  == FILE_TYPE_PIPE || tIn  == FILE_TYPE_DISK);

    if (GetConsoleWindow()) {
        g_have_console = 1;
    } else if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        g_have_console = 1;
    } else if (!redirected && AllocConsole()) {
        g_have_console = 1;
        g_console_owned = 1;
    }

    if (g_have_console) {
        g_out = GetStdHandle(STD_OUTPUT_HANDLE);
        g_in  = GetStdHandle(STD_INPUT_HANDLE);
        if (!g_out || g_out == INVALID_HANDLE_VALUE) {
            g_out = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, 0, NULL);
            g_own_out = (g_out != INVALID_HANDLE_VALUE);
        }
        if (!g_in || g_in == INVALID_HANDLE_VALUE) {
            g_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_EXISTING, 0, NULL);
            g_own_in = (g_in != INVALID_HANDLE_VALUE);
        }
        if (g_console_owned) tune_console();
    } else {
        g_out = hOut;
        g_in  = hIn;
    }
}

static void out_w(const wchar_t *s)
{
    if (!s || !*s) return;
    if (!g_out || g_out == INVALID_HANDLE_VALUE) return;

    if (g_have_console) {
        DWORD n = 0;
        if (WriteConsoleW(g_out, s, (DWORD)wcslen(s), &n, NULL)) return;
    }
    {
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

static int stdio_redirected(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD tOut = (hOut && hOut != INVALID_HANDLE_VALUE) ? GetFileType(hOut) : FILE_TYPE_UNKNOWN;
    DWORD tIn = (hIn && hIn != INVALID_HANDLE_VALUE) ? GetFileType(hIn) : FILE_TYPE_UNKNOWN;
    return tOut == FILE_TYPE_PIPE || tOut == FILE_TYPE_DISK ||
           tIn == FILE_TYPE_PIPE || tIn == FILE_TYPE_DISK;
}

/* Print to whatever output channel exists; fall back to a message box. */
static void report_error(const wchar_t *msg)
{
    setup_console();
    if (g_out && g_out != INVALID_HANDLE_VALUE) {
        out_w(L"[错误] ");
        out_w(msg);
        out_w(L"\r\n");
    } else {
        MessageBoxW(NULL, msg, APP_TITLE, MB_ICONERROR | MB_OK);
    }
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
    wchar_t dir[BIG_BUF];
    wchar_t *slash;

    if (cap <= 0) return 0;
    if (!GetModuleFileNameW(NULL, dir, (DWORD)(sizeof(dir) / sizeof(dir[0])))) return 0;
    slash = wcsrchr(dir, L'\\');
    if (!slash) return 0;
    *slash = 0;
    wfmt(out, cap, L"%s\\%s", dir, CONFIG_NAME);
    return 1;
}

/* Exact, case-insensitive key match: "game" must not match "games". */
static int parse_config_value(const wchar_t *text, const wchar_t *key,
                              wchar_t *out, int cap)
{
    const wchar_t *line = text;
    size_t keylen = wcslen(key);

    if (!out || cap <= 0) return 0;
    out[0] = 0;
    while (line && *line) {
        const wchar_t *next = wcschr(line, L'\n');
        const wchar_t *p = line;
        const wchar_t *end = next ? next : line + wcslen(line);

        while (p < end && (*p == L' ' || *p == L'\t' || *p == L'\r')) ++p;
        while (end > p && (end[-1] == L' ' || end[-1] == L'\t' || end[-1] == L'\r')) --end;

        if (p < end && *p != L'#' && *p != L';') {
            const wchar_t *eq = wcschr(p, L'=');
            if (eq && eq < end) {
                const wchar_t *kend = eq;
                while (kend > p && (kend[-1] == L' ' || kend[-1] == L'\t')) --kend;
                if ((size_t)(kend - p) == keylen && _wcsnicmp(p, key, keylen) == 0) {
                    const wchar_t *v = eq + 1;
                    const wchar_t *vend = end;
                    size_t n;
                    while (v < vend && (*v == L' ' || *v == L'\t')) ++v;
                    while (vend > v && (vend[-1] == L' ' || vend[-1] == L'\t')) --vend;
                    if (vend - v >= 2 && *v == L'"' && vend[-1] == L'"') { ++v; --vend; }
                    n = (size_t)(vend - v);
                    if (n >= (size_t)cap) n = (size_t)cap - 1;
                    memcpy(out, v, n * sizeof(wchar_t));
                    out[n] = 0;
                    return out[0] != 0;
                }
            }
        }
        line = next ? next + 1 : NULL;
    }
    return 0;
}

static int config_save(const wchar_t *exe_path, const wchar_t *device_udid)
{
    wchar_t cfg[BIG_BUF];
    wchar_t tmp[BIG_BUF + 32];
    wchar_t text[BIG_BUF + 512];
    char utf8[BIG_BUF * 4 + 2048];
    int len, textcap;
    HANDLE h;
    DWORD written = 0;
    static const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };

    if (!config_path(cfg, (int)(sizeof(cfg) / sizeof(cfg[0])))) return 0;

    textcap = (int)(sizeof(text) / sizeof(text[0]));
    wfmt(text, textcap,
         L"# SilverPalaceQuickLaunch\r\n"
         L"# 白银之城 / Silver Palace 免启动器直启配置文件\r\n"
         L"#\r\n"
         L"# game 指向 SilverPalaceClient-Win64-Shipping.exe 的完整路径。\r\n"
         L"# 换机器/搬目录后直接改这一行即可；删除本文件则会重新询问。\r\n"
         L"game=%s\r\n"
         L"device_udid=%s\r\n",
         exe_path, device_udid ? device_udid : L"");
    if (wcslen(text) >= (size_t)(textcap - 1)) return 0;

    len = wide_to_utf8(text, utf8, (int)sizeof(utf8));
    if (len < 0) return 0;

    wfmt(tmp, (int)(sizeof(tmp) / sizeof(tmp[0])), L"%s.%lu.tmp",
         cfg, (unsigned long)GetCurrentProcessId());
    h = CreateFileW(tmp, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;

    if (!WriteFile(h, bom, 3, &written, NULL) || written != 3 ||
        !WriteFile(h, utf8, (DWORD)len, &written, NULL) || written != (DWORD)len ||
        !FlushFileBuffers(h)) {
        CloseHandle(h);
        DeleteFileW(tmp);
        return 0;
    }
    CloseHandle(h);
    if (!MoveFileExW(tmp, cfg, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return 0;
    }
    return 1;
}

static int config_load(wchar_t *exe_out, int cap,
                       wchar_t *device_out, int device_cap)
{
    wchar_t cfg[BIG_BUF];
    char raw[16384];
    wchar_t wbuf[8192];
    DWORD got = 0;
    HANDLE h;

    if (exe_out && cap > 0) exe_out[0] = 0;
    if (device_out && device_cap > 0) device_out[0] = 0;
    if (!config_path(cfg, (int)(sizeof(cfg) / sizeof(cfg[0])))) return 0;

    h = CreateFileW(cfg, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, raw, (DWORD)(sizeof(raw) - 1), &got, NULL)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    raw[got] = 0;

    if (got >= 3 && (unsigned char)raw[0] == 0xEF &&
        (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw + 3, -1, wbuf, 8192) <= 0)
            return 0;
    } else if (got >= 2 && (unsigned char)raw[0] == 0xFF &&
               (unsigned char)raw[1] == 0xFE) {
        size_t n = (size_t)(got - 2) / 2;
        if (n > 8191) n = 8191;
        memcpy(wbuf, raw + 2, n * sizeof(wchar_t));
        wbuf[n] = 0;
    } else {
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw, -1, wbuf, 8192) <= 0) {
            if (MultiByteToWideChar(CP_ACP, 0, raw, -1, wbuf, 8192) <= 0)
                return 0;
        }
    }

    if (exe_out && cap > 0)
        parse_config_value(wbuf, L"game", exe_out, cap);
    if (device_out && device_cap > 0)
        parse_config_value(wbuf, L"device_udid", device_out, device_cap);
    return (exe_out && cap > 0 && exe_out[0] != 0);
}

/* ================================================================== */
/* path resolution                                                    */
/* ================================================================== */

static int is_hex32(const wchar_t *s)
{
    int i;
    if (!s || wcslen(s) != 32) return 0;
    for (i = 0; i < 32; ++i) {
        wchar_t c = s[i];
        if (!((c >= L'0' && c <= L'9') ||
              (c >= L'a' && c <= L'f') ||
              (c >= L'A' && c <= L'F')))
            return 0;
    }
    return 1;
}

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
    wchar_t tmp[BIG_BUF];
    wchar_t p[BIG_BUF];

    if (why && whycap > 0) why[0] = 0;
    if (!out || cap <= 0) return 0;
    out[0] = 0;
    if (!raw) raw = L"";
    if (wcslen(raw) >= (size_t)(sizeof(tmp) / sizeof(tmp[0]))) {
        wcopy(why, whycap, L"路径过长。");
        return 0;
    }
    wcopy(tmp, (int)(sizeof(tmp) / sizeof(tmp[0])), raw);
    trim_w(tmp);
    if (!tmp[0]) {
        wcopy(why, whycap, L"路径为空。");
        return 0;
    }
    if (!make_full_path(tmp, p, (int)(sizeof(p) / sizeof(p[0])))) {
        wcopy(why, whycap, L"路径无效。");
        return 0;
    }

    if (is_dir(p)) {
        path_join(out, cap, p, SHIP_REL);
        if (is_file(out)) return 1;
        path_join(out, cap, p, SHIP_NAME);
        if (is_file(out)) return 1;
        wcopy(why, whycap,
              L"在这个目录下找不到 SilverPalace\\Binaries\\Win64\\"
              L"SilverPalaceClient-Win64-Shipping.exe。");
        out[0] = 0;
        return 0;
    }

    if (is_file(p)) {
        const wchar_t *base = path_basename(p);
        if (_wcsicmp(base, SHIP_NAME) == 0) {
            wcopy(out, cap, p);
            return 1;
        }
        if (_wcsicmp(base, SHELL_NAME) == 0) {
            wchar_t dir[BIG_BUF];
            wchar_t *slash;
            wcopy(dir, (int)(sizeof(dir) / sizeof(dir[0])), p);
            slash = wcsrchr(dir, L'\\');
            if (slash) *slash = 0;
            path_join(out, cap, dir, SHIP_REL);
            if (is_file(out)) return 1;
            wcopy(why, whycap, L"从 SilverPalaceClient.exe 推出的 Shipping 路径不存在：\r\n");
            if (why && whycap > 0) {
                int used = (int)wcslen(why);
                if (used < whycap - 1)
                    wcopy(why + used, whycap - used, out);
            }
            out[0] = 0;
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
    static const wchar_t marker[] =
        L"\\SilverPalace\\Binaries\\Win64\\SilverPalaceClient-Win64-Shipping.exe";
    wchar_t t[BIG_BUF];
    wchar_t *p;
    size_t marker_len = sizeof(marker) / sizeof(marker[0]) - 1;
    size_t root_len;

    if (!exe || !out || cap <= 0) return 0;
    if (wcslen(exe) >= (size_t)(sizeof(t) / sizeof(t[0]))) return 0;
    wcopy(t, (int)(sizeof(t) / sizeof(t[0])), exe);

    for (p = t; *p; ++p) {
        if (_wcsnicmp(p, marker, marker_len) == 0) {
            root_len = (size_t)(p - t);
            if (root_len == 0) return 0;
            if (root_len == 2 && t[1] == L':') {
                if (cap < 4) return 0;
                out[0] = t[0];
                out[1] = L':';
                out[2] = L'\\';
                out[3] = 0;
            } else {
                if (root_len >= (size_t)cap) return 0;
                memcpy(out, t, root_len * sizeof(wchar_t));
                out[root_len] = 0;
            }
            return is_dir(out);
        }
    }

    /* Fallback for a non-standard layout: go up four directories. */
    {
        int i;
        for (i = 0; i < 4; ++i) {
            wchar_t *s = wcsrchr(t, L'\\');
            if (!s || s == t) return 0;
            if (s == t + 2 && t[1] == L':') {
                if (i != 3) return 0;  /* too shallow for the expected layout */
                s[1] = 0;              /* keep "X:\\" */
            } else {
                *s = 0;
            }
        }
        if (!t[0] || !is_dir(t)) return 0;
        wcopy(out, cap, t);
        return 1;
    }
}

/* ================================================================== */
/* game start                                                         */
/* ================================================================== */

/* Returns the escaped length, or -1 if the destination is too small. */
static int json_escape(const char *src, char *dst, int cap)
{
    static const char hex[] = "0123456789abcdef";
    int n = 0;

    if (!dst || cap <= 0) return -1;
    for (; *src; ++src) {
        unsigned char c = (unsigned char)*src;
        int need;
        if (c == '\\' || c == '"' || c == '\b' || c == '\f' ||
            c == '\n' || c == '\r' || c == '\t')
            need = 2;
        else if (c < 0x20)
            need = 6;
        else
            need = 1;
        if (n + need >= cap) return -1;
        switch (c) {
        case '\\': dst[n++] = '\\'; dst[n++] = '\\'; break;
        case '"':  dst[n++] = '\\'; dst[n++] = '"'; break;
        case '\b': dst[n++] = '\\'; dst[n++] = 'b'; break;
        case '\f': dst[n++] = '\\'; dst[n++] = 'f'; break;
        case '\n': dst[n++] = '\\'; dst[n++] = 'n'; break;
        case '\r': dst[n++] = '\\'; dst[n++] = 'r'; break;
        case '\t': dst[n++] = '\\'; dst[n++] = 't'; break;
        default:
            if (c < 0x20) {
                dst[n++] = '\\'; dst[n++] = 'u'; dst[n++] = '0'; dst[n++] = '0';
                dst[n++] = hex[(c >> 4) & 0xF];
                dst[n++] = hex[c & 0xF];
            } else {
                dst[n++] = (char)c;
            }
            break;
        }
    }
    dst[n] = 0;
    return n;
}

static int random_hex(char *out, int bytes)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char buf[64];
    int i;

    if (bytes <= 0 || bytes > (int)sizeof(buf)) return 0;
    if (BCryptGenRandom(NULL, buf, (ULONG)bytes,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return 0;
    for (i = 0; i < bytes; ++i) {
        out[i * 2]     = hex[buf[i] >> 4];
        out[i * 2 + 1] = hex[buf[i] & 0x0F];
    }
    out[bytes * 2] = 0;
    return 1;
}

static int start_game(const wchar_t *ship_exe, const wchar_t *game_dir,
                      const char *device_udid, DWORD *game_exit_code,
                      wchar_t *err, int errcap)
{
    char game_utf8[BIG_BUF * 2];
    char json_game[BIG_BUF * 3];
    char json[SECTION_SIZE];
    char section_name[64];
    char ticket[256];
    char click_id[64];
    char id_a[64], id_b[64], id_c[64];
    char key_arg[512];
    unsigned char key[32], iv[32];
    unsigned char plain[SECTION_SIZE];
    unsigned char cipher[SECTION_SIZE];
    char payload[SECTION_SIZE + 1];
    char name_plain[128], name_cipher[128];
    wchar_t win64_dir[BIG_BUF];
    wchar_t cmdline[BIG_BUF + 256];
    int key_len, iv_len, plain_len, cipher_len, payload_len;
    int i, pad, name_len, name_pad, n, attempt;
    HANDLE hmap = NULL;
    void *view = NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t *slash;
    DWORD exit_code = 1;
    DWORD wait_result;
    int ok = 0;

    if (err && errcap > 0) err[0] = 0;

    if (wide_to_utf8(game_dir, game_utf8, (int)sizeof(game_utf8)) < 0) {
        wcopy(err, errcap, L"游戏目录转 UTF-8 失败。");
        return 0;
    }

    key_len = b64_decode(KEY_B64, key, (int)sizeof(key));
    iv_len  = b64_decode(IV_B64,  iv,  (int)sizeof(iv));
    if (key_len != 24 || iv_len != 16) {
        wcopy(err, errcap, L"内置密钥长度异常。");
        return 0;
    }

    if (!random_hex(id_a, 16) || !random_hex(id_b, 16) || !random_hex(id_c, 16)) {
        wcopy(err, errcap, L"随机数生成失败。");
        return 0;
    }

    /* Retry if another process already owns the generated section name. */
    for (attempt = 0; attempt < 16; ++attempt) {
        if (attempt > 0 && !random_hex(id_a, 16)) {
            wcopy(err, errcap, L"随机数生成失败。");
            return 0;
        }
        n = snprintf(section_name, sizeof(section_name), "SilverPalace_%s", id_a);
        if (n < 0 || n >= (int)sizeof(section_name)) {
            wcopy(err, errcap, L"构造共享内存名失败。");
            return 0;
        }
        SetLastError(0);
        hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                  0, SECTION_SIZE, section_name);
        if (!hmap) {
            wfmt(err, errcap, L"CreateFileMapping 失败（%lu）。", GetLastError());
            return 0;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) break;
        CloseHandle(hmap);
        hmap = NULL;
    }
    if (!hmap) {
        wcopy(err, errcap, L"无法创建唯一的共享内存名。");
        return 0;
    }

    /* Ticket must be exactly five "|" separated fields, the last one being
       the literal key text -- that is what the final check compares against. */
    n = snprintf(ticket, sizeof(ticket), "%lu|%s|%s|%s|%s",
                 (unsigned long)time(NULL), id_a, id_b, id_c, TICKET_TAIL);
    if (n < 0 || n >= (int)sizeof(ticket)) {
        wcopy(err, errcap, L"构造 Ticket 失败。");
        goto cleanup;
    }
    n = snprintf(click_id, sizeof(click_id), "%s", id_b);
    if (n < 0 || n >= (int)sizeof(click_id)) {
        wcopy(err, errcap, L"构造 ClickId 失败。");
        goto cleanup;
    }

    if (json_escape(game_utf8, json_game, (int)sizeof(json_game)) < 0) {
        wcopy(err, errcap, L"游戏路径过长，无法写入 JSON。");
        goto cleanup;
    }
    n = snprintf(json, sizeof(json),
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
        json_game, ticket, device_udid, click_id);
    if (n < 0 || n >= (int)sizeof(json)) {
        wcopy(err, errcap, L"共享内存载荷过大。");
        goto cleanup;
    }
    plain_len = n;
    if (plain_len > MAX_JSON) {
        wcopy(err, errcap, L"共享内存载荷过大。");
        goto cleanup;
    }

    memcpy(plain, json, (size_t)plain_len);
    pad = 16 - (plain_len % 16);
    for (i = 0; i < pad; ++i)
        plain[plain_len + i] = (unsigned char)pad;
    plain_len += pad;

    cipher_len = aes_cbc_encrypt(key, key_len, iv, plain, plain_len,
                                 cipher, (int)sizeof(cipher));
    if (cipher_len <= 0) {
        wcopy(err, errcap, L"AES 加密失败。");
        goto cleanup;
    }
    payload_len = b64_encode(cipher, cipher_len, payload, (int)sizeof(payload));
    if (payload_len <= 0 || payload_len > SECTION_SIZE) {
        wcopy(err, errcap, L"编码后的载荷放不进共享内存。");
        goto cleanup;
    }

    view = MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, SECTION_SIZE);
    if (!view) {
        wfmt(err, errcap, L"MapViewOfFile 失败（%lu）。", GetLastError());
        goto cleanup;
    }
    ZeroMemory(view, SECTION_SIZE);
    memcpy(view, payload, (size_t)payload_len);

    /* -Key is base64(AES(section name)) */
    name_len = (int)strlen(section_name);
    name_pad = 16 - (name_len % 16);
    if (name_len + name_pad > (int)sizeof(name_plain)) {
        wcopy(err, errcap, L"构造 -Key 参数失败。");
        goto cleanup;
    }
    memcpy(name_plain, section_name, (size_t)name_len);
    for (i = 0; i < name_pad; ++i) name_plain[name_len + i] = (char)name_pad;
    name_len += name_pad;

    i = aes_cbc_encrypt(key, key_len, iv, (unsigned char *)name_plain, name_len,
                        (unsigned char *)name_cipher, (int)sizeof(name_cipher));
    if (i <= 0 || b64_encode((unsigned char *)name_cipher, i, key_arg,
                             (int)sizeof(key_arg)) <= 0) {
        wcopy(err, errcap, L"构造 -Key 参数失败。");
        goto cleanup;
    }

    /* cwd = ...\Binaries\Win64 */
    wcopy(win64_dir, (int)(sizeof(win64_dir) / sizeof(win64_dir[0])), ship_exe);
    slash = wcsrchr(win64_dir, L'\\');
    if (slash) *slash = 0;

    wfmt(cmdline, (int)(sizeof(cmdline) / sizeof(cmdline[0])),
         L"\"%s\" SilverPalace -Key=%hs", ship_exe, key_arg);
    if (wcslen(cmdline) >= (sizeof(cmdline) / sizeof(cmdline[0])) - 1) {
        wcopy(err, errcap, L"命令行过长。");
        goto cleanup;
    }

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL,
                        win64_dir, &si, &pi)) {
        wfmt(err, errcap, L"CreateProcess 失败（%lu）。", GetLastError());
        goto cleanup;
    }
    CloseHandle(pi.hThread);

    wait_result = WaitForSingleObject(pi.hProcess, INFINITE);
    if (wait_result != WAIT_OBJECT_0) {
        wfmt(err, errcap, L"等待游戏进程失败（%lu）。", GetLastError());
        CloseHandle(pi.hProcess);
        goto cleanup;
    }
    if (!GetExitCodeProcess(pi.hProcess, &exit_code)) {
        wfmt(err, errcap, L"获取游戏退出码失败（%lu）。", GetLastError());
        CloseHandle(pi.hProcess);
        goto cleanup;
    }
    CloseHandle(pi.hProcess);
    ok = 1;

cleanup:
    if (view) UnmapViewOfFile(view);
    if (hmap) CloseHandle(hmap);
    if (ok && game_exit_code) *game_exit_code = exit_code;
    return ok;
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

static void print_usage(void)
{
    out_w(L"  用法:\r\n");
    out_w(L"    SilverPalaceQuickLaunch.exe              用配置启动（无配置则询问）\r\n");
    out_w(L"    SilverPalaceQuickLaunch.exe -c           重新配置游戏路径\r\n");
    out_w(L"    SilverPalaceQuickLaunch.exe -set <路径>  直接写入配置，不启动\r\n");
    out_w(L"    SilverPalaceQuickLaunch.exe <路径>       用指定路径启动并保存\r\n");
    out_w(L"    SilverPalaceQuickLaunch.exe -h           显示帮助\r\n");
    out_w(L"  别名: --config, --set, --path, /config, /?\r\n");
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
                        const wchar_t *intro, const wchar_t *device_udid)
{
    wchar_t line[BIG_BUF];
    wchar_t why[512];
    wchar_t cfg[BIG_BUF];
    int i;

    print_banner();
    out_w(L"  ");
    out_w(intro ? intro : L"首次运行，需要记录游戏位置。");
    out_w(L"\r\n\r\n");
    print_help_text();

    for (i = 0; i < attempts; ++i) {
        out_w(L"  游戏路径: ");
        if (!read_line_w(line, (int)(sizeof(line) / sizeof(line[0]))) || !line[0]) {
            out_w(L"\r\n");
            out_w(L"  没有输入，已取消。\r\n");
            return 0;
        }
        out_w(L"\r\n");

        if (resolve_shipping_exe(line, ship_out, cap, why, 512)) {
            if (!config_save(ship_out, device_udid)) {
                out_w(L"  警告: 配置文件写入失败，本次仍会启动，但下次还需要重新输入。\r\n");
            } else if (config_path(cfg, (int)(sizeof(cfg) / sizeof(cfg[0])))) {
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

int wmain(int argc, wchar_t **argv)
{
    wchar_t ship_exe[BIG_BUF];
    wchar_t game_dir[BIG_BUF];
    wchar_t device_w[64];
    char device_a[64];
    wchar_t err[1024];
    wchar_t why[512];
    wchar_t cfg[BIG_BUF];
    wchar_t cli_path[BIG_BUF];
    int have_cli_path = 0;
    int force_config = 0;
    int set_only = 0;
    int have_ship = 0;
    int interactive = 0;
    int stale = 0;
    int need_save = 0;
    int i;
    DWORD game_exit = 0;

    ship_exe[0] = 0;
    game_dir[0] = 0;
    device_w[0] = 0;
    device_a[0] = 0;
    err[0] = 0;
    why[0] = 0;
    cfg[0] = 0;
    cli_path[0] = 0;

    for (i = 1; i < argc; ++i) {
        const wchar_t *a = argv[i];

        if (_wcsicmp(a, L"-h") == 0 || _wcsicmp(a, L"--help") == 0 ||
            _wcsicmp(a, L"/?") == 0) {
            setup_console();
            print_banner();
            print_usage();
            return 0;
        }
        if (_wcsicmp(a, L"-c") == 0 || _wcsicmp(a, L"--config") == 0 ||
            _wcsicmp(a, L"/config") == 0) {
            force_config = 1;
            continue;
        }
        if (_wcsicmp(a, L"-set") == 0 || _wcsicmp(a, L"--set") == 0 ||
            _wcsicmp(a, L"--path") == 0) {
            if (i + 1 >= argc || !argv[i + 1][0]) {
                setup_console();
                out_fmt(L"[错误] 缺少路径参数：%s <路径>\r\n", a);
                return 1;
            }
            wcopy(cli_path, (int)(sizeof(cli_path) / sizeof(cli_path[0])), argv[++i]);
            have_cli_path = 1;
            set_only = 1;
            continue;
        }
        if (a[0] == L'-' || a[0] == L'/') {
            setup_console();
            out_fmt(L"[错误] 未知参数：%s\r\n", a);
            out_w(L"  使用 -h 查看帮助。\r\n");
            return 1;
        }
        if (have_cli_path) {
            setup_console();
            out_w(L"[错误] 只能指定一个路径。\r\n");
            return 1;
        }
        wcopy(cli_path, (int)(sizeof(cli_path) / sizeof(cli_path[0])), a);
        have_cli_path = 1;
    }

    if (force_config && have_cli_path) {
        setup_console();
        out_w(L"[错误] -c 不能与路径参数同时使用。\r\n");
        return 1;
    }

    /* Read the config once: it stores both the game path and the stable device id. */
    {
        wchar_t stored[BIG_BUF];
        int have_game;
        stored[0] = 0;
        have_game = config_load(stored, (int)(sizeof(stored) / sizeof(stored[0])),
                                device_w, (int)(sizeof(device_w) / sizeof(device_w[0])));
        if (is_hex32(device_w)) {
            if (wide_to_utf8(device_w, device_a, (int)sizeof(device_a)) < 0)
                device_a[0] = 0;
        } else {
            device_w[0] = 0;
        }
        if (!force_config && !have_cli_path) {
            if (have_game && resolve_shipping_exe(stored, ship_exe,
                    (int)(sizeof(ship_exe) / sizeof(ship_exe[0])), why, 512)) {
                have_ship = 1;
            } else {
                interactive = 1;
                stale = have_game ? 1 : 0;
            }
        }
    }
    if (force_config) interactive = 1;

    if (!is_hex32(device_w)) {
        if (!random_hex(device_a, 16)) {
            setup_console();
            out_fmt(L"[错误] 随机数生成失败。\r\n");
            return 1;
        }
        ascii_to_wide(device_a, device_w, (int)(sizeof(device_w) / sizeof(device_w[0])));
        need_save = 1;
    }

    if (have_cli_path) {
        if (!resolve_shipping_exe(cli_path, ship_exe,
                (int)(sizeof(ship_exe) / sizeof(ship_exe[0])), why, 512)) {
            setup_console();
            out_fmt(L"[错误] %s\r\n", why);
            return 1;
        }
        have_ship = 1;
        if (set_only) {
            if (!config_save(ship_exe, device_w)) {
                setup_console();
                if (config_path(cfg, (int)(sizeof(cfg) / sizeof(cfg[0]))))
                    out_fmt(L"[错误] 配置文件写入失败：%s\r\n", cfg);
                else
                    out_w(L"[错误] 配置文件写入失败。\r\n");
                return 1;
            }
            setup_console();
            if (config_path(cfg, (int)(sizeof(cfg) / sizeof(cfg[0]))))
                out_fmt(L"配置已保存: %s\r\n", cfg);
            out_fmt(L"游戏程序: %s\r\n", ship_exe);
            return 0;
        }
        need_save = 1;
    }

    if (!have_ship) {
        setup_console();
        if (!g_have_console) {
            report_error(L"找不到可用的游戏路径，且无法打开命令行窗口进行配置。\r\n"
                         L"请删除配置文件后重新运行，或使用 -c 参数。");
            return 1;
        }
        if (!ask_for_path(ship_exe, (int)(sizeof(ship_exe) / sizeof(ship_exe[0])), 5,
                          force_config ? L"重新配置游戏路径。"
                                       : (stale ? L"配置文件里的游戏路径已失效，请重新指定。" : NULL),
                          device_w)) {
            out_w(L"\r\n  按回车键退出...\r\n");
            read_line_w(err, 16);
            return 1;
        }
        have_ship = 1;
        interactive = 1;
        need_save = 0;   /* ask_for_path already saved it */
    }

    if (need_save) {
        if (!config_save(ship_exe, device_w)) {
            if (interactive) {
                out_w(L"  警告: 配置文件写入失败，本次仍会启动，但下次还需要重新设置。\r\n");
            } else if (have_cli_path) {
                setup_console();
                out_fmt(L"[警告] 配置文件写入失败，本次仍会启动。\r\n");
            }
        }
    }

    if (!derive_game_dir(ship_exe, game_dir,
            (int)(sizeof(game_dir) / sizeof(game_dir[0])))) {
        {
            size_t used;
            wcopy(err, (int)(sizeof(err) / sizeof(err[0])),
                  L"无法从游戏程序路径推导出游戏根目录：\r\n");
            used = wcslen(err);
            if (used < sizeof(err) / sizeof(err[0]) - 1)
                wcopy(err + used, (int)(sizeof(err) / sizeof(err[0]) - used), ship_exe);
        }
        report_error(err);
        return 1;
    }

    if (interactive)
        out_w(L"  正在启动游戏...\r\n");

    /* Release the console before the game window shows up, so the first run
       looks exactly like every later run: no extra window. */
    if (interactive && g_have_console) {
        if (g_own_out && g_out && g_out != INVALID_HANDLE_VALUE) CloseHandle(g_out);
        if (g_own_in && g_in && g_in != INVALID_HANDLE_VALUE) CloseHandle(g_in);
        g_out = INVALID_HANDLE_VALUE;
        g_in = INVALID_HANDLE_VALUE;
        FreeConsole();
        g_have_console = 0;
        g_console_owned = 0;
        g_console_ready = 0;
    }

    if (!start_game(ship_exe, game_dir, device_a, &game_exit, err,
                    (int)(sizeof(err) / sizeof(err[0])))) {
        if (stdio_redirected()) {
            setup_console();
            out_w(L"[错误] ");
            out_w(err);
            out_w(L"\r\n");
        } else {
            MessageBoxW(NULL, err, APP_TITLE, MB_ICONERROR | MB_OK);
        }
        return 1;
    }
    return (int)game_exit;
}
