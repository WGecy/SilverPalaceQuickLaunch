/*
 * SilverPalaceQuickLaunch - Silver Palace direct launcher
 *
 * Bypasses SilverPalaceLauncherCN by reproducing exactly what the official
 * launcher passes to the game on startup:
 *
 *   1. a shared memory section named  SilverPalace_<32 hex chars>, 0x800 bytes
 *      containing  base64( AES-CBC(KEY, IV) + PKCS7( JSON ) )
 *   2. command line   "<Shipping.exe>" SilverPalace -Key=<base64(AES(section name))>
 *
 * The game (LuaBoot/LuaApp.lua -> DetectWindowsLauncher) calls
 * UWindowsLauncherExt:VerifyLaunchToken().  If it returns false the script calls
 * ExitGame(), which is the "instant crash" people see when starting the game
 * without the launcher.  VerifyLaunchToken decrypts the Ticket out of the shared
 * memory JSON and requires it to be five "|" separated fields whose last field is
 * the literal key text below.
 *
 * Build:  gcc -O2 -o SilverPalaceQuickLaunch.exe src\dlauncher.c -lbcrypt
 * Usage:  SilverPalaceQuickLaunch.exe ["<game dir>"]
 */

#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SECTION_SIZE  0x800
#define MAX_PAYLOAD   (SECTION_SIZE - 1)

/* Hardcoded crypto material shared by the launcher and the game. */
static const char *KEY_B64  = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo";
static const char *IV_B64   = "MWFPUkZnNXRDMkFUNU1CTQ==";
static const char *TICKET_TAIL = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo";

/* ------------------------------------------------------------------ */
/* base64                                                              */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* AES-CBC + PKCS7 (CNG / bcrypt.dll, ships with Windows)              */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static void json_escape(const char *src, char *dst, int cap)
{
    int n = 0;
    for (; *src && n < cap - 2; ++src) {
        if (*src == '\\' || *src == '"') { dst[n++] = '\\'; dst[n++] = *src; }
        else if (*src == '\n')            { dst[n++] = '\\'; dst[n++] = 'n'; }
        else if ((unsigned char)*src >= 0x20) dst[n++] = *src;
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

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    char game_dir[MAX_PATH];
    char win64_dir[MAX_PATH];
    char ship_exe[MAX_PATH];
    char section_name[128];
    char ticket[512];
    char click_id[64];
    char id_a[64], id_b[64], id_c[64];
    char json[2048];
    char json_game[MAX_PATH * 2];
    char json_ticket[1024];
    char key_arg[512];
    char cmdline[4096];
    unsigned char key[32], iv[32];
    int key_len, iv_len;
    unsigned char plain[SECTION_SIZE];
    unsigned char cipher[SECTION_SIZE];
    char payload[SECTION_SIZE];
    int plain_len, cipher_len, payload_len;
    HANDLE hmap;
    void *view;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD exit_code = 0;
    int pad, i;

    /* --- resolve game directory ------------------------------------ */
    if (argc > 1) {
        lstrcpynA(game_dir, argv[1], MAX_PATH);
    } else {
        const char *env = getenv("SILVERPALACE_DIR");
        if (env && *env) lstrcpynA(game_dir, env, MAX_PATH);
        else             lstrcpynA(game_dir, "D:\\Games\\SilverPalaceGames\\Silver Palace", MAX_PATH);
    }
    while (*game_dir && game_dir[strlen(game_dir) - 1] == '\\')
        game_dir[strlen(game_dir) - 1] = '\0';

    wsprintfA(win64_dir, "%s\\SilverPalace\\Binaries\\Win64", game_dir);
    wsprintfA(ship_exe,  "%s\\SilverPalaceClient-Win64-Shipping.exe", win64_dir);
    if (GetFileAttributesA(ship_exe) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "ERROR: game executable not found:\n  %s\n", ship_exe);
        fprintf(stderr, "Usage: %s \"<game dir>\"\n", argv[0]);
        return 1;
    }

    key_len = b64_decode(KEY_B64, key, sizeof(key));
    iv_len  = b64_decode(IV_B64,  iv,  sizeof(iv));
    if (key_len != 24 || iv_len != 16) {
        fprintf(stderr, "ERROR: unexpected key/iv length (%d/%d)\n", key_len, iv_len);
        return 1;
    }

    srand((unsigned)time(NULL) ^ GetTickCount());
    random_hex(id_a, 16);
    random_hex(id_b, 16);
    random_hex(id_c, 16);

    wsprintfA(section_name, "SilverPalace_%s", id_a);
    lstrcpynA(click_id, id_b, sizeof(click_id));

    /* Ticket must be exactly five "|" separated fields, the last one being
       the literal key text -- that is what the final check in the game
       compares against. */
    wsprintfA(ticket, "%lu|%s|%s|%s|%s",
              (unsigned long)time(NULL), id_a, id_b, id_c, TICKET_TAIL);

    json_escape(game_dir, json_game, sizeof(json_game));
    json_escape(ticket,   json_ticket, sizeof(json_ticket));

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
        json_game, json_ticket, id_c, click_id);

    plain_len = (int)strlen(json);
    if (plain_len + 16 > (int)sizeof(plain)) {
        fprintf(stderr, "ERROR: JSON payload too large (%d bytes)\n", plain_len);
        return 1;
    }
    memcpy(plain, json, plain_len);

    /* PKCS7 */
    pad = 16 - (plain_len % 16);
    for (i = 0; i < pad; ++i) plain[plain_len + i] = (unsigned char)pad;
    plain_len += pad;

    cipher_len = aes_cbc_encrypt(key, key_len, iv, plain, plain_len,
                                 cipher, sizeof(cipher));
    if (cipher_len <= 0) {
        fprintf(stderr, "ERROR: AES encryption failed\n");
        return 1;
    }
    payload_len = b64_encode(cipher, cipher_len, payload, sizeof(payload));
    if (payload_len <= 0 || payload_len > MAX_PAYLOAD) {
        fprintf(stderr, "ERROR: encoded payload does not fit (%d bytes)\n", payload_len);
        return 1;
    }

    /* --- create and fill the shared memory section ----------------- */
    hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                              0, SECTION_SIZE, section_name);
    if (!hmap) {
        fprintf(stderr, "ERROR: CreateFileMapping failed (%lu)\n", GetLastError());
        return 1;
    }
    view = MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, SECTION_SIZE);
    if (!view) {
        fprintf(stderr, "ERROR: MapViewOfFile failed (%lu)\n", GetLastError());
        CloseHandle(hmap);
        return 1;
    }
    ZeroMemory(view, SECTION_SIZE);
    memcpy(view, payload, payload_len);

    /* --- -Key is base64(AES(section name)) ------------------------- */
    {
        unsigned char name_plain[256], name_cipher[256];
        int name_len = (int)strlen(section_name);
        int name_pad = 16 - (name_len % 16);

        memcpy(name_plain, section_name, name_len);
        for (i = 0; i < name_pad; ++i) name_plain[name_len + i] = (unsigned char)name_pad;
        name_len += name_pad;

        i = aes_cbc_encrypt(key, key_len, iv, name_plain, name_len,
                            name_cipher, sizeof(name_cipher));
        if (i <= 0 || b64_encode(name_cipher, i, key_arg, sizeof(key_arg)) <= 0) {
            fprintf(stderr, "ERROR: failed to build -Key argument\n");
            UnmapViewOfFile(view);
            CloseHandle(hmap);
            return 1;
        }
    }

    printf("section : %s\n", section_name);
    printf("payload : %d bytes (base64)\n", payload_len);
    printf("exe     : %s\n", ship_exe);
    fflush(stdout);

    wsprintfA(cmdline, "\"%s\" SilverPalace -Key=%s", ship_exe, key_arg);

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL,
                        win64_dir, &si, &pi)) {
        fprintf(stderr, "ERROR: CreateProcess failed (%lu)\n", GetLastError());
        UnmapViewOfFile(view);
        CloseHandle(hmap);
        return 1;
    }

    printf("started : pid %lu\n", pi.dwProcessId);
    fflush(stdout);

    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    printf("exited  : 0x%08lX\n", exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    UnmapViewOfFile(view);
    CloseHandle(hmap);
    return 0;
}