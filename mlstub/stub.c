/*
 * mlstub.c — Lightweight MyLocker Launcher Stub (zero secrets).
 *
 * Placed at the original path of a locked standalone `.exe`, with a 24-byte
 * overlay appended at EOF:
 *     "MLSTUB\0\0" (8 bytes) || item_id (16 raw bytes)
 *
 * When double-clicked:
 *   1. Reads its own overlay `item_id`, full path, current directory, and args.
 *   2. Connects to the current user's Named Pipe:
 *        \\.\pipe\MyLocker-Launcher-<USER_SID>
 *   3. Sends a length-prefixed JSON launch request.
 *   4. If MyLocker is unlocked with the USB key present, MyLocker spawns the
 *      real encrypted executable directly from the WinFsp VFS mount and replies
 *      {"ok": true}. Otherwise, displays a native Windows dialog explaining
 *      that the application is locked by MyLocker.
 */

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STUB_MAGIC "MLSTUB\0\0"
#define STUB_OVERLAY_LEN 24
#define MAX_IPC_MSG 65536

static void show_locked_msg(const wchar_t *msg) {
    MessageBoxW(
        NULL,
        msg ? msg : L"Bu uygulama MyLocker ile kilitlidir.\n\nÇalıştırmak için MyLocker'ı açın ve USB anahtarınızı takın.",
        L"MyLocker — Uygulama Kilitli",
        MB_OK | MB_ICONWARNING
    );
}

static int read_overlay_item_id(const wchar_t *self_path, char out_hex[33]) {
    HANDLE hFile = CreateFileW(self_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return 0;

    LARGE_INTEGER fsize;
    if (!GetFileSizeEx(hFile, &fsize) || fsize.QuadPart < STUB_OVERLAY_LEN) {
        CloseHandle(hFile);
        return 0;
    }

    LARGE_INTEGER seekPos;
    seekPos.QuadPart = fsize.QuadPart - STUB_OVERLAY_LEN;
    if (!SetFilePointerEx(hFile, seekPos, NULL, FILE_BEGIN)) {
        CloseHandle(hFile);
        return 0;
    }

    uint8_t tail[STUB_OVERLAY_LEN];
    DWORD nRead = 0;
    BOOL ok = ReadFile(hFile, tail, STUB_OVERLAY_LEN, &nRead, NULL);
    CloseHandle(hFile);
    if (!ok || nRead != STUB_OVERLAY_LEN) return 0;
    if (memcmp(tail, STUB_MAGIC, 8) != 0) return 0;

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        out_hex[i * 2]     = hex[(tail[8 + i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex[tail[8 + i] & 0x0F];
    }
    out_hex[32] = '\0';
    return 1;
}

static int get_current_user_sid(wchar_t *buf, size_t cap) {
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return 0;

    DWORD needed = 0;
    GetTokenInformation(hToken, TokenUser, NULL, 0, &needed);
    if (needed == 0) {
        CloseHandle(hToken);
        return 0;
    }

    PTOKEN_USER pUser = (PTOKEN_USER)HeapAlloc(GetProcessHeap(), 0, needed);
    if (!pUser) {
        CloseHandle(hToken);
        return 0;
    }

    int ok = 0;
    if (GetTokenInformation(hToken, TokenUser, pUser, needed, &needed)) {
        LPWSTR sidStr = NULL;
        if (ConvertSidToStringSidW(pUser->User.Sid, &sidStr)) {
            wcsncpy(buf, sidStr, cap - 1);
            buf[cap - 1] = L'\0';
            LocalFree(sidStr);
            ok = 1;
        }
    }

    HeapFree(GetProcessHeap(), 0, pUser);
    CloseHandle(hToken);
    return ok;
}

static char *wide_to_utf8(const wchar_t *w) {
    if (!w) return NULL;
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (len <= 0) return NULL;
    char *out = (char *)malloc((size_t)len);
    if (!out) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out, len, NULL, NULL);
    return out;
}

static wchar_t *utf8_to_wide(const char *s) {
    if (!s) return NULL;
    int len = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (len <= 0) return NULL;
    wchar_t *out = (wchar_t *)malloc((size_t)len * sizeof(wchar_t));
    if (!out) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, out, len);
    return out;
}

static size_t json_escape(const char *src, char *dst, size_t dst_cap) {
    size_t j = 0;
    if (!src) {
        if (dst_cap > 0) dst[0] = '\0';
        return 0;
    }
    for (size_t i = 0; src[i] != '\0' && j + 6 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            dst[j++] = '\\'; dst[j++] = 'n';
        } else if (c == '\r') {
            dst[j++] = '\\'; dst[j++] = 'r';
        } else if (c == '\t') {
            dst[j++] = '\\'; dst[j++] = 't';
        } else if (c < 0x20) {
            j += (size_t)snprintf(dst + j, dst_cap - j, "\\u%04x", c);
        } else {
            dst[j++] = (char)c;
        }
    }
    if (dst_cap > 0) dst[j] = '\0';
    return j;
}

static const wchar_t *skip_exe_arg(const wchar_t *cmdline) {
    if (!cmdline) return L"";
    const wchar_t *p = cmdline;
    while (*p == L' ' || *p == L'\t') p++;
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"') p++;
        if (*p == L'"') p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t') p++;
    }
    while (*p == L' ' || *p == L'\t') p++;
    return p;
}

static int read_exact_pipe(HANDLE hPipe, void *buf, DWORD len) {
    uint8_t *p = (uint8_t *)buf;
    DWORD got = 0;
    while (got < len) {
        DWORD n = 0;
        if (!ReadFile(hPipe, p + got, len - got, &n, NULL) || n == 0) return 0;
        got += n;
    }
    return 1;
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow) {
    (void)hInst; (void)hPrev; (void)lpCmd; (void)nShow;

    wchar_t self_path[MAX_PATH * 4];
    DWORD plen = GetModuleFileNameW(NULL, self_path, (DWORD)(sizeof(self_path) / sizeof(wchar_t)));
    if (plen == 0) {
        show_locked_msg(NULL);
        return 1;
    }

    char item_id[33] = {0};
    read_overlay_item_id(self_path, item_id);

    wchar_t cwd_w[MAX_PATH * 4];
    if (!GetCurrentDirectoryW((DWORD)(sizeof(cwd_w) / sizeof(wchar_t)), cwd_w)) {
        cwd_w[0] = L'\0';
    }

    const wchar_t *args_w = skip_exe_arg(GetCommandLineW());

    wchar_t sid_w[256];
    if (!get_current_user_sid(sid_w, sizeof(sid_w) / sizeof(wchar_t))) {
        show_locked_msg(NULL);
        return 1;
    }

    wchar_t pipe_name[512];
    const wchar_t *prefix = L"\\\\.\\pipe\\MyLocker-Launcher-";
    wcsncpy(pipe_name, prefix, (sizeof(pipe_name) / sizeof(wchar_t)) - 1);
    pipe_name[(sizeof(pipe_name) / sizeof(wchar_t)) - 1] = L'\0';
    wcsncat(pipe_name, sid_w, (sizeof(pipe_name) / sizeof(wchar_t)) - wcslen(pipe_name) - 1);

    HANDLE hPipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hPipe == INVALID_HANDLE_VALUE) {
        show_locked_msg(NULL);
        return 1;
    }

    char *self_u8 = wide_to_utf8(self_path);
    char *cwd_u8  = wide_to_utf8(cwd_w);
    char *args_u8 = wide_to_utf8(args_w);

    char esc_path[8192], esc_cwd[8192], esc_args[8192];
    json_escape(self_u8, esc_path, sizeof(esc_path));
    json_escape(cwd_u8,  esc_cwd,  sizeof(esc_cwd));
    json_escape(args_u8, esc_args, sizeof(esc_args));

    free(self_u8);
    free(cwd_u8);
    free(args_u8);

    char *req = (char *)malloc(32768);
    if (!req) {
        CloseHandle(hPipe);
        return 1;
    }

    int req_len = snprintf(
        req, 32768,
        "{\"item_id\":\"%s\",\"stub_path\":\"%s\",\"cwd\":\"%s\",\"args\":\"%s\"}",
        item_id, esc_path, esc_cwd, esc_args
    );
    if (req_len <= 0 || req_len >= 32768) {
        free(req);
        CloseHandle(hPipe);
        show_locked_msg(NULL);
        return 1;
    }

    uint32_t frame_len = (uint32_t)req_len;
    DWORD written = 0;
    BOOL w1 = WriteFile(hPipe, &frame_len, 4, &written, NULL);
    BOOL w2 = w1 && WriteFile(hPipe, req, frame_len, &written, NULL);
    free(req);

    if (!w2) {
        CloseHandle(hPipe);
        show_locked_msg(NULL);
        return 1;
    }

    uint32_t resp_len = 0;
    if (!read_exact_pipe(hPipe, &resp_len, 4) || resp_len == 0 || resp_len > MAX_IPC_MSG) {
        CloseHandle(hPipe);
        show_locked_msg(NULL);
        return 1;
    }

    char *resp = (char *)malloc(resp_len + 1);
    if (!resp) {
        CloseHandle(hPipe);
        return 1;
    }
    if (!read_exact_pipe(hPipe, resp, resp_len)) {
        free(resp);
        CloseHandle(hPipe);
        show_locked_msg(NULL);
        return 1;
    }
    resp[resp_len] = '\0';
    CloseHandle(hPipe);

    int launched = (strstr(resp, "\"ok\": true") != NULL || strstr(resp, "\"ok\":true") != NULL);
    if (!launched) {
        // Try extracting "message":"..."
        const char *m = strstr(resp, "\"message\"");
        wchar_t *wmsg = NULL;
        if (m) {
            const char *q1 = strchr(m + 9, '"');
            if (q1) {
                q1++;
                const char *q2 = strchr(q1, '"');
                if (q2 && q2 > q1) {
                    size_t mlen = (size_t)(q2 - q1);
                    char *mbuf = (char *)malloc(mlen + 1);
                    if (mbuf) {
                        memcpy(mbuf, q1, mlen);
                        mbuf[mlen] = '\0';
                        wmsg = utf8_to_wide(mbuf);
                        free(mbuf);
                    }
                }
            }
        }
        show_locked_msg(wmsg);
        free(wmsg);
        free(resp);
        return 1;
    }

    free(resp);
    return 0;
}
