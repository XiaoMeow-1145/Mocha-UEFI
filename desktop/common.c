#include "win32.h"

LPCWSTR log_filename = L"mocha-desktop.log";

void *memset(void *destination, int value, SIZE_T size) {
    BYTE *bytes = destination;
    while (size--) *bytes++ = (BYTE)value;
    return destination;
}

void *memcpy(void *destination, const void *source, SIZE_T size) {
    BYTE *out = destination;
    const BYTE *in = source;
    while (size--) *out++ = *in++;
    return destination;
}

SIZE_T wlen(LPCWSTR text) {
    SIZE_T length = 0;
    while (text[length]) ++length;
    return length;
}

BOOL wcopy(LPWSTR out, UINT capacity, LPCWSTR text) {
    SIZE_T length = wlen(text);
    if (length >= capacity) return FALSE;
    memcpy(out, text, (length + 1) * sizeof(WCHAR));
    return TRUE;
}

BOOL wappend(LPWSTR out, UINT capacity, LPCWSTR text) {
    SIZE_T used = wlen(out);
    return used < capacity && wcopy(out + used, capacity - used, text);
}

BOOL wequal(LPCWSTR first, LPCWSTR second) {
    while (*first && *first == *second) { ++first; ++second; }
    return *first == *second;
}

void log_event(LPCWSTR event, DWORD value) {
    WCHAR path[300];
    char line[256];
    DWORD count, written;
    UINT length = 0;
    const char hex[] = "0123456789abcdef";
    while (*event && length < 220) {
        WCHAR next = *event++;
        line[length++] = next < 128 ? (char)next : '?';
    }
    line[length++] = ' ';
    line[length++] = '0';
    line[length++] = 'x';
    for (int shift = 28; shift >= 0; shift -= 4) line[length++] = hex[(value >> shift) & 15];
    line[length++] = '\r';
    line[length++] = '\n';
    count = GetTempPathW(260, path);
    if (!count || count >= 260 || !wappend(path, 300, log_filename)) return;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    SetFilePointer(file, 0, NULL, FILE_END);
    WriteFile(file, line, length, &written, NULL);
    CloseHandle(file);
}
