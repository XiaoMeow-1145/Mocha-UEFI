#ifndef MOCHA_LOG_UI_DATA_H
#define MOCHA_LOG_UI_DATA_H

/* Private to the single UI thread. No paths from user input. */
#define LU_ROWS 6
#define LU_BYTES (48u * 1024u)
#define LU_FOLDER BASE L"Logs"
#define LU_REPARSE 0x400u
#define LU_OPEN_REPARSE 0x00200000u
#define LU_BACKUP_SEMANTICS 0x02000000u
typedef struct {
    DWORD attributes; FILETIME created, accessed, written;
    DWORD volume, sizeHigh, sizeLow, links, indexHigh, indexLow;
} LuFileInfo;
_Static_assert(sizeof(LuFileInfo) == 52, "BY_HANDLE_FILE_INFORMATION ABI");
API BOOL __stdcall GetFileInformationByHandle(HANDLE, LuFileInfo *);
API INT __stdcall MultiByteToWideChar(UINT, DWORD, LPCSTR, INT, LPWSTR, INT);
API UINT __stdcall GetConsoleOutputCP(void);

static UINT lu_len(LPCWSTR s) { UINT n = 0; while (s[n]) ++n; return n; }
static BOOL lu_eq(LPCWSTR a, LPCWSTR b) {
    while (*a && *a == *b) { ++a; ++b; } return *a == *b;
}
static WCHAR lu_lower(WCHAR c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static BOOL lu_prefix_eq(LPCWSTR s, UINT len, LPCWSTR word) {
    if (lu_len(word) != len) return FALSE;
    for (UINT i = 0; i < len; ++i) if (lu_lower(s[i]) != word[i]) return FALSE;
    return TRUE;
}
static BOOL lu_name_ok(LPCWSTR s) {
    UINT n = 0, stem = 0;
    while (n < 260 && s[n]) {
        WCHAR c = s[n++];
        if (c < 32 || c == 127 || c == ':' || c == '/' || c == '\\' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') return FALSE;
    }
    if (n == 260 || n <= 4 || s[n-4] != '.' || lu_lower(s[n-3]) != 't' ||
        lu_lower(s[n-2]) != 'x' || lu_lower(s[n-1]) != 't') return FALSE;
    while (stem < n && s[stem] != '.') ++stem;
    while (stem && s[stem-1] == ' ') --stem;
    const LPCWSTR devices[] = {L"con", L"prn", L"aux", L"nul", L"conin$", L"conout$", L"clock$"};
    for (UINT i = 0; i < COUNT(devices); ++i) if (lu_prefix_eq(s,stem,devices[i])) return FALSE;
    if (stem == 4 && (lu_prefix_eq(s,3,L"com") || lu_prefix_eq(s,3,L"lpt"))) {
        WCHAR c = s[3];
        if ((c >= '0' && c <= '9') || c == 0xb9 || c == 0xb2 || c == 0xb3) return FALSE;
    }
    return TRUE;
}

/* Pin both directory components without share-delete and do not follow reparse points. */
static HANDLE lu_dir(LPCWSTR path) {
    HANDLE h = CreateFileW(path, 0x80 /* FILE_READ_ATTRIBUTES */, FILE_SHARE_READ|FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, LU_BACKUP_SEMANTICS|LU_OPEN_REPARSE, NULL);
    if (h != BAD) {
        LuFileInfo i;
        if (GetFileInformationByHandle(h,&i) && (i.attributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(i.attributes & LU_REPARSE)) return h;
        CloseHandle(h);
    }
    return BAD;
}
typedef struct { HANDLE base, logs; } LuDirs;
static BOOL lu_dirs(LuDirs *d) {
    d->base = lu_dir(L"X:\\MochaTriad");
    if (d->base == BAD) return FALSE;
    d->logs = lu_dir(LU_FOLDER);
    if (d->logs != BAD) return TRUE;
    CloseHandle(d->base); return FALSE;
}
static void lu_done(LuDirs *d) { CloseHandle(d->logs); CloseHandle(d->base); }

typedef struct { UINT count, shown; WCHAR names[LU_ROWS][260]; } LuPage;
/* Only the displayed page consumes memory. Each name is revalidated at open. */
static BOOL lu_scan(UINT first, UINT rows, LuPage *page) {
    page->count = page->shown = 0;
    if (!rows || rows > LU_ROWS) return FALSE;
    LuDirs d;
    if (!lu_dirs(&d)) return FALSE;
    WIN32_FIND_DATAW f;
    HANDLE search = FindFirstFileW(LOGS L"*.TXT", &f);
    BOOL ok;
    if (search == BAD) {
        DWORD err = GetLastError(); ok = err == 2 || err == 18;
    } else {
        do {
            if (!(f.attributes & (FILE_ATTRIBUTE_DIRECTORY|LU_REPARSE)) && lu_name_ok(f.name)) {
                UINT index = page->count++;
                if (index >= first && page->shown < rows)
                    wcopy(page->names[page->shown++], COUNT(page->names[0]), f.name);
            }
        } while (FindNextFileW(search, &f));
        ok = GetLastError() == 18; /* ERROR_NO_MORE_FILES, not an incomplete listing */
        FindClose(search);
    }
    lu_done(&d);
    if (!ok) page->count = page->shown = 0;
    return ok;
}

typedef enum { LU_AUTO, LU_UTF8, LU_LE, LU_BE } LuEncoding;
typedef struct { DWORD n, start; LuEncoding enc; } LuSnapshot;
static BYTE lu_bytes[LU_BYTES], lu_saved[LU_BYTES];
static WCHAR lu_wide[LU_BYTES+1], lu_text[2*LU_BYTES+1];
static LuSnapshot lu_last;
static BOOL lu_cached;

static BOOL lu_read_at(HANDLE h, BYTE *dst, DWORD wanted, DWORD *read) {
    *read = 0;
    while (*read < wanted) {
        DWORD got = 0;
        if (!ReadFile(h,dst+*read,wanted-*read,&got,NULL) || got > wanted-*read) return FALSE;
        if (!got) break; /* The writer may have truncated the file. */
        *read += got;
    }
    return TRUE;
}

/* Base encoding comes from byte zero even if only the tail is displayed. */
static BOOL lu_snapshot(LPCWSTR name, LuSnapshot *s) {
    if (!lu_name_ok(name)) return FALSE;
    WCHAR path[300];
    if (!wcopy(path, COUNT(path), L"\\\\?\\" LOGS) || !wappend(path, COUNT(path), name)) return FALSE;
    LuDirs d;
    if (!lu_dirs(&d)) return FALSE;
    HANDLE h = CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,LU_OPEN_REPARSE,NULL);
    LuFileInfo i;
    BOOL ok = h != BAD && GetFileInformationByHandle(h,&i) &&
              !(i.attributes & (FILE_ATTRIBUTE_DIRECTORY|LU_REPARSE)) && !i.sizeHigh && i.sizeLow <= 0x7fffffffu;
    BYTE bom[3]; DWORD got = 0, skip = 0;
    if (ok) ok = lu_read_at(h,bom,i.sizeLow < 3 ? i.sizeLow : 3,&got);
    if (ok) {
        s->enc = LU_AUTO;
        if (got >= 3 && bom[0]==0xef && bom[1]==0xbb && bom[2]==0xbf) { s->enc = LU_UTF8; skip=3; }
        else if (got >= 2 && bom[0]==0xff && bom[1]==0xfe) { s->enc = LU_LE; skip=2; }
        else if (got >= 2 && bom[0]==0xfe && bom[1]==0xff) { s->enc = LU_BE; skip=2; }
        DWORD at = i.sizeLow - skip > LU_BYTES ? i.sizeLow - LU_BYTES : skip;
        if ((s->enc == LU_LE || s->enc == LU_BE) && (at & 1u)) ++at;
        s->start = at - skip;
        ok = SetFilePointer(h,(LONG)at,NULL,0) == at && lu_read_at(h,lu_bytes,i.sizeLow-at,&s->n);
    }
    if (h != BAD) CloseHandle(h);
    lu_done(&d); return ok;
}

static BOOL lu_changed(const LuSnapshot *s) {
    if (lu_cached && lu_last.n == s->n && lu_last.start == s->start && lu_last.enc == s->enc) {
        DWORD j = 0; while (j < s->n && lu_saved[j] == lu_bytes[j]) ++j;
        if (j == s->n) return FALSE;
    }
    for (DWORD j = 0; j < s->n; ++j) lu_saved[j] = lu_bytes[j];
    lu_last = *s; lu_cached = TRUE; return TRUE;
}

static void lu_decode(const LuSnapshot *s) {
    UINT wide = 0;
    if (s->enc == LU_LE || s->enc == LU_BE) {
        for (DWORD k=0; k+1<s->n; k+=2) {
            UINT a=lu_bytes[k], b=lu_bytes[k+1];
            lu_wide[wide++] = (WCHAR)(s->enc==LU_LE ? a+(b<<8) : b+(a<<8));
        }
        if (s->n & 1u) lu_wide[wide++] = 0xfffd;
    } else if (s->n) {
        UINT cp = GetConsoleOutputCP(); if (!cp) cp = 1; /* CP_OEMCP */
        UINT k = 0;
        if (s->start) while (k < 3 && k < s->n && (lu_bytes[k] & 0xc0) == 0x80) ++k;
        INT n = MultiByteToWideChar(65001,8,(LPCSTR)(lu_bytes+k),(INT)(s->n-k),lu_wide,LU_BYTES);
        if (!n) {
            if (s->enc != LU_UTF8 && cp != 65001) k = 0;
            n = MultiByteToWideChar(s->enc == LU_UTF8 ? 65001 : cp,0,(LPCSTR)(lu_bytes+k),
                                    (INT)(s->n-k),lu_wide,LU_BYTES);
        }
        if (n > 0) wide = (UINT)n;
        else for (DWORD j=0; j<s->n; ++j) lu_wide[wide++] = lu_bytes[j] < 128 ? lu_bytes[j] : 0xfffd;
    }
    UINT out = 0;
    for (UINT k=0; k<wide; ++k) {
        WCHAR c=lu_wide[k];
        if (c=='\r' || c=='\n') {
            if (c=='\r' && k+1<wide && lu_wide[k+1]=='\n') ++k;
            lu_text[out++]='\r'; lu_text[out++]='\n';
        } else if (c>=0xd800 && c<=0xdbff && k+1<wide && lu_wide[k+1]>=0xdc00 && lu_wide[k+1]<=0xdfff) {
            lu_text[out++]=c; lu_text[out++]=lu_wide[++k];
        } else {
            BOOL control=(c<32 && c!='\t') || c==127;
            lu_text[out++]=(control || (c>=0xd800 && c<=0xdfff)) ? 0xfffd : c;
        }
    }
    lu_text[out]=0;
}
#endif
