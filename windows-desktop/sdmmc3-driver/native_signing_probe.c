/* Offline ARMNT WinPE witness. Four explicit local paths; stdout is UTF-8.
 * From the workspace root on Linux (all products stay in a new temp directory):
 *   src="$PWD/mocha-uefi/windows-desktop/sdmmc3-driver/native_signing_probe.c"
 *   usr="$PWD/mocha-uefi/desktop/.build/tools/usr"; out=$(mktemp -d) && cd "$out"
 *   cc="$usr/bin/clang-18"; link="$usr/lib/llvm-18/bin/lld-link"
 *   printf '%s\n' 'LIBRARY kernel32.dll' EXPORTS GetStdHandle WriteFile ExitProcess GetCommandLineW GetFullPathNameW GetDriveTypeW CreateFileW CloseHandle GetFileInformationByHandle FileTimeToSystemTime GetSystemTime GetModuleHandleW GetProcAddress LoadLibraryExW GetLastError WideCharToMultiByte > kernel32.def
 *   "$link" /lib /machine:arm /def:kernel32.def /out:kernel32.lib
 *   "$cc" --target=armv7-pc-windows-msvc -mthumb -mcpu=cortex-a15 -Os -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror -c "$src" -o probe.obj
 *   "$link" /machine:arm /entry:mainCRTStartup /subsystem:console,6.02 /nodefaultlib /dynamicbase /nxcompat /timestamp:0 /out:native_signing_probe.exe probe.obj kernel32.lib
 * cmd.exe: native_signing_probe.exe SDBUS.SYS SDORIG.CAT MOCHASD3.CAT MOCHASD3.SYS
 * No catalog DB lookup/member claims, trust store writes, package/driver loads,
 * or clock/policy changes. Disconnect the VM NIC; give it immutable local inputs.
 * Exit: 0=all observations made (not "all trusted"), 2=usage, 3=incomplete/I/O.
 */
#if !defined(_WIN32) || !defined(_M_ARM)
#error This no-CRT public ABI subset is for 32-bit Windows ARM only.
#endif
typedef unsigned long DWORD;
typedef long LONG;
typedef unsigned short WORD, WCHAR;
typedef void *HANDLE;
typedef int BOOL;
typedef struct { DWORD d1; WORD d2, d3; unsigned char d4[8]; } GUID;
typedef struct { WORD year, month, weekday, day, hour, minute, second, ms; } SYSTEMTIME;
typedef struct { DWORD lo, hi; } FILETIME;
typedef struct { DWORD attr; FILETIME created, access, written; DWORD serial, sizeHi, sizeLo, links, indexHi, indexLo; } BY_HANDLE_FILE_INFORMATION;
#define CAP 260
#define API __stdcall
#define IMP __declspec(dllimport)
IMP HANDLE API GetStdHandle(DWORD);
IMP BOOL API WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMP __declspec(noreturn) void API ExitProcess(DWORD);
IMP WCHAR *API GetCommandLineW(void);
IMP DWORD API GetFullPathNameW(const WCHAR *, DWORD, WCHAR *, WCHAR **);
IMP DWORD API GetDriveTypeW(const WCHAR *);
IMP HANDLE API CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
IMP BOOL API CloseHandle(HANDLE);
IMP BOOL API GetFileInformationByHandle(HANDLE, BY_HANDLE_FILE_INFORMATION *);
IMP BOOL API FileTimeToSystemTime(const FILETIME *, SYSTEMTIME *);
IMP void API GetSystemTime(SYSTEMTIME *);
IMP HANDLE API GetModuleHandleW(const WCHAR *);
typedef int (API *FARPROC)(void);
IMP FARPROC API GetProcAddress(HANDLE, const char *);
IMP HANDLE API LoadLibraryExW(const WCHAR *, HANDLE, DWORD);
IMP DWORD API GetLastError(void);
IMP int API WideCharToMultiByte(DWORD, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);

/* Public declarations from wintrust.h / softpub.h / winternl.h. The trust
 * union's selected pointer is pFile. No private CI calls or policy setters. */
typedef struct { DWORD cbStruct; const WCHAR *pcwszFilePath; HANDLE hFile; GUID *pgKnownSubject; } WINTRUST_FILE_INFO;
typedef struct {
    DWORD cbStruct; void *pPolicyCallbackData, *pSIPClientData;
    DWORD dwUIChoice, fdwRevocationChecks, dwUnionChoice; WINTRUST_FILE_INFO *pFile;
    DWORD dwStateAction; HANDLE hWVTStateData; WCHAR *pwszURLReference;
    DWORD dwProvFlags, dwUIContext; void *pSignatureSettings;
} WINTRUST_DATA;
typedef struct { DWORD dwMajor, dwMinor; } DRIVER_VER_MAJORMINOR;
typedef struct {
    DWORD cbStruct, dwReserved1, dwReserved2, dwPlatform, dwVersion;
    WCHAR wszVersion[CAP], wszSignedBy[CAP]; const void *pcSignerCertContext;
    DRIVER_VER_MAJORMINOR sOSVersionLow, sOSVersionHigh;
    DWORD dwBuildNumberLow, dwBuildNumberHigh;
} DRIVER_VER_INFO;
typedef struct { DWORD Length, CodeIntegrityOptions; } SYSTEM_CODEINTEGRITY_INFORMATION;
typedef struct { DWORD size, major, minor, build, platform; WCHAR servicePack[128]; } RTL_OSVERSIONINFOW;
enum { WTD_UI_NONE=2, WTD_REVOKE_NONE=0, WTD_CHOICE_FILE=1, WTD_STATEACTION_IGNORE=0,
       WTD_REVOCATION_CHECK_NONE=0x10, WTD_USE_DEFAULT_OSVER_CHECK=0x400,
       WTD_CACHE_ONLY_URL_RETRIEVAL=0x1000, SystemCodeIntegrityInformation=103 };
_Static_assert(sizeof(void *)==4 && sizeof(GUID)==16 && sizeof(RTL_OSVERSIONINFOW)==276 &&
               sizeof(WINTRUST_DATA)==52 && sizeof(WINTRUST_FILE_INFO)==16 &&
               sizeof(DRIVER_VER_INFO)==1088 && sizeof(SYSTEM_CODEINTEGRITY_INFORMATION)==8, "unexpected ARM32 ABI");
static GUID driver = {0xf750e6c3,0x38ee,0x11d1,{0x85,0xe5,0,0xc0,0x4f,0xc2,0x95,0xee}};
static GUID generic = {0x00aac56b,0xcd44,0x11d0,{0x8c,0xc2,0,0xc0,0x4f,0xc2,0x95,0xee}};
typedef LONG (API *WVT)(HANDLE, GUID *, void *);
typedef LONG (API *QSI)(DWORD, void *, DWORD, DWORD *);
typedef LONG (API *GETVER)(RTL_OSVERSIONINFOW *);
typedef BOOL (API *FREECERT)(const void *);
static WVT verify; static FREECERT freeCert;
static HANDLE output; static int incomplete;
#define BAD_HANDLE ((HANDLE)-1)

static void text(const char *s) {
    DWORD n=0, done; while (s[n]) ++n;
    while (n) { if (!WriteFile(output,s,n,&done,0) || !done) ExitProcess(3); s+=done; n-=done; }
}
static void wide(const WCHAR *w) {
    char utf8[CAP*3];
    if (WideCharToMultiByte(65001,0,w,-1,utf8,sizeof(utf8),0,0)) text(utf8);
    else { text("<utf8-conversion-failed>"); incomplete=1; }
}
static void hex8(DWORD v) {
    char s[9]; s[8]=0; for (int i=8; i; v>>=4) s[--i]="0123456789ABCDEF"[v&15]; text(s);
}
static void field(const char *name, DWORD val) { text(name); text("0x"); hex8(val); }
static void num(DWORD v, unsigned width) {
    char s[11]; unsigned i=10; s[i]=0;
    do { s[--i]=(char)('0'+v%10); v/=10; } while (v || 10-i<width); text(s+i);
}
static void timestamp(const SYSTEMTIME *t) {
    num(t->year,4); text("-"); num(t->month,2); text("-"); num(t->day,2); text("T"); num(t->hour,2);
    text(":"); num(t->minute,2); text(":"); num(t->second,2); text("."); num(t->ms,3); text("Z");
}
static void now(void) { SYSTEMTIME t; GetSystemTime(&t); timestamp(&t); }
static void error(const char *where, DWORD e) {
    text(where); field(" Win32Error=",e); text("\r\n"); incomplete=1;
}
static FARPROC proc(HANDLE dll, const char *name) {
    if (!dll) return 0;
    FARPROC p=GetProcAddress(dll,name); if (!p) error(name,GetLastError()); return p;
}
static HANDLE system_dll(const WCHAR *name) {
    HANDLE dll=LoadLibraryExW(name,0,0x800); /* LOAD_LIBRARY_SEARCH_SYSTEM32 */
    if (!dll) { DWORD e=GetLastError(); wide(name); error(" LoadLibraryExW",e); } return dll;
}
static void context(void) {
    static RTL_OSVERSIONINFOW os; DWORD ret=0;
    SYSTEM_CODEINTEGRITY_INFORMATION ci={sizeof(ci),0};
    text("probe=1 machine=ARMNT guest_utc="); now(); text("\r\n");
    HANDLE nt=GetModuleHandleW(L"ntdll.dll");
    if (!nt) error("GetModuleHandleW(ntdll)",GetLastError());
    GETVER version=(GETVER)proc(nt,"RtlGetVersion"); QSI query=(QSI)proc(nt,"NtQuerySystemInformation");
    if (version) {
        os.size=sizeof(os); LONG rc=version(&os); field("RtlGetVersion NTSTATUS=",rc);
        if (rc>=0) { text(" NT="); num(os.major,1); text("."); num(os.minor,1); text("."); num(os.build,1); }
        else incomplete=1;
        text("\r\n");
    }
    if (query) {
        LONG rc=query(SystemCodeIntegrityInformation,&ci,sizeof(ci),&ret);
        field("SystemCodeIntegrityInformation NTSTATUS=",rc); field(" BufferLength=",sizeof(ci));
        field(" Length=",ci.Length); field(" ReturnLength=",ret); field(" flags_raw=",ci.CodeIntegrityOptions);
        if (rc>=0 && ci.Length==sizeof(ci) && ret>=sizeof(ci)) text(" valid=yes\r\n");
        else { text(" valid=no (do not interpret flags)\r\n"); incomplete=1; }
    }
}
/* Windows names cannot contain a quote. Support one unquoted token or one
 * wholly quoted path per argument; no shell32, wildcards, or ANSI conversion. */
static int next(const WCHAR **cursor, WCHAR dst[CAP]) {
    const WCHAR *p=*cursor; unsigned n=0; while (*p==' ' || *p=='\t') ++p;
    if (!*p) return 0;
    int quoted=(*p=='"'); if (quoted) ++p;
    while (*p && *p!='"' && (quoted || (*p!=' ' && *p!='\t'))) {
        if (n==CAP-1) return -1;
        dst[n++]=*p++;
    }
    if (quoted) { if (*p!='"') return -1; ++p; }
    if (!n || (*p && *p!=' ' && *p!='\t')) return -1;
    dst[n]=0; *cursor=p; return 1;
}
static void clear(void *p, unsigned size) { volatile unsigned char *b=p; while (size--) *b++=0; }
static void check(WINTRUST_FILE_INFO *f, int isDriver) {
    WINTRUST_DATA d; static DRIVER_VER_INFO v;
    text(isDriver?"  DRIVER_ACTION_VERIFY":"  GENERIC_VERIFY_V2"); text(" utc="); now();
    if (!verify || (isDriver && !freeCert)) { text(" NOT_RUN (API unavailable)\r\n"); incomplete=1; return; }
    clear(&d,sizeof(d)); d.cbStruct=sizeof(d); d.dwUIChoice=WTD_UI_NONE; d.fdwRevocationChecks=WTD_REVOKE_NONE;
    d.dwUnionChoice=WTD_CHOICE_FILE; d.pFile=f; d.dwStateAction=WTD_STATEACTION_IGNORE; /* no state handle retained */
    d.dwProvFlags=WTD_REVOCATION_CHECK_NONE|WTD_CACHE_ONLY_URL_RETRIEVAL;
    if (isDriver) {
        clear(&v,sizeof(v)); v.cbStruct=sizeof(v); d.pPolicyCallbackData=&v;
        d.dwProvFlags|=WTD_USE_DEFAULT_OSVER_CHECK;
    }
    field(" dwProvFlags=",d.dwProvFlags);
    LONG rc=verify(BAD_HANDLE,isDriver?&driver:&generic,&d);
    field(" WinVerifyTrust_LONG=",rc); text(rc==0?" trusted-by-action\r\n":" nonzero\r\n");
    if (isDriver && v.pcSignerCertContext && !freeCert(v.pcSignerCertContext)) error("CertFreeCertificateContext",GetLastError());
}
static void sample(const char *role, const WCHAR *arg) {
    WCHAR path[CAP], root[]=L"A:\\"; SYSTEMTIME mtime; BY_HANDLE_FILE_INFORMATION info;
    text("role="); text(role); text(" argument=\""); wide(arg); text("\"\r\n");
    DWORD n=GetFullPathNameW(arg,CAP,path,0);
    if (!n) { error("  GetFullPathNameW",GetLastError()); return; }
    if (n>=CAP || !((path[0]>='A' && path[0]<='Z') || (path[0]>='a' && path[0]<='z')) || path[1]!=':' || path[2]!='\\') {
        text("  NOT_RUN: require a local DOS file path shorter than MAX_PATH\r\n"); incomplete=1; return;
    }
    root[0]=path[0]; DWORD type=GetDriveTypeW(root);
    if (type!=2 && type!=3 && type!=5 && type!=6) { field("  NOT_RUN: non-local/unknown DriveType=",type); text("\r\n"); incomplete=1; return; }
    text("  path=\""); wide(path); text("\"\r\n");
    /* GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING. Hold against replacement;
     * pass the path and a NULL hFile so each provider gets its own file pointer. */
    HANDLE held=CreateFileW(path,0x80000000UL,1,0,3,0x80,0);
    if (held==BAD_HANDLE) { error("  NOT_RUN CreateFileW",GetLastError()); return; }
    if (GetFileInformationByHandle(held,&info)) {
        text("  size_bytes=0x"); hex8(info.sizeHi); hex8(info.sizeLo);
        if (FileTimeToSystemTime(&info.written,&mtime)) { text(" last_write_utc="); timestamp(&mtime); }
        else error(" FileTimeToSystemTime",GetLastError());
        text("\r\n");
    } else error("  GetFileInformationByHandle",GetLastError());
    WINTRUST_FILE_INFO f={sizeof(f),path,0,0}; check(&f,1); check(&f,0); CloseHandle(held);
}
void mainCRTStartup(void) {
    static const char *const roles[]={"ms_sys:file","ms_sd_servicing_cat:whole_catalog","v2_cat:whole_catalog","v2_sys:file"};
    static WCHAR args[4][CAP], exe[CAP]; const WCHAR *p=GetCommandLineW(); output=GetStdHandle((DWORD)-11);
    int ok=next(&p,exe)==1; for (int i=0; i<4 && ok; ++i) ok=next(&p,args[i])==1;
    if (!ok || next(&p,exe)!=0) { text("Usage: native_signing_probe.exe <ms-embedded.sys> <ms-sd-servicing.cat> <v2.cat> <v2.sys>\r\n"); ExitProcess(2); }
    context(); text("WTD_CHOICE_FILE; local cache only, no fresh revocation check. CAT=whole object; no member proof or kernel load test. Times are guest clock/file metadata, not signing times.\r\n");
    verify=(WVT)proc(system_dll(L"wintrust.dll"),"WinVerifyTrust");
    if (verify) freeCert=(FREECERT)proc(system_dll(L"crypt32.dll"),"CertFreeCertificateContext");
    for (int i=0; i<4; ++i) sample(roles[i],args[i]);
    text(incomplete?"probe=incomplete\r\n":"probe=complete (see individual trust results)\r\n"); ExitProcess(incomplete?3:0);
}
