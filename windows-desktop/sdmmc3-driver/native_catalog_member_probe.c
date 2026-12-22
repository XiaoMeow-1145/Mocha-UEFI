/* Explicit catalog/member witness for an isolated, NIC-less Windows 10 ARM32 PE.
 * Build with run_native_trust_15035.py's build_exe recipe, changing only the C
 * input and output names. From the workspace root, with products only in /tmp:
 *   src="$PWD/mocha-uefi/windows-desktop/sdmmc3-driver/native_catalog_member_probe.c"
 *   usr="$PWD/mocha-uefi/desktop/.build/tools/usr"; out=$(mktemp -d /tmp/sdcat.XXXXXX) && cd "$out"
 *   cc="$usr/bin/clang-18"; link="$usr/lib/llvm-18/bin/lld-link"
 *   printf '%s\n' 'LIBRARY kernel32.dll' EXPORTS GetStdHandle WriteFile ExitProcess GetCommandLineW GetFullPathNameW GetDriveTypeW CreateFileW CloseHandle GetFileInformationByHandle FileTimeToSystemTime GetSystemTime GetModuleHandleW GetProcAddress LoadLibraryExW GetLastError WideCharToMultiByte > kernel32.def
 *   "$link" /lib /machine:arm /def:kernel32.def /out:kernel32.lib
 *   "$cc" --target=armv7-pc-windows-msvc -mthumb -mcpu=cortex-a15 -Os -ffreestanding -fno-builtin -fno-stack-protector -mno-stack-arg-probe -Wall -Wextra -Werror -c "$src" -o member.obj
 *   "$link" /machine:arm /nodefaultlib /entry:mainCRTStartup /subsystem:console,6.02 /dynamicbase /nxcompat /timestamp:0 /out:MEMBER.EXE member.obj kernel32.lib
 *
 * CLI: MEMBER.EXE <explicit.cat> <actual.inf|actual.sys> (one pair/process).
 * Use an immutable local volume; no catalog installation, search by hash, CAT
 * signing test, embedded-signature check, policy change, or verification retry.
 * Both reviewed controls use binary SHA-256 CTL subjects. Their WVT reference
 * tags are uppercase hex, NOT the File name attribute. A named-tag catalog is
 * outside this profile; never guess a tag or switch to SHA-1 / WTD_CHOICE_FILE.
 *
 * UTF-8, CRLF. member_sha256 is the SIP/catalog hash (not raw SYS SHA-256).
 * The two action= lines contain exact 32-bit WinVerifyTrust LONGs, or NOT_RUN.
 * Exit 0 + probe=complete means both observations obtained, NOT both trusted.
 * Exit 2: usage. Exit 3: setup/I/O/cleanup error or a success inconsistent with
 * the independent CAT record check. No PnP, signature-store or kernel CI test.
 */
#if !defined(_WIN32) || !defined(_M_ARM)
#error This no-CRT public ABI subset is for 32-bit Windows ARM only.
#endif

typedef unsigned char BYTE;
typedef unsigned short WORD, WCHAR;
typedef unsigned long DWORD;
typedef long LONG;
typedef int BOOL;
typedef void *HANDLE;
typedef struct { DWORD d1; WORD d2, d3; BYTE d4[8]; } GUID;
typedef struct { DWORD lo, hi; } FILETIME;
typedef struct {
    DWORD attr; FILETIME created, accessed, written;
    DWORD serial, sizeHi, sizeLo, links, indexHi, indexLo;
} BY_HANDLE_FILE_INFORMATION;
#define CAP 260
#define HASH_LEN 32
#define API __stdcall
#define IMP __declspec(dllimport)
#define BAD_HANDLE ((HANDLE)-1)
#define CRLF "\r\n"

typedef int (API *FARPROC)(void);
IMP HANDLE API GetStdHandle(DWORD);
IMP BOOL API WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMP __declspec(noreturn) void API ExitProcess(DWORD);
IMP WCHAR *API GetCommandLineW(void);
IMP DWORD API GetFullPathNameW(const WCHAR *, DWORD, WCHAR *, WCHAR **);
IMP DWORD API GetDriveTypeW(const WCHAR *);
IMP HANDLE API CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
IMP BOOL API CloseHandle(HANDLE);
IMP BOOL API GetFileInformationByHandle(HANDLE, BY_HANDLE_FILE_INFORMATION *);
IMP HANDLE API GetModuleHandleW(const WCHAR *);
IMP FARPROC API GetProcAddress(HANDLE, const char *);
IMP HANDLE API LoadLibraryExW(const WCHAR *, HANDLE, DWORD);
IMP DWORD API GetLastError(void);
IMP int API WideCharToMultiByte(DWORD, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);

/* Public wintrust.h / softpub.h / mscat.h / mssip.h layout, Win8+ (hCatAdmin). */
typedef struct {
    DWORD cbStruct, dwCatalogVersion;
    const WCHAR *pcwszCatalogFilePath, *pcwszMemberTag, *pcwszMemberFilePath;
    HANDLE hMemberFile; BYTE *pbCalculatedFileHash; DWORD cbCalculatedFileHash;
    const void *pcCatalogContext; HANDLE hCatAdmin;
} WINTRUST_CATALOG_INFO;
typedef struct {
    DWORD cbStruct; void *pPolicyCallbackData, *pSIPClientData;
    DWORD dwUIChoice, fdwRevocationChecks, dwUnionChoice;
    WINTRUST_CATALOG_INFO *pCatalog; DWORD dwStateAction; HANDLE hWVTStateData;
    WCHAR *pwszURLReference; DWORD dwProvFlags, dwUIContext; void *pSignatureSettings;
} WINTRUST_DATA;
typedef struct { DWORD dwMajor, dwMinor; } DRIVER_VER_MAJORMINOR;
typedef struct {
    DWORD cbStruct, dwReserved1, dwReserved2, dwPlatform, dwVersion;
    WCHAR wszVersion[CAP], wszSignedBy[CAP]; const void *pcSignerCertContext;
    DRIVER_VER_MAJORMINOR sOSVersionLow, sOSVersionHigh; DWORD dwBuildNumberLow, dwBuildNumberHigh;
} DRIVER_VER_INFO;
typedef struct { DWORD cbData; BYTE *pbData; } BLOB;
typedef struct { char *pszObjId; BLOB Value; } CRYPT_ATTRIBUTE_TYPE_VALUE;
typedef struct { char *pszObjId; BLOB Parameters; } CRYPT_ALGORITHM_IDENTIFIER;
typedef struct {
    CRYPT_ATTRIBUTE_TYPE_VALUE Data; CRYPT_ALGORITHM_IDENTIFIER DigestAlgorithm; BLOB Digest;
} SIP_INDIRECT_DATA;
typedef struct {
    DWORD cbStruct; WCHAR *pwszReferenceTag, *pwszFileName; GUID gSubjectType;
    DWORD fdwMemberFlags; SIP_INDIRECT_DATA *pIndirectData;
    DWORD dwCertVersion, dwReserved; HANDLE hReserved; BLOB sEncodedIndirectData, sEncodedMemberInfo;
} CRYPTCATMEMBER;
_Static_assert(sizeof(void *)==4 && sizeof(WCHAR)==2 && sizeof(LONG)==4 && sizeof(GUID)==16 &&
               sizeof(BY_HANDLE_FILE_INFORMATION)==52 && sizeof(WINTRUST_CATALOG_INFO)==40 &&
               sizeof(WINTRUST_DATA)==52 && sizeof(DRIVER_VER_INFO)==1088 &&
               sizeof(SIP_INDIRECT_DATA)==32 && sizeof(CRYPTCATMEMBER)==64, "unexpected ARM32 ABI");

static GUID driver={0xf750e6c3,0x38ee,0x11d1,{0x85,0xe5,0,0xc0,0x4f,0xc2,0x95,0xee}};
static GUID generic={0x00aac56b,0xcd44,0x11d0,{0x8c,0xc2,0,0xc0,0x4f,0xc2,0x95,0xee}};
enum { WTD_UI_NONE=2, WTD_REVOKE_NONE=0, WTD_CHOICE_CATALOG=2, WTD_STATEACTION_IGNORE=0,
       WTD_REVOCATION_CHECK_NONE=0x10, WTD_USE_DEFAULT_OSVER_CHECK=0x400,
       WTD_CACHE_ONLY_URL_RETRIEVAL=0x1000, CRYPTCAT_OPEN_EXISTING=4, X509_PKCS7_ENCODING=0x10001 };
typedef BOOL (API *ACQUIRE)(HANDLE *, const GUID *, const WCHAR *, const void *, DWORD);
typedef BOOL (API *CALC)(HANDLE, HANDLE, DWORD *, BYTE *, DWORD);
typedef BOOL (API *RELEASE)(HANDLE, DWORD);
typedef HANDLE (API *CAT_OPEN)(WCHAR *, DWORD, DWORD, DWORD, DWORD);
typedef CRYPTCATMEMBER *(API *CAT_GET)(HANDLE, WCHAR *);
typedef BOOL (API *CAT_CLOSE)(HANDLE);
typedef LONG (API *WVT)(HANDLE, GUID *, void *);
typedef BOOL (API *FREE_CERT)(const void *);
typedef DWORD (API *SEEK)(HANDLE, LONG, LONG *, DWORD);
typedef DWORD (API *ATTR)(const WCHAR *);
static ACQUIRE acquire; static CALC calc; static RELEASE release;
static CAT_OPEN catOpen; static CAT_GET catGet; static CAT_CLOSE catClose;
static WVT verify; static FREE_CERT freeCert; static SEEK seek; static ATTR attributes;
static HANDLE output, admin, catFile=BAD_HANDLE, memberFile=BAD_HANDLE;
static WCHAR catPath[CAP], memberPath[CAP], tag[2*HASH_LEN+1];
static BYTE digest[HASH_LEN]; static char hexDigest[2*HASH_LEN+1];
static const char alphabet[]="0123456789ABCDEF";
static const char *sipOid; static int incomplete;

static void text(const char *s) {
    DWORD n=0, wrote; while (s[n]) ++n;
    while (n) { if (!WriteFile(output,s,n,&wrote,0) || !wrote) ExitProcess(3); s+=wrote; n-=wrote; }
}
static void hex8(DWORD v) {
    char s[9]; s[8]=0; for (int i=8; i; v>>=4) s[--i]=alphabet[v&15]; text(s);
}
static void diag(const char *id, const char *status) {
    text("step="); text(id); text(" status="); text(status);
}
static void step(const char *id, const char *status) { diag(id,status); text(CRLF); }
static void apiError(const char *id, DWORD e) {
    diag(id,"error"); text(" Win32Error=0x"); hex8(e); text(CRLF);
}
static int fail(const char *id, DWORD e) { apiError(id,e); incomplete=1; return 0; }
static int invalid(const char *id, const char *why) { step(id,why); incomplete=1; return 0; }
static void clear(void *p, unsigned n) { volatile BYTE *b=p; while (n--) *b++=0; }
static WCHAR upper(WCHAR c) { return c>='a' && c<='z' ? c-'a'+'A' : c; }
static int sameTag(const WCHAR *a, const WCHAR *b) {
    if (!a || !b) return 0;
    while (*a && upper(*a)==upper(*b)) { ++a; ++b; } return !*a && !*b;
}
static int oid(const char *a, const char *b) {
    if (!a) return 0;
    while (*a && *a==*b) { ++a; ++b; } return !*a && !*b;
}
static FARPROC proc(HANDLE dll, const char *name) {
    if (!dll) return 0;
    FARPROC f=GetProcAddress(dll,name); if (!f) apiError(name,GetLastError()); return f;
}
static HANDLE dll(const WCHAR *name, const char *id) {
    HANDLE h=LoadLibraryExW(name,0,0x800); /* LOAD_LIBRARY_SEARCH_SYSTEM32 */
    if (!h) apiError(id,GetLastError()); return h;
}
static int load(void) {
    HANDLE k=GetModuleHandleW(L"kernel32.dll"); if (!k) apiError("kernel32",GetLastError());
    HANDLE w=dll(L"wintrust.dll","wintrust"), c=dll(L"crypt32.dll","crypt32");
    seek=(SEEK)proc(k,"SetFilePointer"); attributes=(ATTR)proc(k,"GetFileAttributesW");
    acquire=(ACQUIRE)proc(w,"CryptCATAdminAcquireContext2"); calc=(CALC)proc(w,"CryptCATAdminCalcHashFromFileHandle2");
    release=(RELEASE)proc(w,"CryptCATAdminReleaseContext"); verify=(WVT)proc(w,"WinVerifyTrust");
    catOpen=(CAT_OPEN)proc(w,"CryptCATOpen"); catGet=(CAT_GET)proc(w,"CryptCATGetMemberInfo");
    catClose=(CAT_CLOSE)proc(w,"CryptCATClose"); freeCert=(FREE_CERT)proc(c,"CertFreeCertificateContext");
    if (!seek || !attributes || !acquire || !calc || !release || !verify || !freeCert) return invalid("resolve","incomplete");
    step("resolve","ok"); return 1;
}
/* An argument is one unquoted or wholly quoted path. No shell32 / ANSI argv. */
static int next(const WCHAR **cursor, WCHAR dst[CAP]) {
    const WCHAR *p=*cursor; unsigned n=0; while (*p==' ' || *p=='\t') ++p;
    if (!*p) return 0;
    int quoted=(*p=='"'); if (quoted) ++p;
    while (*p && *p!='"' && (quoted || (*p!=' ' && *p!='\t'))) {
        if (n==CAP-1 || *p<' ') return -1;
        dst[n++]=*p++;
    }
    if (quoted) { if (*p!='"') return -1; ++p; }
    if (!n || (*p && *p!=' ' && *p!='\t')) return -1;
    dst[n]=0; *cursor=p; return 1;
}
static int path(const char *role, const WCHAR *arg, WCHAR dst[CAP], int isCat) {
    DWORD n=GetFullPathNameW(arg,CAP,dst,0); if (!n) return fail(role,GetLastError());
    if (n<7 || n>=CAP || upper(dst[0])<'A' || upper(dst[0])>'Z' || dst[1]!=':' || dst[2]!='\\')
        return invalid(role,"require_local_DOS_path");
    for (DWORD i=3; i<n; ++i) if (dst[i]<' ' || dst[i]=='"' || dst[i]==':' || dst[i]=='*' || dst[i]=='?')
        return invalid(role,"invalid_path");
    WCHAR root[]=L"A:\\"; root[0]=dst[0]; DWORD type=GetDriveTypeW(root);
    if (type!=2 && type!=3 && type!=5 && type!=6) return invalid(role,"nonlocal_or_unknown_drive");
    if (isCat) { if (!sameTag(dst+n-4,L".cat")) return invalid(role,"require_cat"); }
    else if (sameTag(dst+n-4,L".inf")) sipOid="1.3.6.1.4.1.311.2.1.25";
    else if (sameTag(dst+n-4,L".sys")) sipOid="1.3.6.1.4.1.311.2.1.15";
    else return invalid(role,"require_inf_or_sys");
    char utf8[CAP*3];
    if (!WideCharToMultiByte(65001,0,dst,-1,utf8,sizeof(utf8),0,0)) return fail(role,GetLastError());
    text(role); text("=\""); text(utf8); text("\"" CRLF); return 1;
}
static int hold(const char *id, WCHAR *p, HANDLE *out) {
    /* Avoid following reparse points (including intermediate junctions) on the
     * fixed test volume. Deny writers and deletion for the lifetime of the pair. */
    for (unsigned i=3;; ++i) {
        WCHAR ch=p[i]; if (ch && ch!='\\') continue;
        p[i]=0; DWORD a=attributes(p); p[i]=ch;
        if (a==0xffffffffUL) return fail(id,GetLastError());
        if ((a&0x400) || (ch ? !(a&0x10) : (a&0x10))) return invalid(id,"not_plain_local_file");
        if (!ch) break;
    }
    HANDLE h=CreateFileW(p,0x80000000UL,1,0,3,0x00200080,0); /* GENERIC_READ, SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT */
    if (h==BAD_HANDLE) return fail(id,GetLastError());
    *out=h; BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h,&info)) return fail(id,GetLastError());
    if (info.attr&(0x10|0x400)) return invalid(id,"not_plain_local_file");
    diag(id,"ok"); text(" size_bytes=0x"); hex8(info.sizeHi); hex8(info.sizeLo); text(CRLF); return 1;
}
static int rewindMember(const char *id) {
    if (seek(memberFile,0,0,0)==0xffffffffUL) return fail(id,GetLastError()); /* FILE_BEGIN */
    return 1;
}
static int hashMember(void) {
    HANDLE h=0;
    if (!acquire(&h,&driver,L"SHA256",0,0)) return fail("CryptCATAdminAcquireContext2",GetLastError());
    if (!h) return invalid("CryptCATAdminAcquireContext2","null_context");
    admin=h; step("CryptCATAdminAcquireContext2","ok"); DWORD n=sizeof(digest);
    if (!rewindMember("rewind_for_hash")) return 0;
    if (!calc(admin,memberFile,&n,digest,0)) return fail("CryptCATAdminCalcHashFromFileHandle2",GetLastError());
    if (n!=sizeof(digest)) { diag("CryptCATAdminCalcHashFromFileHandle2","unexpected_length"); text(" length=0x"); hex8(n); text(CRLF); incomplete=1; return 0; }
    for (unsigned i=0; i<HASH_LEN; ++i) {
        tag[2*i]=(WCHAR)(hexDigest[2*i]=alphabet[digest[i]>>4]);
        tag[2*i+1]=(WCHAR)(hexDigest[2*i+1]=alphabet[digest[i]&15]);
    }
    step("CryptCATAdminCalcHashFromFileHandle2","ok"); return 1;
}
/* This is a content diagnostic, NOT another trust action. Even when a tag is
 * absent or the catalog decoder declines an unsigned CAT, call both actions
 * on the exact same pair. A WVT zero alone cannot override a failed binding. */
static int checkRecord(void) {
    if (!catOpen || !catGet || !catClose) { step("catalog_record","api_unavailable"); return 0; }
    HANDLE h=catOpen(catPath,CRYPTCAT_OPEN_EXISTING,0,0,X509_PKCS7_ENCODING);
    if (!h || h==BAD_HANDLE) { apiError("CryptCATOpen",GetLastError()); step("catalog_record","unavailable"); return 0; }
    CRYPTCATMEMBER *m=catGet(h,tag); int match=0;
    if (!m) {
        DWORD e=GetLastError(); diag("catalog_record","lookup_failed"); text(" Win32Error=0x"); hex8(e); text(CRLF);
    } else {
        const SIP_INDIRECT_DATA *s=m->cbStruct==sizeof(*m) ? m->pIndirectData : 0;
        if (s && sameTag(m->pwszReferenceTag,tag) && oid(s->Data.pszObjId,sipOid) &&
            oid(s->DigestAlgorithm.pszObjId,"2.16.840.1.101.3.4.2.1") && s->Digest.cbData==HASH_LEN && s->Digest.pbData) {
            match=1; for (unsigned i=0; i<HASH_LEN; ++i) if (s->Digest.pbData[i]!=digest[i]) match=0;
        }
        step("catalog_record",match?"matched":"mismatch");
    }
    if (!catClose(h)) fail("CryptCATClose",GetLastError()); return match;
}
static void result(int isDriver, int ran, LONG rc) {
    text(isDriver?"action=DRIVER_ACTION_VERIFY":"action=GENERIC_VERIFY_V2"); text(" WinVerifyTrust_LONG=");
    if (ran) { text("0x"); hex8((DWORD)rc); } else text("NOT_RUN"); text(CRLF);
}
static void action(int isDriver, int recordMatched) {
    WINTRUST_CATALOG_INFO c; WINTRUST_DATA d; DRIVER_VER_INFO v; BYTE actual[HASH_LEN];
    if (!rewindMember(isDriver?"rewind_for_driver":"rewind_for_generic")) { result(isDriver,0,0); return; }
    clear(&c,sizeof(c)); c.cbStruct=sizeof(c); c.pcwszCatalogFilePath=catPath;
    c.pcwszMemberTag=tag; c.pcwszMemberFilePath=memberPath; c.hMemberFile=memberFile;
    for (unsigned i=0; i<HASH_LEN; ++i) actual[i]=digest[i];
    c.pbCalculatedFileHash=actual; c.cbCalculatedFileHash=HASH_LEN; c.hCatAdmin=admin;
    clear(&d,sizeof(d)); d.cbStruct=sizeof(d); d.dwUIChoice=WTD_UI_NONE; d.fdwRevocationChecks=WTD_REVOKE_NONE;
    d.dwUnionChoice=WTD_CHOICE_CATALOG; d.pCatalog=&c; d.dwStateAction=WTD_STATEACTION_IGNORE;
    d.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_NONE;
    if (isDriver) {
        clear(&v,sizeof(v)); v.cbStruct=sizeof(v); d.pPolicyCallbackData=&v;
        d.dwProvFlags|=WTD_USE_DEFAULT_OSVER_CHECK;
    }
    diag(isDriver?"verify_driver":"verify_generic","begin"); text(" dwUnionChoice=0x"); hex8(d.dwUnionChoice);
    text(" dwProvFlags=0x"); hex8(d.dwProvFlags); text(CRLF);
    LONG rc=verify(BAD_HANDLE,isDriver?&driver:&generic,&d); result(isDriver,1,rc);
    if (rc==0 && !recordMatched) invalid("binding","unconfirmed_wvt_zero");
    if (isDriver && v.pcSignerCertContext && !freeCert(v.pcSignerCertContext)) fail("CertFreeCertificateContext",GetLastError());
}
void mainCRTStartup(void) {
    static WCHAR scratch[CAP], catArg[CAP], memberArg[CAP];
    const WCHAR *cmd=GetCommandLineW(); output=GetStdHandle((DWORD)-11);
    if (next(&cmd,scratch)!=1 || next(&cmd,catArg)!=1 || next(&cmd,memberArg)!=1 || next(&cmd,scratch)!=0) {
        text("Usage: MEMBER.EXE <explicit.cat> <member.inf|member.sys>" CRLF); ExitProcess(2);
    }
    text("probe=catalog-member-v1" CRLF);
    int ready=path("catalog",catArg,catPath,1) && path("member",memberArg,memberPath,0) && load() &&
              hold("open_catalog",catPath,&catFile) && hold("open_member",memberPath,&memberFile) && hashMember();
    text("member_sha256="); text(ready?hexDigest:"NOT_RUN"); text(CRLF);
    text("member_tag="); text(ready?hexDigest:"NOT_RUN"); text(CRLF);
    if (ready) { int matched=checkRecord(); action(1,matched); action(0,matched); }
    else { result(1,0,0); result(0,0,0); }
    if (admin && !release(admin,0)) fail("CryptCATAdminReleaseContext",GetLastError());
    if (memberFile!=BAD_HANDLE && !CloseHandle(memberFile)) fail("close_member",GetLastError());
    if (catFile!=BAD_HANDLE && !CloseHandle(catFile)) fail("close_catalog",GetLastError());
    text(incomplete?"probe=incomplete" CRLF:"probe=complete" CRLF); ExitProcess(incomplete?3:0);
}
