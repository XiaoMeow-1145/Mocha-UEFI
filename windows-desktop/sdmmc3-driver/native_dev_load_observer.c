/* Read-only, no-CRT observer for native Windows ARM32 (WinPE 15035).
 * Build: run_native_trust_15035.py:build_exe(work, source=<this file>).
 * Requires only kernel32 imports below, plus the already-mapped ntdll's
 * RtlGetVersion and NtQuerySystemInformation. No privileges are enabled,
 * files opened, modules requested to load, trust checks or policy changes.
 *
 * No arguments. Stdout is ASCII, CRLF, one space between key=value fields.
 * Numbers are decimal or 0x + eight uppercase hex digits; NA = unavailable.
 * path_pct preserves the bytes of the kernel's ANSI FullPathName (including
 * original case). Only ASCII alnum, . _ - : / and backslash are left as-is;
 * decode %HH to a BYTE, not necessarily a UTF-8 character. No addresses.
 * Exit 0 = complete snapshot + version + CI + exactly one stock ntoskrnl.exe;
 * 0 does NOT imply mochasd3.sys is present or trusted. Exit 3 = incomplete
 * (including stdout failure). This is an instantaneous basename observation,
 * not file identity, signer proof, driver binding, or history of a prior load.
 * Class 11 must be readable by the caller. Count/length/path layout failures
 * suppress all rows and counts. A zero image size is reported as NA.
 *
 * Offline verification: built with the project clang-18/lld-link recipe;
 * pefile confirmed ARMNT 0x01C4, PE32 console 6.02 and just the five imports
 * below. 28 Linux ILP32 mock-API runs exercised the actual source: present/
 * absent/ambiguous names, missing control, invalid records, boundary lengths,
 * access/API failures, path escaping and output errors. No WinPE/VM run.
 */
#if !defined(_WIN32) || !defined(_M_ARM) || defined(_WIN64)
#error This observer requires native 32-bit Windows ARM.
#endif

typedef unsigned long U32;
typedef long STATUS;
typedef unsigned short U16;
typedef unsigned char U8;
typedef void *HANDLE;
#define API __stdcall
#define IMP __declspec(dllimport)
#define OFF(type,member) __builtin_offsetof(type,member)

typedef int (API *PROC)(void);
IMP HANDLE API GetStdHandle(U32);
IMP int API WriteFile(HANDLE, const void *, U32, U32 *, void *);
IMP __declspec(noreturn) void API ExitProcess(U32);
IMP HANDLE API GetModuleHandleW(const U16 *);
IMP PROC API GetProcAddress(HANDLE, const char *);

typedef struct { U32 size, major, minor, build, platform; U16 service_pack[128]; } OS_VERSION;
typedef struct { U32 length, flags; } CI_INFO;
typedef STATUS (API *GET_VERSION)(OS_VERSION *);
typedef STATUS (API *QUERY_SYSTEM)(U32, void *, U32, U32 *);
enum { SystemModuleInformation=11, SystemCodeIntegrityInformation=103, MAX_MODULES=4096 };

/* Native RTL_PROCESS_MODULES / RTL_PROCESS_MODULE_INFORMATION on ARM32.
 * The three pointer-sized fields are reserved here: never inspect or print
 * Section, MappedBase or ImageBase. ARM64/WOW64 layouts are not assumed. */
typedef struct {
    U32 reserved[3], image_size, flags;
    U16 load_order, init_order, load_count, name_offset;
    U8 path[256];
} MODULE32;
typedef struct { U32 count; MODULE32 items[MAX_MODULES]; } MODULE_LIST;
_Static_assert(sizeof(void *)==4 && sizeof(U32)==4 && sizeof(STATUS)==4 &&
               sizeof(U16)==2 && sizeof(U8)==1 && sizeof(L"x")==4, "ARM32 scalars");
_Static_assert(sizeof(OS_VERSION)==276 && sizeof(CI_INFO)==8, "version/CI ABI");
_Static_assert(OFF(MODULE32,image_size)==12 && OFF(MODULE32,flags)==16 &&
               OFF(MODULE32,name_offset)==26 && OFF(MODULE32,path)==28 &&
               sizeof(MODULE32)==284 && OFF(MODULE_LIST,items)==4 &&
               sizeof(MODULE_LIST)==4+284*MAX_MODULES, "ARM32 class 11 ABI");

/* One class-11 call: no count/fill race and no heap or large stack frame.
 * If the OS needs more than this bounded .bss, report incomplete, not zero. */
static MODULE_LIST snapshot;
static HANDLE output;
static const char digits[]="0123456789ABCDEF";
static const char target[]="mochasd3.sys", control[]="ntoskrnl.exe";

static void text(const char *s) {
    U32 n=0, written;
    while (s[n]) ++n;
    while (n) {
        if (!WriteFile(output,s,n,&written,0) || !written || written>n) ExitProcess(3);
        s+=written; n-=written;
    }
}
static void hex(U32 v) {
    char s[11]; s[0]='0'; s[1]='x'; s[10]=0;
    for (unsigned i=10; i>2; v>>=4) s[--i]=digits[v&15];
    text(s);
}
static void number(U32 v) {
    char s[11]; unsigned i=10; s[i]=0;
    do { s[--i]=(char)('0'+v%10); v/=10; } while (v);
    text(s+i);
}
static void ntstatus(int called, STATUS status) {
    if (called) hex((U32)status); else text("NA");
}
static int version_line(GET_VERSION get_version) {
    static OS_VERSION os;
    os.size=sizeof(os);
    STATUS rc=get_version?get_version(&os):0;
    int valid=get_version && rc==0 && os.size==sizeof(os) && os.major && os.build;
    text("os ntstatus="); ntstatus(get_version!=0,rc); text(" version=");
    if (valid) { number(os.major); text("."); number(os.minor); text("."); number(os.build); }
    else text("NA");
    text("\r\n"); return valid;
}
static int ci_line(QUERY_SYSTEM query) {
    CI_INFO ci={sizeof(ci),0}; U32 used=0;
    STATUS rc=query?query(SystemCodeIntegrityInformation,&ci,sizeof(ci),&used):0;
    int valid=query && rc==0 && used==sizeof(ci) && ci.length==sizeof(ci);
    text("ci class=103 ntstatus="); ntstatus(query!=0,rc); text(" flags=");
    if (valid) hex(ci.flags); else text("NA");
    text("\r\n"); return valid;
}

static int letter(U8 c) { return (c>='A' && c<='Z') || (c>='a' && c<='z'); }
static int slash(U8 c) { return c=='\\' || c=='/'; }
static void path_pct(const U8 *p) {
    char s[3*sizeof(snapshot.items[0].path)+1]; unsigned i=0;
    while (*p) { /* Only called after the entire immutable snapshot is checked. */
        U8 c=*p++;
        if (letter(c) || (c>='0' && c<='9') || c=='.' || c=='_' || c=='-' || c==':' || slash(c))
            s[i++]=(char)c;
        else { s[i++]='%'; s[i++]=digits[c>>4]; s[i++]=digits[c&15]; }
    }
    s[i]=0; text(s);
}
/* Exact ASCII case-insensitive basename, never a substring or path suffix. */
static int same_name(const U8 *p, const char *name) {
    while (*name) {
        U8 c=*p++; if (c>='A' && c<='Z') c=(U8)(c+('a'-'A'));
        if (c!=(U8)*name++) return 0;
    }
    return *p==0;
}
static const char *check_list(const MODULE_LIST *list, U32 used) {
    const U32 header=OFF(MODULE_LIST,items);
    if (used<header || used>sizeof(*list)) return "return_length";
    /* Division bound first; neither the multiplication nor indexing can wrap. */
    if (list->count>(used-header)/sizeof(MODULE32)) return "count_out_of_range";
    if (used-header!=list->count*sizeof(MODULE32)) return "record_extent";
    for (U32 i=0; i<list->count; ++i) {
        const MODULE32 *m=&list->items[i]; unsigned n=0, base=0;
        while (n<sizeof(m->path) && m->path[n]) { if (slash(m->path[n])) base=n+1; ++n; }
        if (n==sizeof(m->path)) return "unterminated_path";
        if (n==sizeof(m->path)-1) return "possibly_truncated_path";
        if (base>=n || m->name_offset!=base) return "basename_offset";
        if ((same_name(m->path+base,target) || same_name(m->path+base,control)) &&
            !(slash(m->path[0]) || (n>=3 && letter(m->path[0]) && m->path[1]==':' && slash(m->path[2]))))
            return "matched_path_not_rooted"; /* Don't invent a missing path prefix. */
    }
    return 0;
}
static int module_lines(QUERY_SYSTEM query) {
    U32 used=0, targets=0, controls=0;
    STATUS rc=query?query(SystemModuleInformation,&snapshot,sizeof(snapshot),&used):0;
    const char *reason;
    if (!query) reason="api_unavailable";
    else if (rc!=0) reason=(U32)rc==0xC0000004UL || (U32)rc==0xC0000023UL ? "buffer_too_small":"query_failed";
    else reason=check_list(&snapshot,used);
    text("modules class=11 ntstatus="); ntstatus(query!=0,rc); text(" valid=");
    if (reason) {
        text("0 reason="); text(reason); text("\r\nsummary total=NA target_matches=NA control_matches=NA\r\n");
        return 0;
    }
    text("1 reason=ok\r\n");
    for (U32 i=0; i<snapshot.count; ++i) {
        const MODULE32 *m=&snapshot.items[i]; const U8 *name=m->path+m->name_offset;
        if (same_name(name,target)) { ++targets; text("module role=target basename="); text(target); }
        else if (same_name(name,control)) { ++controls; text("module role=control basename="); text(control); }
        else continue;
        text(" size_of_image="); if (m->image_size) number(m->image_size); else text("NA");
        text(" path_pct="); path_pct(m->path); text("\r\n");
    }
    text("summary total="); number(snapshot.count); text(" target_matches="); number(targets);
    text(" control_matches="); number(controls); text("\r\n");
    return controls==1;
}
void mainCRTStartup(void) {
    output=GetStdHandle((U32)-11);  /* STD_OUTPUT_HANDLE */
    HANDLE nt=GetModuleHandleW(L"ntdll.dll"); /* lookup only, no LoadLibrary */
    GET_VERSION ver=nt?(GET_VERSION)GetProcAddress(nt,"RtlGetVersion"):0;
    QUERY_SYSTEM query=nt?(QUERY_SYSTEM)GetProcAddress(nt,"NtQuerySystemInformation"):0;
    text("observer=1 machine=ARMNT\r\n");
    int ok=version_line(ver);
    ok &= ci_line(query);
    ok &= module_lines(query); /* Independent measurements also run on earlier failure. */
    text(ok?"observer=complete\r\n":"observer=incomplete\r\n");
    ExitProcess(ok?0:3);
}
