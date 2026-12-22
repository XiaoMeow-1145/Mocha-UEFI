/* The shipping RAM startup exposes only these fixed operations. */
#include "../../desktop/win32.h"

API DWORD __stdcall WaitForSingleObject(HANDLE, DWORD);
API BOOL __stdcall TerminateProcess(HANDLE, UINT);
API BOOL __stdcall GetExitCodeProcess(HANDLE, DWORD *);
API void __stdcall Sleep(DWORD);
API void __stdcall GetSystemTime(SYSTEMTIME *);
API DWORD __stdcall CM_Get_Device_ID_List_SizeW(DWORD *, LPCWSTR, DWORD);
API DWORD __stdcall CM_Get_Device_ID_ListW(LPCWSTR, LPWSTR, DWORD, DWORD);
API DWORD __stdcall CM_Locate_DevNodeW(DWORD *, LPWSTR, DWORD);
API DWORD __stdcall CM_Get_DevNode_Status(DWORD *, DWORD *, DWORD, DWORD);
API DWORD __stdcall CM_Get_DevNode_Registry_PropertyW(DWORD, DWORD, DWORD *, void *, DWORD *, DWORD);
API DWORD __stdcall CM_Get_Parent(DWORD *, DWORD, DWORD);
API DWORD __stdcall CM_Get_Device_IDW(DWORD, LPWSTR, DWORD, DWORD);

#define BIN L"X:\\Windows\\System32\\"
#define APP L"X:\\MochaTouch\\"
#define SOURCE L"ACPI\\MCHA0001\\"
#define LEAF APP L"Driver\\Developer.cer"
#define INF APP L"Driver\\MochaTouchVhf.inf"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
static WCHAR ids[65536], parent_id[256], service[256];
static const char digits[] = "0123456789abcdef";

static void put(const char *text)
{
    DWORD bytes = 0, written;
    while (text[bytes]) ++bytes;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, bytes, &written, NULL);
}

static void hex(DWORD value)
{
    char result[] = "0x00000000";
    for (int n = 0; n < 8; ++n) result[9-n] = digits[(value >> (4*n)) & 15];
    put(result);
}

static void number(DWORD value)
{
    char text[12];
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value);
    put(text + i);
}

static void wide(LPCWSTR text)
{
    char result[320];
    unsigned n = 0;
    while (*text && n < sizeof(result)-1) {
        WCHAR ch = *text++;
        result[n++] = ch < 128 ? (char)ch : '?';
    }
    result[n] = 0;
    put(result);
}

static void utc(void)
{
    SYSTEMTIME t;
    GetSystemTime(&t);
    put("UTC="); number(t.year); put("-"); number(t.month); put("-"); number(t.day);
    put(" "); number(t.hour); put(":"); number(t.minute); put(":"); number(t.second); put("\r\n");
}

static WCHAR fold(WCHAR c) { return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c; }
static BOOL prefix(LPCWSTR s, LPCWSTR p)
{
    while (*p) if (fold(*s++) != fold(*p++)) return FALSE;
    return TRUE;
}
static BOOL same(LPCWSTR a, LPCWSTR b) { return prefix(a,b) && prefix(b,a); }

static BOOL descendant(DWORD node)
{
    for (unsigned hops = 0; hops < 32; ++hops) {
        DWORD parent;
        if (CM_Get_Parent(&parent, node, 0) || parent == node ||
            CM_Get_Device_IDW(parent, parent_id, COUNT(parent_id), 0)) break;
        if (prefix(parent_id, SOURCE)) return TRUE;
        node = parent;
    }
    return FALSE;
}

/* Inspect present PnP nodes. A successful installer exit cannot substitute for this check. */
static DWORD snapshot(BOOL report)
{
    DWORD size = 0, flags = 0x100; /* CM_GETIDLIST_FILTER_PRESENT */
    DWORD rc = CM_Get_Device_ID_List_SizeW(&size, NULL, flags);
    if (rc) { flags = 0; rc = CM_Get_Device_ID_List_SizeW(&size, NULL, flags); }
    if (!rc && size <= COUNT(ids) && size) rc = CM_Get_Device_ID_ListW(NULL, ids, size, flags);
    else if (!rc) rc = 0x1a; /* CR_BUFFER_SMALL */
    if (rc) { if (report) { put("CM_ID_LIST="); hex(rc); put("\r\n"); } return 13; }
    BOOL found = FALSE, source_started = FALSE, hid_started = FALSE;
    for (LPWSTR id = ids; *id; ) {
        LPWSTR next = id;
        while (*next++) {}
        DWORD node = 0, status = 0, problem = 0, type = 0, bytes = sizeof(service);
        BOOL source = prefix(id, SOURCE), hid = prefix(id, L"HID\\");
        if (!CM_Locate_DevNodeW(&node, id, 0) && (source || descendant(node))) {
            rc = CM_Get_DevNode_Status(&status, &problem, node, 0);
            service[0] = 0;
            if (CM_Get_DevNode_Registry_PropertyW(node, 5, &type, service, &bytes, 0) || type != 1) service[0] = 0;
            service[COUNT(service)-1] = 0;
            BOOL started = !rc && (status & 0x8) && !(status & 0x400) && !problem;
            if (source) { found = TRUE; source_started |= started && same(service, L"MochaTouchVhf"); }
            if (hid && started) hid_started = TRUE;
            if (report) {
                put(source ? "SOURCE=" : "CHILD="); wide(id); put(" service="); wide(service);
                put(" status="); hex(status); put(" problem="); number(problem); put(" cr="); hex(rc); put("\r\n");
            }
        }
        id = next;
    }
    DWORD result = !found ? 10 : !source_started ? 11 : !hid_started ? 12 : 0;
    if (report) {
        put("PNP_RESULT="); number(result); put(" source="); number(found); put(" service_started=");
        number(source_started); put(" hid_descendant_started="); number(hid_started); put("\r\n");
    }
    return result;
}

typedef struct { LPCWSTR name, executable, arguments; DWORD seconds; } Stage;
static const Stage stages[] = {
    {L"init", BIN L"wpeinit.exe", L"", 60},
    {L"root", APP L"certutil.exe", L" -f -addstore Root " LEAF, 20},
    {L"publisher", APP L"certutil.exe", L" -f -addstore TrustedPublisher " LEAF, 20},
    {L"driver", BIN L"drvload.exe", L" " INF, 45},
    {L"pnp", APP L"TouchStage.exe", L" observe", 18}
};

static DWORD child(const Stage *stage)
{
    WCHAR command[400];
    unsigned n = 0;
    for (LPCWSTR p = stage->executable; *p; ++p) command[n++] = *p;
    for (LPCWSTR p = stage->arguments; *p; ++p) command[n++] = *p;
    command[n] = 0;
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process;
    startup.cb = sizeof(startup);
    startup.flags = 0x100; /* STARTF_USESTDHANDLES: preserve the per-stage redirected log */
    startup.stdInput = GetStdHandle((DWORD)-10);
    startup.stdOutput = GetStdHandle((DWORD)-11);
    startup.stdError = GetStdHandle((DWORD)-12);
    utc(); put("STAGE="); wide(stage->name); put(" deadline_seconds="); number(stage->seconds); put("\r\n");
    if (!CreateProcessW(stage->executable, command, NULL, NULL, TRUE, 0, NULL, APP, &startup, &process)) {
        DWORD error = GetLastError();
        put("CREATE_PROCESS_ERROR="); number(error); put("\r\n"); return 126;
    }
    CloseHandle(process.thread);
    DWORD rc = 125, wait = WaitForSingleObject(process.process, stage->seconds * 1000);
    if (wait == 0) {
        if (!GetExitCodeProcess(process.process, &rc)) rc = 125;
    } else {
        rc = wait == 258 ? 124 : 125;
        put("PROCESS_WAIT="); hex(wait); put("\r\n");
        TerminateProcess(process.process, rc);
        WaitForSingleObject(process.process, 1000);
    }
    CloseHandle(process.process);
    put("CHILD_EXIT="); hex(rc); put("\r\n");
    return rc;
}

/* cmd.exe can leave the whitespace before a removed redirection in its child's
 * command line. Accept exactly one bare or quoted stage, followed by whitespace. */
static BOOL only_argument(LPCWSTR arg, LPCWSTR name)
{
    BOOL quoted = *arg == '"';
    if (quoted) ++arg;
    while (*name) if (fold(*arg++) != fold(*name++)) return FALSE;
    if (quoted && *arg++ != '"') return FALSE;
    while (*arg == ' ' || *arg == '\t') ++arg;
    return *arg == 0;
}

void mainCRTStartup(void)
{
    LPWSTR arg = GetCommandLineW();
    if (*arg == '"') { ++arg; while (*arg && *arg != '"') ++arg; if (*arg) ++arg; }
    else while (*arg && *arg != ' ' && *arg != '\t') ++arg;
    while (*arg == ' ' || *arg == '\t') ++arg;
    if (only_argument(arg, L"observe")) {
        for (int trial = 0; trial < 10 && snapshot(FALSE); ++trial) Sleep(1000);
        ExitProcess(snapshot(TRUE));
    }
    for (unsigned i = 0; i < COUNT(stages); ++i) if (only_argument(arg, stages[i].name)) ExitProcess(child(&stages[i]));
    put("Expected init, root, publisher, driver or pnp\r\n"); ExitProcess(2);
}
