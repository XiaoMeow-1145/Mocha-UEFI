#include "health.h"

typedef struct { DWORD a; WORD b, c; BYTE d[8]; } Guid;
API DWORD __stdcall CM_Get_Device_ID_List_SizeW(DWORD *, LPCWSTR, DWORD);
API DWORD __stdcall CM_Get_Device_ID_ListW(LPCWSTR, LPWSTR, DWORD, DWORD);
API DWORD __stdcall CM_Locate_DevNodeW(DWORD *, LPWSTR, DWORD);
API DWORD __stdcall CM_Get_DevNode_Status(DWORD *, DWORD *, DWORD, DWORD);
API DWORD __stdcall CM_Get_Parent(DWORD *, DWORD, DWORD);
API DWORD __stdcall CM_Get_Device_Interface_ListW(const Guid *, LPCWSTR, LPWSTR, DWORD, DWORD);
API BOOL __stdcall DeviceIoControl(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
API UINT __stdcall GetRawInputDeviceInfoW(HANDLE, UINT, void *, UINT *);

static const Guid diag_guid = MOCHA_DIAG_GUID;
static const Guid hid_guid = {0x4d1e55b2,0xf16f,0x11cf,{0x88,0xcb,0x00,0x11,0x11,0x00,0x00,0x30}};
static WCHAR ids[65536], source_id[256];
typedef struct { WCHAR names[8][384]; UINT count; } HidPaths;
static HidPaths working_paths, window_paths;
static DWORD source_status, source_problem, hid_count, hid_started;
static BOOL source_found;

static WCHAR fold(WCHAR ch) { return ch >= 'a' && ch <= 'z' ? (WCHAR)(ch - 32) : ch; }
static BOOL prefix(LPCWSTR text, LPCWSTR wanted)
{
    while (*wanted) if (fold(*text++) != fold(*wanted++)) return FALSE;
    return TRUE;
}

void publish_hid_paths(void) { window_paths = working_paths; }

BOOL mocha_hid_handle(HANDLE device)
{
    WCHAR name[384];
    UINT capacity = COUNT(name);
    if (!device || !window_paths.count) return FALSE;
    /* 15035 returns the number of WCHARs INCLUDING the NUL on success.
     * The in/out capacity is unchanged. It is written for size queries. */
    UINT copied = GetRawInputDeviceInfoW(device, 0x20000007, name, &capacity);
    if (!copied || copied > COUNT(name) || name[copied - 1]) return FALSE;
    for (UINT i = 0; i < window_paths.count; ++i)
        if (prefix(name, window_paths.names[i]) && prefix(window_paths.names[i], name)) return TRUE;
    return FALSE;
}

static BOOL descendant(DWORD node, DWORD source)
{
    for (UINT n = 0; n < 32; ++n) {
        DWORD parent;
        if (CM_Get_Parent(&parent, node, 0) || parent == node) break;
        if (parent == source) return TRUE;
        node = parent;
    }
    return FALSE;
}

static DWORD enumerate_source(void)
{
    DWORD count, flags = 0x100, source = 0; /* CM_GETIDLIST_FILTER_PRESENT */
    DWORD rc = CM_Get_Device_ID_List_SizeW(&count, NULL, flags);
    if (rc) { flags = 0; rc = CM_Get_Device_ID_List_SizeW(&count, NULL, flags); }
    source_found = FALSE;
    source_status = source_problem = hid_count = hid_started = working_paths.count = 0;
    source_id[0] = 0;
    if (rc || !count || count > COUNT(ids)) return rc ? rc : 0x1a;
    rc = CM_Get_Device_ID_ListW(NULL, ids, count, flags);
    if (rc) return rc;
    /* Prefer board ACPI even when a ROOT development device also exists. */
    LPWSTR best = NULL;
    for (LPWSTR id = ids; *id; id += wlen(id) + 1) {
        BOOL acpi = prefix(id, L"ACPI\\MCHA0001\\");
        if (!acpi && (best || !prefix(id, L"ROOT\\MCHA0001\\"))) continue;
        DWORD candidate;
        if (!CM_Locate_DevNodeW(&candidate, id, 0)) { best = id; source = candidate; if (acpi) break; }
    }
    if (!best) return 0;
    source_found = TRUE;
    if (!wcopy(source_id, COUNT(source_id), best)) return 0x1a;
    rc = CM_Get_DevNode_Status(&source_status, &source_problem, source, 0);
    if (rc) return rc;
    for (LPWSTR id = ids; *id; id += wlen(id) + 1) {
        DWORD node, status, problem;
        if (!prefix(id, L"HID\\") || CM_Locate_DevNodeW(&node, id, 0) || !descendant(node, source)) continue;
        ++hid_count;
        if (!CM_Get_DevNode_Status(&status, &problem, node, 0) && (status & 8) && !(status & 0x400) && !problem)
            ++hid_started;
        WCHAR list[768];
        if (!CM_Get_Device_Interface_ListW(&hid_guid, id, list, COUNT(list), 0)) {
            for (LPWSTR path = list; *path && working_paths.count < COUNT(working_paths.names); path += wlen(path) + 1)
                if (wcopy(working_paths.names[working_paths.count], COUNT(working_paths.names[0]), path))
                    ++working_paths.count;
        }
    }
    return 0;
}

static DWORD stats_read(MochaVhfStats *s)
{
    WCHAR path[768];
    if (!source_found) return 1168; /* ERROR_NOT_FOUND */
    DWORD rc = CM_Get_Device_Interface_ListW(&diag_guid, source_id, path, COUNT(path), 0);
    if (rc || !path[0]) return rc ? (0xe0000000u | rc) : 1168;
    HANDLE handle = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handle == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD length = 0, error = 0;
    if (!DeviceIoControl(handle, IOCTL_MOCHA_GET_STATS, NULL, 0, s, sizeof(*s), &length, NULL))
        error = GetLastError();
    else if (length != sizeof(*s) || s->size != length || s->magic != MOCHA_STATS_MAGIC || s->version != MOCHA_STATS_VERSION)
        error = 11; /* ERROR_BAD_FORMAT */
    CloseHandle(handle);
    return error;
}

void windows_status(HealthLines *line, BOOL log, BOOL enumerate)
{
    static DWORD pnp_rc;
    if (enumerate) pnp_rc = enumerate_source();
    if (pnp_rc) wsprintfW(line->pnp, L"PnP enumeration error   CM %X", pnp_rc);
    else wsprintfW(line->pnp, L"PnP source %s    status %08X    problem %u    HID started %u/%u",
                   !source_found ? L"absent" : prefix(source_id, L"ACPI") ? L"ACPI" : L"ROOT",
                   source_status, source_problem, hid_started, hid_count);
    MochaVhfStats s;
    DWORD error = stats_read(&s);
    if (log) {
        check_log(L"PNP_SOURCE_FOUND", source_found);
        check_log(L"PNP_SOURCE_STATUS", source_status);
        check_log(L"PNP_SOURCE_PROBLEM", source_problem);
        check_log(L"PNP_HID_STARTED", hid_started);
        check_log(L"VHF_DIAG_ERROR", error);
    }
    if (error) {
        wsprintfW(line->driver, L"Driver counters unavailable   error %08X   (require 0.2.1.0)", error);
        line->samples[0] = line->edges[0] = line->vhf[0] = 0;
        return;
    }
    wsprintfW(line->driver, L"VHF %s   polls %u   NT %08X   bytes %u   read %u ms   gap %u/%u ms",
              s.running ? (s.in_read ? L"reading" : L"D0") : L"stopped", s.polls, s.read_status, s.length,
              s.read_ms, s.gap_ms, s.max_gap_ms);
    wsprintfW(line->samples, L"MTCH %s   seq %u   xy %u,%u   tip %u   valid %u   fresh %u",
              source_name(s.source), s.sequence, s.x, s.y, s.tip, s.valid, s.fresh);
    wsprintfW(line->edges, L"Samples down/up %u/%u   busy %u   errors %u   rejected %u   decode %d",
              s.sample_down, s.sample_up, s.not_ready, s.errors, s.rejected, (INT)s.decode);
    wsprintfW(line->vhf, L"VHF D/M/U/C %u/%u/%u/%u   sent/fail %u/%u   NT %08X   retry %u",
              s.down, s.moves, s.up, s.cancel, s.submit_ok, s.submit_fail, s.submit_status, s.pending);
    if (log) {
        check_log(L"VHF_POLL_COUNT", s.polls); check_log(L"VHF_NTSTATUS", s.read_status);
        check_log(L"VHF_DECODE", s.decode); check_log(L"VHF_SOURCE", s.source); check_log(L"VHF_SEQ", s.sequence);
        check_log(L"VHF_VALID", s.valid); check_log(L"VHF_FRESH", s.fresh);
        check_log(L"VHF_SAMPLE_DOWN", s.sample_down); check_log(L"VHF_SAMPLE_UP", s.sample_up);
        check_log(L"VHF_DOWN", s.down); check_log(L"VHF_UP", s.up);
        check_log(L"VHF_SUBMIT_OK", s.submit_ok); check_log(L"VHF_SUBMIT_FAIL", s.submit_fail);
        check_log(L"VHF_LAST_SUBMIT_STATUS", s.submit_status); check_log(L"VHF_GAP_MS", s.gap_ms);
    }
}
