#include "health.h"

typedef struct { WORD page, usage; DWORD flags; HWND target; } RawDevice;
typedef struct { DWORD type, size; HANDLE device; WPARAM w; DWORD stride, count; BYTE data[1024]; } RawHid;
_Static_assert(__builtin_offsetof(RawHid, data) == 24 && sizeof(RawDevice) == 12, "ARMNT raw input ABI");
API BOOL __stdcall RegisterRawInputDevices(const RawDevice *, UINT, UINT);
API UINT __stdcall GetRawInputData(HANDLE, UINT, void *, UINT *, UINT);
DWORD raw_error, raw_reports, raw_tip, raw_lift, raw_unmatched;

void start_raw(HWND window)
{
    RawDevice device = { 0x0d, 4, 0x100, window }; /* RIDEV_INPUTSINK: observe, preserve legacy input */
    raw_error = RegisterRawInputDevices(&device, 1, sizeof(device)) ? 0 : GetLastError();
    check_log(L"RAW_REGISTER_ERROR", raw_error);
}

void observe_raw(HANDLE handle)
{
    RawHid raw;
    UINT size = sizeof(raw);
    UINT n = GetRawInputData(handle, 0x10000003, &raw, &size, 16);
    if (n == (UINT)-1) { raw_error = GetLastError(); return; }
    if (n < 24 || raw.type != 2 || raw.size > n || raw.size < 24 || raw.stride != 10 ||
        raw.count > (raw.size - 24) / 10 || !mocha_hid_handle(raw.device)) { ++raw_unmatched; return; }
    for (UINT i = 0; i < raw.count; ++i) {
        const BYTE *r = raw.data + i * 10;
        if (r[0] != 1 || r[2] || r[9] != 1 || r[1] > 1) { ++raw_unmatched; continue; }
        ++raw_reports;
        if (r[1]) ++raw_tip; else ++raw_lift;
    }
}
