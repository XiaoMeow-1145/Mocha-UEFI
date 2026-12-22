#ifndef MOCHA_CHECK_HEALTH_H
#define MOCHA_CHECK_HEALTH_H
#include "../../touch-win32/win_input.h"
#include "../vhf/diagnostics.h"

typedef struct {
    WCHAR fw[144], bus[144], before[144], after[144], probe[144], runtime[144];
    WCHAR pnp[144], driver[144], samples[144], edges[144], vhf[144];
} HealthLines;
extern HealthLines health;
#define WM_HEALTH_READY (WM_APP + 1)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
API INT __cdecl wsprintfW(LPWSTR, LPCWSTR, ...);
LPCWSTR source_name(DWORD source);
void refresh_health(HWND window, UINT tick);
void complete_health(UINT index);
void firmware_status(HealthLines *line, BOOL log);
void windows_status(HealthLines *line, BOOL log, BOOL enumerate);
void publish_hid_paths(void);
void check_log(LPCWSTR event, DWORD value);
/* 1 matches a HID interface in the observed Mocha source subtree. */
BOOL mocha_hid_handle(HANDLE device);
extern DWORD raw_error, raw_reports, raw_tip, raw_lift, raw_unmatched;
void start_raw(HWND window);
void observe_raw(HANDLE handle);
#endif
