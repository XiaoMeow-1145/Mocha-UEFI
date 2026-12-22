#include "health.h"

API HANDLE __stdcall CreateThread(void *, DWORD, DWORD (__stdcall *)(void *), void *, DWORD, DWORD *);
API void __stdcall AcquireSRWLockExclusive(void *);
API void __stdcall ReleaseSRWLockExclusive(void *);

HealthLines health;
static DWORD log_lock;

void check_log(LPCWSTR event, DWORD value)
{
    AcquireSRWLockExclusive(&log_lock);
    log_event(event, value);
    ReleaseSRWLockExclusive(&log_lock);
}

LPCWSTR source_name(DWORD n)
{
    switch (n) {
    case 1: return L"RMI4";
    case 2: return L"mXT";
    case 127: return L"fixture";
    default: return L"none";
    }
}

/* UI owns busy. Workers own separate buffers until their completion message.
 * An EFI call can stall independently of the Windows diagnostics and paint. */
typedef struct { HWND window; UINT index; BOOL busy, log, enumerate; HealthLines result; } Worker;
static Worker workers[2];

static DWORD __stdcall sample_worker(void *context)
{
    Worker *w = context;
    if (w->index) windows_status(&w->result, w->log, w->enumerate);
    else firmware_status(&w->result, w->log);
    PostMessageW(w->window, WM_HEALTH_READY, w->index, 0);
    return 0;
}

void refresh_health(HWND window, UINT tick)
{
    for (UINT i = 0; i < COUNT(workers); ++i) {
        Worker *w = &workers[i];
        if (w->busy) continue;
        w->window = window;
        w->index = i;
        w->log = !(tick % 10);
        w->enumerate = !(tick % 5) || !health.pnp[0];
        w->busy = TRUE;
        HANDLE thread = CreateThread(NULL, 0, sample_worker, w, 0, NULL);
        if (thread) CloseHandle(thread);
        else {
            w->busy = FALSE;
            wsprintfW(i ? health.driver : health.fw, L"Diagnostic worker error %u", GetLastError());
        }
    }
}

void complete_health(UINT i)
{
    if (i >= COUNT(workers) || !workers[i].busy) return;
    HealthLines *r = &workers[i].result;
    if (i) {
        memcpy(health.pnp, r->pnp, sizeof(*r) - __builtin_offsetof(HealthLines, pnp));
        publish_hid_paths();
    } else {
        memcpy(&health, r, __builtin_offsetof(HealthLines, pnp));
    }
    workers[i].busy = FALSE;
}
