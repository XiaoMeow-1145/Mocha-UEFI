#include "health.h"
#include "wire.h"

#define FW_GUID L"{885735a1-b302-48d0-8920-4d4f43485450}"
typedef struct { DWORD low; LONG high; } Luid;
typedef struct { DWORD count; Luid luid; DWORD attributes; } TokenPrivileges;
API BOOL __stdcall OpenProcessToken(HANDLE, DWORD, HANDLE *);
API BOOL __stdcall LookupPrivilegeValueW(LPCWSTR, LPCWSTR, Luid *);
API BOOL __stdcall AdjustTokenPrivileges(HANDLE, BOOL, TokenPrivileges *, DWORD, TokenPrivileges *, DWORD *);

static DWORD fw_read(LPCWSTR name, BOOL snapshot, FwHealth *out)
{
    BYTE bytes[64];
    DWORD n = GetFirmwareEnvironmentVariableW(name, FW_GUID, bytes, sizeof(bytes));
    if (!n) return GetLastError();
    return fw_decode(bytes, n, snapshot, out) ? 0 : 11; /* ERROR_BAD_FORMAT */
}

static void i2c_sample_line(WCHAR *line, LPCWSTR label, BOOL present, const FwI2cSample *s)
{
    if (present) {
        wsprintfW(line, L"%s  P58 %08X  F60 %08X  GPIO %08X  IRQ %08X  SCL/SDA %u/%u",
                  label, s->packet, s->fifo, s->lines, s->irq, (s->lines >> 4) & 1, (s->lines >> 5) & 1);
    } else {
        wsprintfW(line, L"%s  no sample", label);
    }
}

static void i2c_status(HealthLines *line, BOOL log)
{
    BYTE bytes[56];
    FwI2cBoot t;
    DWORD n = GetFirmwareEnvironmentVariableW(L"MochaTouchI2cBoot", FW_GUID, bytes, sizeof(bytes));
    DWORD error = n ? (fw_decode_i2c(bytes, n, &t) ? 0 : 11) : GetLastError();
    if (error) {
        wsprintfW(line->bus, L"I2C boot record unavailable    Win32 %u", error);
        if (log) check_log(L"MTIB_WIN32_ERROR", error);
        return;
    }
    WCHAR address[8];
    if (t.address) wsprintfW(address, L"%02X", t.address);
    else wcopy(address, COUNT(address), L"--");
    wsprintfW(line->bus, L"I2C boot  stage %u  rc %d  addr %s  queued %u  result %d  flags %02X",
              t.stage, t.boot_rc, address, (t.flags >> 2) & 1, t.result, t.flags);
    i2c_sample_line(line->before, L"Before", t.flags & 1, &t.before);
    i2c_sample_line(line->after, L"After", t.flags & 2, &t.after);
    if (log) {
        check_log(L"MTIB_STATUS", t.status);
        check_log(L"MTIB_STAGE", t.stage);
        check_log(L"MTIB_BOOT_RC", (DWORD)t.boot_rc);
        check_log(L"MTIB_FLAGS", t.flags);
        check_log(L"MTIB_ADDRESS", t.address);
        check_log(L"MTIB_RESULT", (DWORD)t.result);
        check_log(L"MTIB_BEFORE_P58", t.before.packet);
        check_log(L"MTIB_BEFORE_F60", t.before.fifo);
        check_log(L"MTIB_BEFORE_GPIO", t.before.lines);
        check_log(L"MTIB_BEFORE_IRQ", t.before.irq);
        check_log(L"MTIB_AFTER_P58", t.after.packet);
        check_log(L"MTIB_AFTER_F60", t.after.fifo);
        check_log(L"MTIB_AFTER_GPIO", t.after.lines);
        check_log(L"MTIB_AFTER_IRQ", t.after.irq);
    }
}

void firmware_status(HealthLines *line, BOOL log)
{
    static LPCWSTR const stages[] = { L"awaiting probe", L"platform failed", L"probe failed",
        L"controller ready", L"runtime MMIO missing" };
    FwHealth f;
    HANDLE token;
    TokenPrivileges request = {1, {0, 0}, 2}, previous = {0};
    DWORD previous_size = 0, error = 0, snap_error = 0;
    BOOL snapshot = FALSE;
    line->bus[0] = line->before[0] = line->after[0] = 0;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, &token)) {
        error = GetLastError();
    } else {
        if (!LookupPrivilegeValueW(NULL, L"SeSystemEnvironmentPrivilege", &request.luid)) {
            error = GetLastError();
        } else {
            SetLastError(0);
            BOOL granted = AdjustTokenPrivileges(token, FALSE, &request, sizeof(previous), &previous, &previous_size);
            error = GetLastError();
            if (granted && !error) {
                snap_error = fw_read(L"MochaTouchSnapshot", TRUE, &f);
                snapshot = !snap_error;
                if (!snapshot) error = fw_read(L"MochaTouchDiag", FALSE, &f);
                i2c_status(line, log);
            }
            if (granted && previous.count) AdjustTokenPrivileges(token, FALSE, &previous, 0, NULL, NULL);
        }
        CloseHandle(token);
    }
    line->probe[0] = line->runtime[0] = 0;
    if (error) {
        wsprintfW(line->fw, L"Firmware unavailable    MTDG / privilege Win32 %u    MTSN %u", error, snap_error);
        if (log) check_log(L"MTDG_WIN32_ERROR", error);
        return;
    }
    wsprintfW(line->fw, L"Firmware %s    stage %u    rc %d    %s", stages[f.status], f.stage,
              f.boot_rc, snapshot ? L"MTSN v1" : L"MTDG v1");
    if (snapshot) {
        wsprintfW(line->probe, L"%s @%02X mode %u   RMI %d/%X   mXT %d/%X   EBS/VA %u/%u   map %X/%X",
                  source_name(f.source), f.address, f.mode, f.rmi, f.evidence_rmi, f.mxt, f.evidence_mxt,
                  f.flags & 1, (f.flags >> 1) & 1, f.registered, f.mapped);
        wsprintfW(line->runtime, L"EFI polls %u   new %u   errors %u   last %d   bus rc %d   cache %u",
                  f.polls, f.samples, f.errors, f.last_poll, f.runtime_rc, (f.flags >> 2) & 1);
    } else {
        wsprintfW(line->probe, L"Legacy diagnostics    runtime counters unavailable (MTSN error %u)", snap_error);
    }
    if (log) {
        check_log(L"MTDG_STATUS", f.status);
        check_log(L"MTDG_STAGE", f.stage);
        check_log(L"MTDG_RESULT", (DWORD)f.boot_rc);
        check_log(L"MTSN_WIN32_ERROR", snap_error);
        if (snapshot) {
            check_log(L"MTSN_FLAGS", f.flags);
            check_log(L"MTSN_REGISTERED", f.registered);
            check_log(L"MTSN_MAPPED", f.mapped);
            check_log(L"MTSN_SOURCE", f.source);
            check_log(L"MTSN_ADDRESS", f.address);
            check_log(L"MTSN_PROBES", f.probes);
            check_log(L"MTSN_MODE", f.mode);
            check_log(L"MTSN_POLLS", f.polls);
            check_log(L"MTSN_SAMPLES", f.samples);
            check_log(L"MTSN_ERRORS", f.errors);
            check_log(L"MTSN_LAST_POLL", (DWORD)f.last_poll);
            check_log(L"MTSN_RUNTIME_RC", (DWORD)f.runtime_rc);
            check_log(L"MTSN_RMI_RESULT", (DWORD)f.rmi);
            check_log(L"MTSN_MXT_RESULT", (DWORD)f.mxt);
            check_log(L"MTSN_RMI_EVIDENCE", f.evidence_rmi);
            check_log(L"MTSN_MXT_EVIDENCE", f.evidence_mxt);
        }
    }
}
