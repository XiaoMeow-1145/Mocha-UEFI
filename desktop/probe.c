#include "win32.h"

extern LPCWSTR log_filename;

typedef LONG (__stdcall *QuerySystemInformation)(ULONG, LPVOID, ULONG, ULONG *);
typedef BOOL (__stdcall *OpenToken)(HANDLE, DWORD, HANDLE *);
typedef BOOL (__stdcall *LookupPrivilege)(LPCWSTR, LPCWSTR, LPVOID);
typedef BOOL (__stdcall *AdjustPrivileges)(HANDLE, BOOL, LPVOID, DWORD, LPVOID, DWORD *);

static void report(LPCWSTR event, DWORD value) {
    char line[256];
    const char hex[] = "0123456789abcdef";
    UINT length = 0;
    DWORD written;
    log_event(event, value);
    while (*event && length < 220) line[length++] = (char)*event++;
    line[length++] = ' ';
    line[length++] = '0';
    line[length++] = 'x';
    for (int shift = 28; shift >= 0; shift -= 4) line[length++] = hex[(value >> shift) & 15];
    line[length++] = '\r';
    line[length++] = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, length, &written, NULL);
}

static void firmware_read(void) {
    HANDLE token = NULL;
    HMODULE advapi = LoadLibraryW(L"advapi32.dll");
    if (!advapi) {
        report(L"ADVAPI_LOAD_ERROR", GetLastError());
    } else {
        OpenToken openToken = (OpenToken)GetProcAddress(advapi, "OpenProcessToken");
        LookupPrivilege lookup = (LookupPrivilege)GetProcAddress(advapi, "LookupPrivilegeValueW");
        AdjustPrivileges adjust = (AdjustPrivileges)GetProcAddress(advapi, "AdjustTokenPrivileges");
        if (openToken && lookup && adjust) {
            struct { DWORD count, luidLow; LONG luidHigh; DWORD attributes; } privilege;
            memset(&privilege, 0, sizeof(privilege));
            privilege.count = 1;
            privilege.attributes = 2;
            if (openToken(GetCurrentProcess(), 0x28, &token)) {
                if (lookup(NULL, L"SeSystemEnvironmentPrivilege", &privilege.luidLow)) {
                    SetLastError(0);
                    BOOL success = adjust(token, FALSE, &privilege, 0, NULL, NULL);
                    DWORD error = GetLastError();
                    report(L"SYSTEM_ENV_PRIVILEGE_API_SUCCESS", success);
                    report(L"SYSTEM_ENV_PRIVILEGE_ERROR", error);
                } else report(L"SYSTEM_ENV_PRIVILEGE_LOOKUP_ERROR", GetLastError());
                CloseHandle(token);
            } else report(L"PROCESS_TOKEN_OPEN_ERROR", GetLastError());
        } else report(L"PRIVILEGE_API_MISSING", GetLastError());
    }
    BYTE data[32];
    SetLastError(0);
    DWORD bytes = GetFirmwareEnvironmentVariableW(L"BootCurrent",
                    L"{8BE4DF61-93CA-11d2-AA0D-00E098032B8C}", data, sizeof(data));
    DWORD error = bytes ? 0 : GetLastError();
    report(L"FIRMWARE_BOOTCURRENT_BYTES", bytes);
    report(L"FIRMWARE_BOOTCURRENT_ERROR", error);
    if (bytes >= 2) report(L"FIRMWARE_BOOTCURRENT_VALUE", (DWORD)data[0] | ((DWORD)data[1] << 8));
    SetLastError(0);
    bytes = GetFirmwareEnvironmentVariableW(L"MochaDesktopMissingProbe",
                    L"{76F6194B-1BA5-492A-94A1-78D125B3827D}", data, sizeof(data));
    error = bytes ? 0 : GetLastError();
    report(L"FIRMWARE_MISSING_VARIABLE_BYTES", bytes);
    report(L"FIRMWARE_MISSING_VARIABLE_ERROR", error);
}

void mainCRTStartup(void) {
    log_filename = L"mocha-probe.log";
    for (LPCWSTR argument = GetCommandLineW(); *argument; ++argument) {
        LPCWSTR flag = L"--show-console";
        UINT index = 0;
        while (flag[index] && argument[index] == flag[index]) ++index;
        if (!flag[index]) {
            HWND console = GetConsoleWindow();
            if (console) ShowWindow(console, SW_RESTORE);
            report(L"STARTUP_CONSOLE_RESTORED", (DWORD)console);
            ExitProcess(0);
        }
    }
    report(L"ARM32_PROBE_ENTERED_MACHINE_ARMNT", 0x1c4);
    struct { ULONG length, options; } integrity;
    integrity.length = sizeof(integrity);
    integrity.options = 0;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    QuerySystemInformation query = (QuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (query) {
        LONG status = query(103, &integrity, sizeof(integrity), NULL);
        report(L"CODEINTEGRITY_QUERY_NTSTATUS", (DWORD)status);
        if (status >= 0) report(L"CODEINTEGRITY_OPTIONS", integrity.options);
    } else report(L"CODEINTEGRITY_QUERY_API_MISSING", GetLastError());
    firmware_read();
    report(L"ARM32_PROBE_COMPLETED", 0);
    ExitProcess(0);
}
