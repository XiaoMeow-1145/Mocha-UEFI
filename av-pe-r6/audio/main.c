#include "spk.h"
#include <shellapi.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);

static volatile LONG closed_log,log_error;
static int append_line(char *buf,int n) {
    DWORD written=0; buf[n++]='\r'; buf[n++]='\n';
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,(DWORD)n,&written,NULL) && written==(DWORD)n;
}
void note(const char *fmt,...) {
    if (InterlockedCompareExchange(&closed_log,0,0)) return;
    char buf[1152]; va_list ap; va_start(ap,fmt); int n=_vsnprintf(buf,sizeof(buf)-2,fmt,ap); va_end(ap);
    if (n<0 || (unsigned)n>=sizeof(buf)-2 || !append_line(buf,n)) InterlockedExchange(&log_error,1);
}
void wide_note(const char *key,const WCHAR *value) {
    char s[768];
    if (!WideCharToMultiByte(CP_UTF8,0,value,-1,s,sizeof(s),NULL,NULL)) { note("%s=<unprintable>",key); return; }
    for (char *p=s;*p;p++) if ((unsigned char)*p<32) *p='?';
    note("%s=%s",key,s);
}
static const char *status_name(int rc) {
    switch(rc) {
    case SPK_OK:return "PASS_PHYSICAL"; case SPK_ABSENT:return "TARGET_ABSENT"; case SPK_NOT_READY:return "TARGET_NOT_READY";
    case SPK_STACK:return "STACK_UNAVAILABLE"; case SPK_NO_ENDPOINT:return "NO_BOUND_ENDPOINT"; case SPK_AMBIGUOUS:return "AMBIGUOUS";
    case SPK_PLAY_FAILED:return "PLAYBACK_FAILED"; case SPK_NO_WITNESS:return "NOT_CONFIRMED"; case SPK_TIMEOUT:return "TIMEOUT";
    case SPK_USAGE:return "USAGE"; default:return "INTERNAL_ERROR";
    }
}
static int pe_environment(void) {
    RTL_OSVERSIONINFOW v={0}; v.dwOSVersionInfoSize=sizeof(v); HKEY key=NULL; SYSTEM_INFO sys;
    GetNativeSystemInfo(&sys);
    if (RtlGetVersion(&v) || v.dwMajorVersion!=10 || v.dwBuildNumber!=15035 || sys.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_ARM) {
        note("expected native ARM32 Windows 10 build 15035"); return 0;
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\MiniNT",0,KEY_READ,&key)!=ERROR_SUCCESS) {
        note("WinPE marker unavailable; refusing audio on an installed OS"); return 0;
    }
    RegCloseKey(key); return 1;
}
static DWORD WINAPI worker(void *unused) {
    (void)unused; int argc=0; LPWSTR *argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if (!argv) return SPK_INTERNAL;
    LocalFree(argv);
    if (argc!=1) { note("Usage: SPKCHECK.EXE (no arguments; real-time listener required)"); return SPK_USAGE; }
    if (!pe_environment()) return SPK_STACK;
    HRESULT hr=CoInitializeEx(NULL,COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return audio_failure("CoInitializeEx",hr,SPK_STACK);
    const struct spk_ops ops={bind_speaker,ask_listener,play_sequence}; struct spk ctx={0};
    int r=field_gate(&ops,&ctx);
    if (ctx.endpoint) IMMDevice_Release(ctx.endpoint);
    if (ctx.enumerator) IMMDeviceEnumerator_Release(ctx.enumerator);
    CoTaskMemFree(ctx.endpoint_id); CoUninitialize(); return (DWORD)r;
}
void mainCRTStartup(void) {
    /* External COM/PnP calls can block. A distinct supervisor enforces a process-wide bound. */
    DWORD rc=SPK_INTERNAL; HANDLE th=CreateThread(NULL,0,worker,NULL,0,NULL);
    if (th) {
        DWORD wait=WaitForSingleObject(th,82000);
        if (wait==WAIT_TIMEOUT) rc=SPK_TIMEOUT;
        else if (wait!=WAIT_OBJECT_0 || !GetExitCodeThread(th,&rc) || rc==STILL_ACTIVE) rc=SPK_INTERNAL;
        CloseHandle(th);
    }
    InterlockedExchange(&closed_log,1);
    if (log_error && rc==SPK_OK) rc=SPK_INTERNAL;
    char line[96]; int n=_snprintf(line,sizeof(line)-2,"SPK_RESULT rc=%lu status=%s",rc,status_name((int)rc));
    if (n<0 || (unsigned)n>=sizeof(line)-2 || !append_line(line,n)) rc=SPK_INTERNAL;
    /* A stuck worker must not deadlock a process-detach notification at the deadline. */
    TerminateProcess(GetCurrentProcess(),rc);
    ExitProcess(rc);
}
