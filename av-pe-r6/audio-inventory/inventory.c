/* Read-only companion; it never opens a pin or makes a listening decision. */
#include <initguid.h>
#include "../audio-details/spk.h"
#include <cfgmgr32.h>
#include <ks.h>
#include <ksmedia.h>
#include <shellapi.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);

enum { COMPLETE = 20, PARTIAL = 21, REFUSED = 22, TIMEOUT = 23, USAGE = 64 };
#define N(x) (sizeof(x)/sizeof((x)[0]))
#define TEXT_LIMIT 4096
#define IFACE_LIMIT 65536u
#define ITEM_LIMIT 256u
static char report[TEXT_LIMIT];
static unsigned used;
static int clipped, route_only;
static unsigned route_rows,route_omitted;

/* Only the worker touches this buffer until it exits. */
void note(const char *fmt,...) {
    if (route_only) {
        if (!strncmp(fmt,"EPCHK ",6)) { if (route_rows++>=6) { ++route_omitted; return; } }
        else if (strncmp(fmt,"active_render=",14)) return;
    }
    if (clipped || used>=sizeof(report)-2) { clipped=1; return; }
    va_list ap; va_start(ap,fmt);
    int n=_vsnprintf(report+used,sizeof(report)-used-2,fmt,ap);
    va_end(ap);
    if (n<0 || (unsigned)n>=sizeof(report)-used-2) { report[used]=0; clipped=1; return; }
    used+=(unsigned)n; report[used++]='\r'; report[used++]='\n'; report[used]=0;
}
void wide_note(const char *key,const WCHAR *value) {
    /* No device paths, names or other machine-supplied text in the photograph. */
    if (route_only) return;
    if (!strcmp(key,"target.version")) {
        char v[24]; unsigned i=0;
        while (i<N(v)-1 && value[i] && ((value[i]>=L'0' && value[i]<=L'9') || value[i]==L'.')) { v[i]=(char)value[i]; ++i; }
        v[i]=0; note("Active driver version: %s",i && !value[i] ? v : "not numeric");
    } else if (!strcmp(key,"audio.service_not_running_or_unobservable")) {
        note("%s not running or not observable",!lstrcmpW(value,L"Audiosrv")?"Audiosrv":"AudioEndpointBuilder");
    }
}
static int ram_pe(void) {
    SYSTEM_INFO sys; RTL_OSVERSIONINFOW v={0}; WCHAR w[512]; HKEY key=NULL;
    v.dwOSVersionInfoSize=sizeof(v); GetNativeSystemInfo(&sys);
    if (sys.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_ARM || RtlGetVersion(&v) ||
        v.dwMajorVersion!=10 || v.dwMinorVersion!=0 || v.dwBuildNumber!=15035) return 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\MiniNT",0,KEY_READ,&key)!=ERROR_SUCCESS) return 0;
    RegCloseKey(key);
    UINT len=GetSystemWindowsDirectoryW(w,N(w));
    if (!len || len>=N(w) || lstrcmpiW(w,L"X:\\Windows")) return 0;
    return GetDriveTypeW(L"X:\\")==DRIVE_RAMDISK || (QueryDosDeviceW(L"X:",w,N(w)) && !_wcsnicmp(w,L"\\Device\\Ramdisk",15));
}

/* Lists are from CM, scoped by the *device instance*, not friendly name. A single
   NUL denotes an empty list; a nonempty list must end with an extra NUL. */
int count_multisz(const WCHAR *s,ULONG size) {
    unsigned i=0; int count=0;
    while (i<size) {
        if (!s[i]) return count;
        while (i<size && s[i]) ++i;
        if (i==size) break;
        ++count; ++i;
    }
    return -1;
}
int iface_count(GUID *guid,WCHAR *board,ULONG flags,const char *name,const char *mode) {
    CONFIGRET cr=CR_SUCCESS; ULONG size=0;
    for (unsigned attempt=0;attempt<3;++attempt) {
        cr=CM_Get_Device_Interface_List_SizeW(&size,guid,board,flags);
        if (cr!=CR_SUCCESS) { note("%s/%s size CR=0x%08lx",name,mode,cr); return -1; }
        if (!size || size>IFACE_LIMIT) { note("%s/%s size out of bounds: %lu",name,mode,size); return -1; }
        WCHAR *buf=HeapAlloc(GetProcessHeap(),0,size*sizeof(*buf));
        if (!buf) { note("%s/%s allocation unavailable",name,mode); return -1; }
        memset(buf,0xff,size*sizeof(*buf));
        cr=CM_Get_Device_Interface_ListW(guid,board,buf,size,flags);
        int count=cr==CR_SUCCESS ? count_multisz(buf,size) : -1;
        HeapFree(GetProcessHeap(),0,buf);
        if (cr==CR_BUFFER_SMALL) continue;
        if (cr!=CR_SUCCESS) note("%s/%s list CR=0x%08lx",name,mode,cr);
        else if (count<0) note("%s/%s malformed list",name,mode);
        return count;
    }
    note("%s/%s changed repeatedly CR=0x%08lx",name,mode,cr); return -1;
}
#define GUID_FIELDS(a,b,c,...) {a,b,c,{__VA_ARGS__}}
#define GUID_INIT(values) GUID_FIELDS(values)
static int ks_snapshot(WCHAR *board) {
    static struct { const char *name; GUID guid; } cats[]={
        {"Audio",GUID_INIT(STATIC_KSCATEGORY_AUDIO)}, {"Render",GUID_INIT(STATIC_KSCATEGORY_RENDER)},
        {"Topology",GUID_INIT(STATIC_KSCATEGORY_TOPOLOGY)}, {"Realtime",GUID_INIT(STATIC_KSCATEGORY_REALTIME)}
    };
    int complete=1;
    note("Board KS interfaces: present / registered (all)");
    for (unsigned i=0;i<N(cats);++i) {
        int on=iface_count(&cats[i].guid,board,CM_GET_DEVICE_INTERFACE_LIST_PRESENT,cats[i].name,"present");
        int all=iface_count(&cats[i].guid,board,CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES,cats[i].name,"all");
        if (on<0 || all<0) complete=0;
        note("  %s: %d / %d",cats[i].name,on,all); /* -1 is unavailable, never zero */
    }
    return complete;
}

int render_snapshot(IMMDeviceEnumerator *en) {
    IMMDeviceCollection *list=NULL; UINT total=0; HRESULT hr;
    hr=IMMDeviceEnumerator_EnumAudioEndpoints(en,eRender,DEVICE_STATEMASK_ALL,&list);
    if (FAILED(hr) || !list) { note("MM enum all HR=0x%08lx%s",(DWORD)hr,list?"":" (no list)"); return 0; }
    hr=IMMDeviceCollection_GetCount(list,&total);
    if (FAILED(hr) || total>ITEM_LIMIT) {
        if (FAILED(hr)) note("MM count HR=0x%08lx",(DWORD)hr); else note("MM count exceeds limit: %u",total);
        IMMDeviceCollection_Release(list); return 0;
    }
    unsigned active=0,disabled=0,absent=0,unplugged=0,unknown=0;
    for (UINT i=0;i<total;++i) {
        IMMDevice *ep=NULL; DWORD state=0;
        const char *step="item"; hr=IMMDeviceCollection_Item(list,i,&ep);
        if (SUCCEEDED(hr) && ep) { step="state"; hr=IMMDevice_GetState(ep,&state); }
        if (ep) IMMDevice_Release(ep);
        if (FAILED(hr) || !ep || (state!=DEVICE_STATE_ACTIVE && state!=DEVICE_STATE_DISABLED &&
                                  state!=DEVICE_STATE_NOTPRESENT && state!=DEVICE_STATE_UNPLUGGED)) {
            if (!unknown) note("MM first unknown: #%u %s HR=0x%08lx state=0x%08lx",i,step,(DWORD)hr,state);
            ++unknown; continue;
        }
        if (state==DEVICE_STATE_ACTIVE) ++active;
        else if (state==DEVICE_STATE_DISABLED) ++disabled;
        else if (state==DEVICE_STATE_NOTPRESENT) ++absent;
        else ++unplugged;
    }
    IMMDeviceCollection_Release(list);
    note("All render devices (system-wide): %u",total);
    note("  active=%u  disabled=%u  not-present=%u",active,disabled,absent);
    note("  unplugged=%u  unknown=%u",unplugged,unknown);
    return !unknown;
}
static DWORD WINAPI collect(void *unused) {
    (void)unused;
    if (!ram_pe()) { note("Refused: expected ARM32 WinPE 15035 on X: RAM."); return REFUSED; }
    WCHAR board[SPK_INST_CAP]={0}; int b=board_id(board),s=stack_running();
    note("Board guard rc=%d; audio services rc=%d",b,s);
    int k=0,m=0;
    if (!b) k=ks_snapshot(board); else note("Board KS interfaces not queried.");
    if (!s) {
        HRESULT hr=CoInitializeEx(NULL,COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
            IMMDeviceEnumerator *en=NULL;
            hr=CoCreateInstance(&CLSID_MMDeviceEnumerator,NULL,CLSCTX_INPROC_SERVER,&IID_IMMDeviceEnumerator,(void **)&en);
            if (SUCCEEDED(hr) && en) {
                m=render_snapshot(en);
                if (!b) {
                    struct spk ctx={0}; ctx.enumerator=en; /* borrowed until both snapshots finish */
                    note("Fresh Field02 route check (no playback):");
                    route_only=1; int result=bind_speaker(&ctx,0); route_only=0;
                    if (route_omitted) note("Additional EPCHK rows omitted: %u",route_omitted);
                    note("  Preflight rc=%d (0=route only, never a listening pass)",result);
                    if (result!=SPK_OK && result!=SPK_NO_ENDPOINT && result!=SPK_AMBIGUOUS) m=0;
                    if (ctx.endpoint) IMMDevice_Release(ctx.endpoint);
                    CoTaskMemFree(ctx.endpoint_id);
                }
            } else note("MM create HR=0x%08lx",(DWORD)hr);
            if (en) IMMDeviceEnumerator_Release(en);
            CoUninitialize();
        } else note("COM init HR=0x%08lx",(DWORD)hr);
    } else note("MM inventory skipped: audio services not both RUNNING.");
    return k && m && !clipped ? COMPLETE : PARTIAL;
}
static int emit(const char *s) {
    DWORD n=(DWORD)strlen(s),written=0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),s,n,&written,NULL) && n==written;
}
void mainCRTStartup(void) {
    int argc=0; WCHAR **args=CommandLineToArgvW(GetCommandLineW(),&argc);
    int quiet=args && argc==2 && !lstrcmpW(args[1],L"--stdout");
    int valid=args && (argc==1 || quiet);
    if (args) LocalFree(args);
    if (!valid) { emit("Usage: SPKDIAG.EXE [--stdout]\r\n"); ExitProcess(USAGE); }
    DWORD rc=PARTIAL;
    const char *body="Inventory worker did not complete. No sound tested.\r\n";
    HANDLE th=CreateThread(NULL,0,collect,NULL,0,NULL);
    if (th) {
        DWORD wait=WaitForSingleObject(th,20000);
        if (wait==WAIT_OBJECT_0 && GetExitCodeThread(th,&rc)) body=report;
        else if (wait==WAIT_TIMEOUT) { rc=TIMEOUT; body="Inventory timed out after 20 s. Counts unavailable.\r\n"; }
        CloseHandle(th);
    }
    int wrote=emit(body);
    if (body==report && clipped) wrote=emit("Additional rows truncated.\r\n") && wrote;
    if (!wrote && quiet && rc==COMPLETE) rc=PARTIAL;
    const char *tag=rc==COMPLETE?"SPKDIAG status=SNAPSHOT_ONLY rc=20\r\n":rc==REFUSED?"SPKDIAG status=REFUSED rc=22\r\n":
                    rc==TIMEOUT?"SPKDIAG status=TIMEOUT rc=23\r\n":"SPKDIAG status=INCOMPLETE rc=21\r\n";
    if (!emit(tag) && quiet && rc==COMPLETE) rc=PARTIAL;
    if (!quiet) MessageBoxA(NULL,body,"Mocha speaker inventory | no sound tested",MB_OK|MB_SETFOREGROUND|MB_TOPMOST);
    TerminateProcess(GetCurrentProcess(),rc); ExitProcess(rc);
}
