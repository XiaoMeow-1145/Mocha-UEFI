/* Filter property GETs only; no pin handles, streaming or fallback device. */
#include <initguid.h>
#include "../../av-pe-r6/audio-details/spk.h"
#include <cfgmgr32.h>
#include <devpkey.h>
#include <mmsystem.h>
#include <winioctl.h>
#include <ks.h>
#include <ksmedia.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "route.h"
NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);
CMAPI CONFIGRET WINAPI CM_Get_Device_Interface_PropertyW(LPCWSTR,const DEVPROPKEY *,DEVPROPTYPE *,PBYTE,PULONG,ULONG);
#define N(a) (sizeof(a)/sizeof((a)[0]))
#define G2(a,b,c,...) {a,b,c,{__VA_ARGS__}}
#define G(v) G2(v)
static const GUID pinset=G(STATIC_KSPROPSETID_Pin), toposet=G(STATIC_KSPROPSETID_Topology);
static const GUID major=G(STATIC_KSDATAFORMAT_TYPE_AUDIO), pcm=G(STATIC_KSDATAFORMAT_SUBTYPE_PCM),
    wavefmt=G(STATIC_KSDATAFORMAT_SPECIFIER_WAVEFORMATEX);
static GUID classes[]={G(STATIC_KSCATEGORY_AUDIO),G(STATIC_KSCATEGORY_RENDER),G(STATIC_KSCATEGORY_TOPOLOGY),G(STATIC_KSCATEGORY_REALTIME)};
static const char *const clsname[]={"AUDIO","RENDER","TOPOLOGY","REALTIME"};
struct req { KSP_PIN pin; KSMULTIPLE_ITEM list; KSDATARANGE_AUDIO range; };
_Static_assert(sizeof(WCHAR)==2 && sizeof(KSPROPERTY)==24 && sizeof(KSP_PIN)==32 &&
    offsetof(KSPIN_PHYSICALCONNECTION,SymbolicLinkName)==8 && sizeof(KSTOPOLOGY_CONNECTION)==16 &&
    offsetof(struct req,range)==40 && _Alignof(struct req)>=8 && sizeof(KSDATAFORMAT)==64 &&
    sizeof(struct req)==40+sizeof(KSDATARANGE_AUDIO) && ERROR_NOT_FOUND==KR_ITEM_NOT_FOUND &&
    KSPIN_DATAFLOW_IN==1 && KSPIN_DATAFLOW_OUT==2 && KSPIN_COMMUNICATION_NONE==0 &&
    KSPIN_COMMUNICATION_SINK==1 && KSPIN_COMMUNICATION_BOTH==3, "KS wire ABI");
void wide_note(const char *label,const WCHAR *value) {
    char text[KR_PATH]; size_t n=0;
    while(n<N(text)-1 && value[n] && value[n]>=32 && value[n]<=126) {text[n]=(char)value[n]; n++;}
    if(value[n]) {note("%s=NA(non-ASCII or limit)",label); return;} text[n]=0; note("%s=%s",label,text);
}
static int ram_pe(void) {
    SYSTEM_INFO si; RTL_OSVERSIONINFOW v={0}; WCHAR dir[512]; HKEY key=NULL;
    v.dwOSVersionInfoSize=sizeof(v); GetNativeSystemInfo(&si);
    if(si.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_ARM || RtlGetVersion(&v) ||
       v.dwMajorVersion!=10 || v.dwMinorVersion!=0 || v.dwBuildNumber!=15035) return 0;
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\MiniNT",0,KEY_QUERY_VALUE,&key)!=ERROR_SUCCESS) return 0;
    RegCloseKey(key); UINT n=GetSystemWindowsDirectoryW(dir,N(dir));
    return n && n<N(dir) && !lstrcmpiW(dir,L"X:\\Windows") && (GetDriveTypeW(L"X:\\")==DRIVE_RAMDISK ||
        (QueryDosDeviceW(L"X:",dir,N(dir)) && !_wcsnicmp(dir,L"\\Device\\Ramdisk",15)));
}
static int names_for(WCHAR *board,struct names roles[2]) {
    WCHAR paths[4096];
    for(unsigned c=0;c<N(classes);c++) {
        ULONG n=0; CONFIGRET cr=CM_Get_Device_Interface_List_SizeW(&n,&classes[c],board,CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        note("%s LIST_SIZE CR=0x%08lx chars=%lu",clsname[c],cr,n);
        if(cr || !n || n>N(paths)) return 0;
        memset(paths,0xff,n*sizeof(*paths)); cr=CM_Get_Device_Interface_ListW(&classes[c],board,paths,n,CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        note("%s LIST CR=0x%08lx",clsname[c],cr); if(cr) return 0;
        unsigned seen=0; ULONG off=0;
        while(off<n && paths[off]) {
            ULONG end=off; while(end<n && paths[end]) ++end;
            if(end==n || end-off<5 || end-off>=KR_PATH) return 0;
            WCHAR *path=paths+off; if(path[0]!='\\' || path[1]!='\\' || path[2]!='?' || path[3]!='\\') return 0;
            for(ULONG k=off;k<end;k++) if(paths[k]<32 || paths[k]>126) return 0;
            WCHAR ref[32]; ULONG b=sizeof(ref); DEVPROPTYPE type=0; memset(ref,0xff,sizeof(ref));
            cr=CM_Get_Device_Interface_PropertyW(path,&DEVPKEY_DeviceInterface_ReferenceString,&type,(PBYTE)ref,&b,0);
            note("%s REFERENCE CR=0x%08lx type=%lu bytes=%lu",clsname[c],cr,type,b);
            if(cr || type!=DEVPROP_TYPE_STRING || b<2 || b%2 || b>sizeof(ref) || ref[b/2-1] || (ULONG)(lstrlenW(ref)+1)!=b/2) return 0;
            int role=!lstrcmpiW(ref,L"Wave")?0:!lstrcmpiW(ref,L"Topology")?1:-1;
            if(role<0 || seen&(1u<<role) || (c!=0 && role!=(c==2)) || roles[role].count>=KR_ALIAS) return 0;
            for(unsigned i=0;i<2;i++) for(unsigned j=0;j<roles[i].count;j++)
                if(!lstrcmpiW((const WCHAR *)roles[i].path[j],path)) return 0;
            wide_note(role?"Topology.interface":"Wave.interface",path);
            memcpy(roles[role].path[roles[role].count++],path,(end-off+1)*sizeof(WCHAR));
            seen|=1u<<role; off=end+1;
        }
        if(off>=n || seen!=(c==0?3u:c==2?2u:1u)) return 0;
    }
    return roles[0].count==3 && roles[1].count==2;
}
static union { uint64_t align; uint8_t data[KR_LIMIT]; } out;
struct query { const char *name; unsigned filter; ULONG pin, id; };
static const struct query queries[KR_COUNT]={
    [KR_WAVE_PEER]={"Wave1.physical",0,1,KSPROPERTY_PIN_PHYSICALCONNECTION},
    [KR_TOPO_PEER]={"Topology0.physical",1,0,KSPROPERTY_PIN_PHYSICALCONNECTION},
    [KR_SPEAKER_PEER]={"Topology1.no_external_peer_reported",1,1,KSPROPERTY_PIN_PHYSICALCONNECTION},
    [KR_HOST_CATEGORY]={"Wave0.category",0,0,KSPROPERTY_PIN_CATEGORY},
    [KR_HOST_FLOW]={"Wave0.flow",0,0,KSPROPERTY_PIN_DATAFLOW},
    [KR_HOST_COMM]={"Wave0.communication",0,0,KSPROPERTY_PIN_COMMUNICATION},
    [KR_SPEAKER_CATEGORY]={"Topology1.category",1,1,KSPROPERTY_PIN_CATEGORY},
    [KR_SPEAKER_FLOW]={"Topology1.flow",1,1,KSPROPERTY_PIN_DATAFLOW},
    [KR_SPEAKER_COMM]={"Topology1.communication",1,1,KSPROPERTY_PIN_COMMUNICATION},
    [KR_WAVE_EDGES]={"Wave.connections",0,0,KSPROPERTY_TOPOLOGY_CONNECTIONS},
    [KR_TOPO_EDGES]={"Topology.connections",1,0,KSPROPERTY_TOPOLOGY_CONNECTIONS},
    [KR_INTERSECTION]={"Wave0.fixed_pcm_48000_2_16",0,0,KSPROPERTY_PIN_DATAINTERSECTION}
};

static struct kr_answer get(HANDLE h,KSPROPERTY *p,DWORD size) {
    struct kr_answer a={out.data,0,ERROR_INVALID_PARAMETER,0};
    if(p->Flags!=KSPROPERTY_TYPE_GET) return a;
    DWORD bytes=0;
    memset(out.data,0,sizeof(out.data));
    BOOL ok=DeviceIoControl(h,IOCTL_KS_PROPERTY,p,size,out.data,sizeof(out.data),&bytes,NULL);
    a.error=ok ? ERROR_SUCCESS : GetLastError(); a.bytes=bytes; a.ok=!!ok;
    return a;
}
static struct kr_answer query(HANDLE h,enum kr_item i) {
    struct req q={0}; KSPROPERTY *p=&q.pin.Property;
    p->Id=queries[i].id; p->Flags=KSPROPERTY_TYPE_GET;
    if(i==KR_WAVE_EDGES || i==KR_TOPO_EDGES) {
        p->Set=toposet; return get(h,p,sizeof(*p));
    }
    p->Set=pinset; q.pin.PinId=queries[i].pin;
    if(i!=KR_INTERSECTION) return get(h,p,sizeof(q.pin));
    q.list.Size=sizeof(q)-sizeof(q.pin); q.list.Count=1;
    q.range.DataRange.FormatSize=sizeof(q.range); q.range.DataRange.MajorFormat=major;
    q.range.DataRange.SubFormat=pcm; q.range.DataRange.Specifier=wavefmt; q.range.MaximumChannels=2;
    q.range.MinimumBitsPerSample=q.range.MaximumBitsPerSample=16;
    q.range.MinimumSampleFrequency=q.range.MaximumSampleFrequency=48000;
    return get(h,p,sizeof(q));
}
static const char *state(int v) { return v==KR_MATCH?"MATCH":v==KR_DIFFERENT?"DIFFERENT":"UNKNOWN"; }
static void details(enum kr_item i,struct kr_answer a) {
    if(!a.ok || a.bytes>KR_LIMIT) return;
    const uint8_t *b=a.data;
    if(i<=KR_SPEAKER_PEER) {
        size_t chars=kr_link_chars(b,a.bytes);
        if(chars) {
            char path[KR_PATH]; for(size_t j=0;j<chars;j++) path[j]=(char)b[8+2*j];
            path[chars]=0; note("  peer_pin=%lu path=%s",(DWORD)kr_u32(b+4),path);
        }
    } else if(i==KR_WAVE_EDGES || i==KR_TOPO_EDGES) {
        if(a.bytes>=8 && kr_u32(b)==a.bytes && (a.bytes-8)%16==0 && kr_u32(b+4)==(a.bytes-8)/16) {
            note("  edge_count=%lu (display up to 16)",(DWORD)kr_u32(b+4));
            for(size_t at=8;at<a.bytes && at<8+16*16;at+=16)
                note("  edge=%08lx/%lu -> %08lx/%lu",(DWORD)kr_u32(b+at),(DWORD)kr_u32(b+at+4),
                     (DWORD)kr_u32(b+at+8),(DWORD)kr_u32(b+at+12));
        }
    } else if(i==KR_INTERSECTION) {
        if(a.bytes>=80) note("  format_bytes=%lu tag=0x%04x channels=%u Hz=%lu avg_Bps=%lu align=%u bits=%u",
            (DWORD)kr_u32(b),(unsigned)b[64]+256u*b[65],(unsigned)b[66]+256u*b[67],(DWORD)kr_u32(b+68),
            (DWORD)kr_u32(b+72),(unsigned)b[76]+256u*b[77],(unsigned)b[78]+256u*b[79]);
    } else if(i==KR_HOST_CATEGORY || i==KR_SPEAKER_CATEGORY) {
        if(a.bytes!=sizeof(GUID)) return;
        GUID v; memcpy(&v,b,sizeof(v));
        note("  category={%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",v.Data1,v.Data2,v.Data3,
            v.Data4[0],v.Data4[1],v.Data4[2],v.Data4[3],v.Data4[4],v.Data4[5],v.Data4[6],v.Data4[7]);
    } else if(a.bytes==4) note("  value=%lu",(DWORD)kr_u32(b));
}
static int inspect(const HANDLE h[2],const struct names roles[2]) {
    int items[KR_COUNT];
    for(unsigned i=0;i<KR_COUNT;i++) items[i]=KR_UNKNOWN;
    for(enum kr_item i=0;i<KR_COUNT;i++) {
        struct kr_answer a=query(h[queries[i].filter],i);
        items[i]=kr_check(i,a,roles,items[KR_TOPO_PEER]);
        note("%s GET id=%lu ok=%d win32=0x%08lx bytes=%lu result=%s",queries[i].name,queries[i].id,
             a.ok,(DWORD)a.error,(DWORD)a.bytes,state(items[i]));
        details(i,a);
    }
    return kr_result(items);
}
static DWORD WINAPI run(void *unused) {
    (void)unused; WCHAR board[SPK_INST_CAP]={0},after[SPK_INST_CAP]={0}; struct names roles[2]={0};
    if(!ram_pe()) {note("Refused: not ARM32 15035 X: RAM WinPE.");return 22;}
    int guard=board_id(board); note("board_guard_rc=%d",guard);
    if(guard || lstrcmpiW(board,L"ACPI\\MOCH0002\\0")) return 22;
    int rc=21;
    if(!names_for(board,roles)) {note("Board interface identities incomplete/ambiguous; no handles opened."); goto done;}
    HANDLE h[2]={INVALID_HANDLE_VALUE,INVALID_HANDLE_VALUE};
    for(unsigned i=0;i<2;i++) {
        h[i]=CreateFileW((const WCHAR *)roles[i].path[0],GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
        DWORD err=h[i]==INVALID_HANDLE_VALUE?GetLastError():0; note("%s AUDIO filter read-only open win32=0x%08lx",i?"Topology":"Wave",err);
        if(h[i]==INVALID_HANDLE_VALUE) break;
    }
    if(h[0]!=INVALID_HANDLE_VALUE && h[1]!=INVALID_HANDLE_VALUE) rc=inspect(h,roles);
    for(unsigned i=0;i<2;i++) if(h[i]!=INVALID_HANDLE_VALUE) CloseHandle(h[i]);
done:
    guard=board_id(after); if(guard || lstrcmpW(board,after)) {kr_log_reset();note("Guard changed; snapshot discarded (rc=%d).",guard); return 22;}
    return kr_log_clipped()?21:(DWORD)rc;
}
static int emit(const char *p) {
    HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE); size_t n=strlen(p); while(n) {DWORD wrote=0;
        if(!WriteFile(h,p,(DWORD)n,&wrote,NULL) || !wrote || wrote>n) return 0; p+=wrote;n-=wrote;} return 1;
}
void mainCRTStartup(void) {
    DWORD rc=21; const char *msg="Worker unavailable.\r\n"; HANDLE thread=CreateThread(NULL,0,run,NULL,0,NULL);
    if(thread) {DWORD w=WaitForSingleObject(thread,20000);
        if(w==WAIT_OBJECT_0 && GetExitCodeThread(thread,&rc)) msg=kr_log();
        else if(w==WAIT_TIMEOUT) {rc=23;msg="20 s timeout; snapshot discarded.\r\n";}
        CloseHandle(thread);}
    if(!emit(msg) || (msg==kr_log() && kr_log_clipped())) rc=21;
    const char *status=rc==20?"KSROUTE status=KS_ROUTE_OBSERVED_ONLY rc=20\r\n":rc==22?"KSROUTE status=REFUSED rc=22\r\n":
        rc==23?"KSROUTE status=TIMEOUT rc=23\r\n":rc==24?"KSROUTE status=EXPECTED_ROUTE_DIFFERS rc=24\r\n":"KSROUTE status=INCOMPLETE rc=21\r\n";
    if(!emit(status)) rc=21; TerminateProcess(GetCurrentProcess(),rc); ExitProcess(rc);
}
