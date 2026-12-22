#include "spk.h"
#include <cfgmgr32.h>
#include <wchar.h>
static const WCHAR hid[]=L"ACPI\\MOCH0002", vendor_hid[]=L"ACPI\\VEN_MOCH&DEV_0002";
static const WCHAR media[]=L"{4d36e96c-e325-11ce-bfc1-08002be10318}";
/* DEVPKEY_Device_DriverVersion, on this present devnode, not an INF candidate. */
static const DEVPROPKEY driver_ver={{0xa8b865dd,0x2e3d,0x4094,{0xad,0x97,0xe5,0x93,0xa7,0x0c,0x75,0xd6}},3};
static int same(const WCHAR *s,const WCHAR *t) { return lstrcmpiW(s,t)==0; }
static int board_instance(const WCHAR *s,const WCHAR *base) {
    unsigned n=lstrlenW(base);
    return lstrlenW(s)>(int)n+1 && !_wcsnicmp(s,base,n) && s[n]==L'\\';
}
static int prop(DEVINST dev,ULONG key,WCHAR *out,ULONG cap,ULONG expected,ULONG *count) {
    ULONG type=0, bytes=cap*sizeof(WCHAR);
    CONFIGRET cr=CM_Get_DevNode_Registry_PropertyW(dev,key,&type,out,&bytes,0);
    if(cr!=CR_SUCCESS || type!=expected || bytes<2 || bytes%2 || bytes>cap*sizeof(WCHAR) || out[bytes/2-1]) return 0;
    *count=bytes/2;
    return expected==REG_MULTI_SZ ? *count>=2 && !out[*count-2] : (ULONG)lstrlenW(out)+1==*count;
}
static int verify_node(DEVINST dev) {
    WCHAR text[512]; ULONG n=0,status=0,problem=0; int matched=0;
    if (!prop(dev,CM_DRP_HARDWAREID,text,512,REG_MULTI_SZ,&n)) return SPK_NOT_READY;
    for (ULONG i=0;i<n && text[i];i+=(ULONG)lstrlenW(text+i)+1) if (same(text+i,hid)) matched=1;
    if (!matched) { note("target hardware ID mismatch"); return SPK_NOT_READY; }
    if (!prop(dev,CM_DRP_CLASSGUID,text,512,REG_SZ,&n) || !same(text,media) ||
        !prop(dev,CM_DRP_SERVICE,text,512,REG_SZ,&n) || !same(text,L"MochaAud")) {
        note("target not bound to MEDIA/MochaAud"); return SPK_NOT_READY;
    }
    DEVPROPTYPE type=0; ULONG bytes=sizeof(text);
    CONFIGRET cr=CM_Get_DevNode_PropertyW(dev,&driver_ver,&type,(BYTE *)text,&bytes,0);
    if (cr!=CR_SUCCESS || type!=DEVPROP_TYPE_STRING || bytes<2 || bytes%2 || bytes>sizeof(text) ||
        text[bytes/2-1] || (ULONG)(lstrlenW(text)+1)!=bytes/2) {
        note("active driver version unreadable cr=%lu",cr); return SPK_NOT_READY;
    }
    wide_note("target.version",text);
    if (!same(text,SPK_VERSION)) { note("wrong active driver: require 0.2.0.0"); return SPK_NOT_READY; }
    cr=CM_Get_DevNode_Status(&status,&problem,dev,0);
    note("target.cfgret=%lu flags=0x%08lx problem=%lu",cr,status,problem);
    return cr==CR_SUCCESS && (status&DN_STARTED) && !(status&DN_HAS_PROBLEM) && !problem ? SPK_OK:SPK_NOT_READY;
}
int board_id(WCHAR out[SPK_INST_CAP]) {
    ULONG n=0,flags=CM_GETIDLIST_FILTER_ENUMERATOR|CM_GETIDLIST_FILTER_PRESENT;
    CONFIGRET cr=CM_Get_Device_ID_List_SizeW(&n,(PWSTR)L"ACPI",flags);
    if (cr!=CR_SUCCESS || !n || n>1048576) { note("ACPI size cfgret=%lu",cr); return SPK_STACK; }
    WCHAR *list=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,(n+2)*sizeof(*list));
    if (!list) return SPK_INTERNAL;
    cr=CM_Get_Device_ID_ListW((PWSTR)L"ACPI",list,n,flags);
    int rc=SPK_ABSENT,matches=0;
    if (cr!=CR_SUCCESS) { note("present ACPI enumeration cfgret=%lu",cr); rc=SPK_STACK; goto done; }
    for (WCHAR *p=list;*p;p+=lstrlenW(p)+1) {
        if (!board_instance(p,hid) && !board_instance(p,vendor_hid)) continue;
        if (++matches!=1) { rc=SPK_AMBIGUOUS; break; }
        DEVINST dev=0; wide_note("target.instance",p);
        if (lstrlenW(p)>=SPK_INST_CAP || CM_Locate_DevNodeW(&dev,p,CM_LOCATE_DEVNODE_NORMAL)!=CR_SUCCESS) { rc=SPK_NOT_READY; continue; }
        rc=verify_node(dev); if (rc==SPK_OK) lstrcpynW(out,p,SPK_INST_CAP);
    }
done:
    HeapFree(GetProcessHeap(),0,list); return rc;
}
int stack_running(void) {
    static const WCHAR *const names[]={L"AudioEndpointBuilder",L"Audiosrv"};
    SC_HANDLE scm=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!scm) { note("cannot query service manager err=%lu",GetLastError()); return SPK_STACK; }
    int rc=SPK_OK;
    for (unsigned i=0;i<2;i++) {
        SERVICE_STATUS state={0}; SC_HANDLE svc=OpenServiceW(scm,names[i],SERVICE_QUERY_STATUS);
        if (!svc || !QueryServiceStatus(svc,&state) || state.dwCurrentState!=SERVICE_RUNNING) {
            wide_note("audio.service_not_running_or_unobservable",names[i]); rc=SPK_STACK;
        }
        if (svc) CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm); return rc;
}
