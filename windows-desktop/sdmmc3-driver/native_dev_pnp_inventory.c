/* Read-only, no-CRT, present-device inventory for native ARM32 WinPE 15035.
 * Build with run_native_trust_15035.build_exe(work, source=<this file>).
 * No arguments. Stdout protocol v1 is ASCII, CRLF, space-separated key=value.
 * Device rows retain enumeration order. Text preserves original UTF-16 units:
 * alphanumerics and . _ - : / \ & are literal; all others become %HHHH.
 * Commas separate hardware ID members. Decode after splitting. An empty list
 * has an empty value. NA is a placeholder only when the state is non-ok.
 *
 * missing means the property API explicitly returned ERROR_NOT_FOUND. An
 * unsupported optional query is unavailable. Other failures and malformed
 * values have error records. Full counts require ERROR_NO_MORE_ITEMS and
 * complete coverage for that particular count. A device counts once per
 * column, including the union of USB, USBSTOR and hub positive controls.
 * Target details are keyed to the same enumerated SP_DEVINFO_DATA. CM problem
 * is meaningful only with DN_HAS_PROBLEM. Exit 0 requires a complete walk,
 * no errors and a positive control. Exit 3 includes output failures.
 */
#if !defined(_WIN32) || !defined(_M_ARM) || defined(_WIN64)
#error This inventory requires native 32-bit Windows ARM.
#endif

typedef unsigned long DWORD;
typedef unsigned short WCHAR;
typedef unsigned char BYTE;
typedef int BOOL;
typedef void *HANDLE;
#define API __stdcall
#define IMP __declspec(dllimport)
#define OFF(type, member) __builtin_offsetof(type, member)
#define NO_INDEX 0xffffffffUL

typedef int (API *PROC)(void);
IMP HANDLE API GetStdHandle(DWORD);
IMP BOOL API WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMP __declspec(noreturn) void API ExitProcess(DWORD);
IMP HANDLE API LoadLibraryExW(const WCHAR *, HANDLE, DWORD);
IMP HANDLE API GetModuleHandleW(const WCHAR *);
IMP PROC API GetProcAddress(HANDLE, const char *);
IMP DWORD API GetLastError(void);

/* Public layouts from guiddef.h, setupapi.h and devpropdef.h on ARMNT. */
typedef struct { DWORD Data1; WCHAR Data2, Data3; BYTE Data4[8]; } GUID;
typedef struct { GUID fmtid; DWORD pid; } DEVPROPKEY;
typedef struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; __UINTPTR_TYPE__ Reserved; } SP_DEVINFO_DATA;
_Static_assert(sizeof(void *)==4 && sizeof(DWORD)==4 && sizeof(WCHAR)==2 && sizeof(L"x")==4, "ARMNT scalars");
_Static_assert(sizeof(GUID)==16 && sizeof(DEVPROPKEY)==20 && OFF(DEVPROPKEY,pid)==16, "DEVPROPKEY ABI");
_Static_assert(sizeof(SP_DEVINFO_DATA)==28 && OFF(SP_DEVINFO_DATA,ClassGuid)==4 &&
               OFF(SP_DEVINFO_DATA,DevInst)==20 && OFF(SP_DEVINFO_DATA,Reserved)==24, "SP_DEVINFO_DATA ABI");

enum {
    LOAD_LIBRARY_SEARCH_SYSTEM32=0x800, DIGCF_PRESENT=2, DIGCF_ALLCLASSES=4,
    ERROR_INVALID_DATA=13, ERROR_NOT_SUPPORTED=50, ERROR_CALL_NOT_IMPLEMENTED=120,
    ERROR_INSUFFICIENT_BUFFER=122, ERROR_MOD_NOT_FOUND=126, ERROR_PROC_NOT_FOUND=127,
    ERROR_NO_MORE_ITEMS=259, ERROR_NOT_FOUND=1168, DN_HAS_PROBLEM=0x400,
    DEVPROP_TYPE_STRING=0x12, DEVPROP_TYPE_STRING_LIST=0x2012, MAX_DEVICE_ID_LEN=200
};
/* devpkey.h: DEVPKEY_Device_HardwareIds, _Service and _DriverInfPath. */
#define DEVICE_FORMAT {0xa45c254e,0xdf1c,0x4efd,{0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0}}
static const DEVPROPKEY hardware_key={DEVICE_FORMAT,3}, service_key={DEVICE_FORMAT,6};
static const DEVPROPKEY inf_key={{0xa8b865dd,0x2e3d,0x4094,{0xad,0x97,0xe5,0x93,0xa7,0x0c,0x75,0xd6}},5};

typedef HANDLE (API *GET_SET)(const GUID *, const WCHAR *, HANDLE, DWORD);
typedef BOOL (API *ENUM_DEVICE)(HANDLE, DWORD, SP_DEVINFO_DATA *);
typedef BOOL (API *GET_INSTANCE)(HANDLE, SP_DEVINFO_DATA *, WCHAR *, DWORD, DWORD *);
typedef BOOL (API *GET_PROPERTY)(HANDLE, SP_DEVINFO_DATA *, const DEVPROPKEY *, DWORD *, BYTE *, DWORD, DWORD *, DWORD);
typedef BOOL (API *DESTROY_SET)(HANDLE);
typedef DWORD (API *GET_STATUS)(DWORD *, DWORD *, DWORD, DWORD);
typedef HANDLE (API *LOCAL_ALLOC)(unsigned, __SIZE_TYPE__);
typedef HANDLE (API *LOCAL_FREE)(HANDLE);
static GET_SET get_set;
static ENUM_DEVICE enum_device;
static GET_INSTANCE get_instance;
static GET_PROPERTY get_property;
static DESTROY_SET destroy_set;
static GET_STATUS get_status;
static LOCAL_ALLOC local_alloc;
static LOCAL_FREE local_free;

static HANDLE output;
static char outbuf[1024];
static unsigned buffered;
static DWORD errors;
static const char digits[]="0123456789ABCDEF";
static void flush(void) {
    DWORD pos=0;
    while (pos<buffered) {
        DWORD written=0, left=buffered-pos;
        if (!WriteFile(output,outbuf+pos,left,&written,0) || !written || written>left) ExitProcess(3);
        pos+=written;
    }
    buffered=0;
}
static void put(char c) {
    if (buffered==sizeof(outbuf)) flush();
    outbuf[buffered++]=c;
}
static void text(const char *s) { while (*s) put(*s++); }
static void decimal(DWORD v) {
    char buf[10]; unsigned n=0;
    do { buf[n++]=(char)('0'+v%10); v/=10; } while (v);
    while (n) put(buf[--n]);
}
static void hex(DWORD v) {
    text("0x");
    for (int shift=28; shift>=0; shift-=4) put(digits[(v>>shift)&15]);
}
static void error_line(DWORD index, const char *field, const char *reason, DWORD code) {
    if (errors!=0xffffffffUL) ++errors;
    text("error index="); if (index==NO_INDEX) text("NA"); else decimal(index);
    text(" field="); text(field); text(" reason="); text(reason); text(" code="); hex(code); text("\r\n");
}
static void escaped(const WCHAR *s) {
    for (; *s; ++s) {
        WCHAR c=*s;
        if ((c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') ||
            c=='.' || c=='_' || c=='-' || c==':' || c=='/' || c=='\\' || c=='&') put((char)c);
        else {
            put('%'); put(digits[c>>12]); put(digits[(c>>8)&15]); put(digits[(c>>4)&15]); put(digits[c&15]);
        }
    }
}

enum state { OK, MISSING, UNAVAILABLE, FAILED };
static const char *const states[]={"ok","missing","unavailable","error"};
static enum state failed(DWORD index, const char *field, const char *reason, DWORD code) {
    error_line(index,field,reason,code);
    return FAILED;
}
static PROC required_proc(HANDLE dll, const char *name) {
    PROC p=GetProcAddress(dll,name);
    if (!p) error_line(NO_INDEX,name,"GetProcAddress",GetLastError());
    return p;
}
static int bind_required(void) {
    HANDLE kernel=GetModuleHandleW(L"kernel32.dll");
    if (!kernel) { error_line(NO_INDEX,"kernel32.dll","GetModuleHandleW",GetLastError()); return 0; }
    local_alloc=(LOCAL_ALLOC)required_proc(kernel,"LocalAlloc");
    local_free=(LOCAL_FREE)required_proc(kernel,"LocalFree");
    HANDLE setup=LoadLibraryExW(L"setupapi.dll",0,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!setup) { error_line(NO_INDEX,"setupapi.dll","LoadLibraryExW",GetLastError()); return 0; }
    get_set=(GET_SET)required_proc(setup,"SetupDiGetClassDevsW");
    enum_device=(ENUM_DEVICE)required_proc(setup,"SetupDiEnumDeviceInfo");
    get_instance=(GET_INSTANCE)required_proc(setup,"SetupDiGetDeviceInstanceIdW");
    get_property=(GET_PROPERTY)required_proc(setup,"SetupDiGetDevicePropertyW");
    destroy_set=(DESTROY_SET)required_proc(setup,"SetupDiDestroyDeviceInfoList");
    return get_set && enum_device && get_instance && get_property && destroy_set && local_alloc && local_free;
}

/* One reusable allocation per property. RequiredSize is bytes, unlike the
 * character count of SetupDiGetDeviceInstanceIdW. Re-query after growth and
 * validate only this call's reported extent, even if the buffer is larger. */
typedef struct { WCHAR *data; DWORD capacity; } BUFFER;
static BUFFER hw, svc, inf;
static WCHAR instance[MAX_DEVICE_ID_LEN];
static void release(DWORD index, BUFFER *b) {
    if (b->data && local_free(b->data)) error_line(index,"LocalFree","win32",GetLastError());
    b->data=0; b->capacity=0;
}
static int valid_string(const WCHAR *data, DWORD units) {
    if (!units || data[units-1]) return 0;
    for (DWORD i=0; i<units-1; ++i) if (!data[i]) return 0;
    return 1;
}
static int valid_list(const WCHAR *data, DWORD units) {
    if (!units) return 0;
    /* Empty sequence: its empty terminator, optionally double-NUL padded. */
    if (!data[0]) return units==1 || (units==2 && !data[1]);
    if (units<3 || data[units-1] || data[units-2]) return 0;
    for (DWORD i=1; i<units-1; ++i) if (!data[i-1] && !data[i]) return 0;
    return 1;
}
static enum state property(HANDLE set, SP_DEVINFO_DATA *dev, DWORD index,
                           const DEVPROPKEY *key, const char *field, BUFFER *b) {
    DWORD expected=key==&hardware_key ? DEVPROP_TYPE_STRING_LIST : DEVPROP_TYPE_STRING;
    for (unsigned attempt=0; ; ++attempt) {
        DWORD bytes=0, type=0;
        if (get_property(set,dev,key,&type,(BYTE *)b->data,b->capacity,&bytes,0)) {
            if (type!=expected) return failed(index,field,"unexpected_devproptype",type);
            if (!bytes || (bytes&1) || bytes>b->capacity) return failed(index,field,"invalid_byte_count",bytes);
            int valid=type==DEVPROP_TYPE_STRING_LIST ? valid_list(b->data,bytes/2) : valid_string(b->data,bytes/2);
            return valid ? OK : failed(index,field,"malformed_value",ERROR_INVALID_DATA);
        }
        DWORD e=GetLastError();
        if (e==ERROR_NOT_FOUND) return MISSING;
        if (e==ERROR_NOT_SUPPORTED || e==ERROR_CALL_NOT_IMPLEMENTED) {
            if (key!=&inf_key) error_line(index,field,"unsupported",e);
            return UNAVAILABLE;
        }
        if (e!=ERROR_INSUFFICIENT_BUFFER) return failed(index,field,"win32",e);
        if (bytes<=b->capacity || (bytes&1)) return failed(index,field,"invalid_required_size",bytes);
        if (attempt==3) return failed(index,field,"repeated_size_change",e);
        WCHAR *next=(WCHAR *)local_alloc(0,bytes);  /* LMEM_FIXED */
        if (!next) return failed(index,field,"LocalAlloc",GetLastError());
        release(index,b);
        b->data=next; b->capacity=bytes;
    }
}
static enum state instance_id(HANDLE set, SP_DEVINFO_DATA *dev, DWORD index) {
    DWORD units=0;
    if (!get_instance(set,dev,instance,MAX_DEVICE_ID_LEN,&units)) return failed(index,"instance","win32",GetLastError());
    if (units<2 || units>MAX_DEVICE_ID_LEN || !valid_string(instance,units))
        return failed(index,"instance","malformed_instance",ERROR_INVALID_DATA);
    return OK;
}

/* All comparisons are against lowercase ASCII constants. Only a control's
 * enumerator or root-hub component uses a prefix, including its separator. */
static int matches(const WCHAR *s, const char *lower, int prefix) {
    while (*lower) {
        WCHAR c=*s++;
        if (c>='A' && c<='Z') c=(WCHAR)(c+'a'-'A');
        if (c!=(BYTE)*lower++) return 0;
    }
    return prefix || !*s;
}
static const WCHAR *next_string(const WCHAR *s) { while (*s) ++s; return s+1; }
static int hardware_match(const WCHAR *list) {
    /* Called only after validation of the entire list, including its tail. */
    for (; *list; list=next_string(list)) if (matches(list,"acpi\\moch0003",0)) return 1;
    return 0;
}
static void value_text(enum state state, const WCHAR *data, int list) {
    if (state!=OK) { text("NA"); return; }
    escaped(data);
    if (list && *data) {
        for (data=next_string(data); *data; data=next_string(data)) { put(','); escaped(data); }
    }
}
static int either(int a, int b) {
    if (a==1 || b==1) return 1;
    return a<0 || b<0 ? -1 : 0;
}
static void bit(int v) { if (v<0) text("NA"); else put(v?'1':'0'); }

typedef struct { DWORD count; int unknown; } COUNT;
static COUNT targets, services, usb_devices, storage_devices, hubs, controls;
static void observe(COUNT *c, int match) {
    if (match<0) c->unknown=1;
    else if (match) ++c->count;
}

/* The optional CM export is needed only if a hardware-matched node exists. */
static enum state cm_api(void) {
    static int tried;
    static enum state state;
    if (!tried) {
        tried=1;
        HANDLE cm=LoadLibraryExW(L"cfgmgr32.dll",0,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (cm) get_status=(GET_STATUS)GetProcAddress(cm,"CM_Get_DevNode_Status");
        if (get_status) state=OK;
        else {
            DWORD e=GetLastError();
            if (e==ERROR_MOD_NOT_FOUND || e==ERROR_PROC_NOT_FOUND) state=UNAVAILABLE;
            else state=failed(NO_INDEX,"CM_Get_DevNode_Status",cm?"GetProcAddress":"LoadLibraryExW",e);
        }
    }
    return state;
}
static void target_row(HANDLE set, SP_DEVINFO_DATA *dev, DWORD index, enum state id_state, enum state svc_state) {
    enum state inf_state=property(set,dev,index,&inf_key,"inf",&inf);
    enum state cm_state=cm_api();
    DWORD rc=0, status=0, problem=0;
    int called=cm_state==OK;
    if (called) {
        rc=get_status(&status,&problem,dev->DevInst,0);
        if (rc) cm_state=failed(index,"CM_Get_DevNode_Status","configret",rc);
    }
    text("target index="); decimal(index);
    text(" instance="); value_text(id_state,instance,0);
    text(" service="); value_text(svc_state,svc.data,0);
    text(" inf_state="); text(states[inf_state]); text(" inf="); value_text(inf_state,inf.data,0);
    text(" cm_state="); text(states[cm_state]); text(" cm_ret="); if (called) hex(rc); else text("NA");
    text(" status="); if (cm_state==OK) hex(status); else text("NA");
    text(" problem="); if (cm_state==OK && (status&DN_HAS_PROBLEM)) hex(problem); else text("NA");
    text("\r\n");
}
static void device_row(HANDLE set, SP_DEVINFO_DATA *dev, DWORD index) {
    enum state id_state=instance_id(set,dev,index);
    enum state hw_state=property(set,dev,index,&hardware_key,"hardware_ids",&hw);
    enum state svc_state=property(set,dev,index,&service_key,"service",&svc);
    int target=hw_state==OK ? hardware_match(hw.data) : (hw_state==MISSING ? 0 : -1);
    int service=svc_state==OK ? matches(svc.data,"mochasd3",0) : (svc_state==MISSING ? 0 : -1);
    int usb=id_state==OK ? matches(instance,"usb\\",1) : -1;
    int storage=id_state==OK ? matches(instance,"usbstor\\",1) : -1;
    int root=id_state==OK ? (matches(instance,"usb\\root_hub\\",1) || matches(instance,"usb\\root_hub20\\",1) ||
                             matches(instance,"usb\\root_hub30\\",1)) : -1;
    int hub_service=svc_state==OK ? (matches(svc.data,"usbhub",0) || matches(svc.data,"usbhub3",0)) : (svc_state==MISSING ? 0 : -1);
    int hub=either(root,hub_service);
    observe(&targets,target); observe(&services,service); observe(&usb_devices,usb);
    observe(&storage_devices,storage); observe(&hubs,hub); observe(&controls,either(either(usb,storage),hub));

    text("device index="); decimal(index);
    text(" instance_state="); text(states[id_state]); text(" instance="); value_text(id_state,instance,0);
    text(" hardware_state="); text(states[hw_state]); text(" hardware_ids="); value_text(hw_state,hw.data,1);
    text(" target="); bit(target);
    text(" service_state="); text(states[svc_state]); text(" service="); value_text(svc_state,svc.data,0);
    text(" service_match="); bit(service); text(" usb="); bit(usb); text(" usbstor="); bit(storage);
    text(" hub="); bit(hub); text("\r\n");
    if (target==1) target_row(set,dev,index,id_state,svc_state);
}
static void count_field(const char *name, const COUNT *c, int complete_walk) {
    text(name);
    if (complete_walk && !c->unknown) decimal(c->count); else text("NA");
}
void mainCRTStartup(void) {
    DWORD total=0, end=0;
    int ended=0;
    output=GetStdHandle((DWORD)-11);
    text("inventory=1 machine=ARMNT\r\n");
    if (bind_required()) {
        HANDLE set=get_set(0,0,0,DIGCF_ALLCLASSES|DIGCF_PRESENT);
        if (set==(HANDLE)-1) error_line(NO_INDEX,"SetupDiGetClassDevsW","win32",GetLastError());
        else {
            for (;;) {
                SP_DEVINFO_DATA dev;
                dev.cbSize=sizeof(dev);
                if (!enum_device(set,total,&dev)) {
                    end=GetLastError(); ended=1;
                    if (end!=ERROR_NO_MORE_ITEMS) error_line(total,"SetupDiEnumDeviceInfo","win32",end);
                    break;
                }
                if (total==NO_INDEX) { error_line(total,"SetupDiEnumDeviceInfo","index_overflow",total); break; }
                device_row(set,&dev,total++);
            }
            if (!destroy_set(set)) error_line(NO_INDEX,"SetupDiDestroyDeviceInfoList","win32",GetLastError());
            release(NO_INDEX,&hw); release(NO_INDEX,&svc); release(NO_INDEX,&inf);
        }
    }
    int walk=ended && end==ERROR_NO_MORE_ITEMS;
    text("summary total="); if (walk) decimal(total); else text("NA");
    count_field(" target_matches=",&targets,walk); count_field(" service_matches=",&services,walk);
    count_field(" usb_controls=",&usb_devices,walk); count_field(" usbstor_controls=",&storage_devices,walk);
    count_field(" hub_controls=",&hubs,walk); count_field(" control_matches=",&controls,walk);
    text(" enum_end="); if (ended) hex(end); else text("NA");
    text(" errors="); decimal(errors); text("\r\n");
    int ok=walk && !errors && controls.count!=0;
    text(ok?"inventory=complete\r\n":"inventory=incomplete\r\n");
    flush(); ExitProcess(ok?0:3);
}
