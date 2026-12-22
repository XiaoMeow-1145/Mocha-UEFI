/* Present R7 ACPI node only; never reports a resource match as GPU execution. */
#include "../board/resource.h"
typedef unsigned short W;
typedef struct { U32 a; W b, c; U8 d[8]; } GUID;
typedef struct { GUID fmt; U32 pid; } KEY;
_Static_assert(sizeof(W)==2 && sizeof(KEY)==20, "Windows DEVPROPKEY ABI");
#ifndef HOST_TEST
#define API __declspec(dllimport) __stdcall
_Static_assert(sizeof(void*)==4, "requires native ARM32");
#else
#define API
#endif
U32 API CM_Get_Device_ID_List_SizeW(U32 *,const W *,U32);
U32 API CM_Get_Device_ID_ListW(const W *,W *,U32,U32);
U32 API CM_Locate_DevNodeW(U32 *,W *,U32);
U32 API CM_Get_DevNode_PropertyW(U32,const KEY *,U32 *,U8 *,U32 *,U32);
U32 API CM_Get_DevNode_Status(U32 *,U32 *,U32,U32);
U32 API CM_Get_First_Log_Conf(U32 *,U32,U32);
U32 API CM_Get_Next_Res_Des(U32 *,U32,U32,U32 *,U32);
U32 API CM_Get_Res_Des_Data_Size(U32 *,U32,U32);
U32 API CM_Get_Res_Des_Data(U32,void *,U32,U32);
U32 API CM_Free_Res_Des_Handle(U32);
U32 API CM_Free_Log_Conf_Handle(U32);
typedef void *HANDLE;
HANDLE API GetStdHandle(U32);
int API WriteFile(void *,const void *,U32,U32 *,void *);
void API ExitProcess(U32);

#define DEVICE(n) {{0xa45c254e,0xdf1c,0x4efd,{0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0}},n}
#define INSTALL(n) {{0xa8b865dd,0x2e3d,0x4094,{0xad,0x97,0xe5,0x93,0xa7,0x0c,0x75,0xd6}},n}
static const KEY hardware=DEVICE(3), enumerator=DEVICE(24), service=DEVICE(6),
    devclass=DEVICE(10), driver=DEVICE(11), inf=INSTALL(5), selected=INSTALL(8);
enum { STRING=0x12, STRINGS=0x2012, GUID_TYPE=0xd, PRESENT_ACPI=0x101, ALLOC=2,
       NO_CONF=14, NO_DES=15, SMALL=26, MISSING=37, LOADED=2, STARTED=8, PROBLEM=0x400,
       LIST_CAP=65536, PROP_CAP=8192, DESC_LIMIT=512 };
static const W acpi[]={ 'A','C','P','I',0 };
static const char hid[]="ACPI\\MOCH0016";
static W ids[LIST_CAP];
static union { W w[PROP_CAP/2]; U8 b[PROP_CAP]; } buf;
static char line[256];
static U32 used, bad_out, errors, exact;
static void *output;

static void flush(void) {
    for(U32 off=0,n;off<used && !bad_out;off+=n) {
        n=0;
        if(!WriteFile(output,line+off,used-off,&n,0)||!n||n>used-off) {bad_out=1;break;}
    }
    used=0;
}
static void ch(char c) { if(used==sizeof(line)) flush(); line[used++]=c; }
static void text(const char *s) { while(*s) ch(*s++); }
static void nl(void) { text("\r\n"); }
static void hex(U32 v) { text("0x"); for(int i=28;i>=0;i-=4) ch("0123456789abcdef"[(v>>i)&15]); }
static void field(const char *s,const char *v) { text(s);text("=");text(v);nl(); }
static void num(const char *s,U32 v) { text(s);text("=");hex(v);nl(); }
static void fail(const char *s,U32 v) { text("error.");num(s,v);++errors; }
static void flag(const char *s,U32 v) {field(s,v?"yes":"no");}
static W fold(W u) { return u>='A' && u<='Z' ? (W)(u+32) : u; }
static int same(const W *w,U32 n,const char *a) {
    U32 i=0;while(i<n && a[i] && fold(w[i])==fold((U8)a[i])) ++i;
    return i==n && !a[i];
}
/* Historical registry strings are not identity. Only an exact hardware ID in a
   well-formed typed list on a present ACPI-enumerated DEVINST is admitted. */
static int multihit(const W *s,U32 n) {
    int found=0;
    if(!n||s[n-1]) return -1;
    for(U32 p=0;p<n;) {
        if(!s[p]) return (p==n-1 || (!p && n==2 && !s[1])) ? found : -1;
        U32 start=p;while(p<n && s[p]) ++p;
        if(p+1>=n) return -1;
        found|=same(s+start,p-start,hid);++p;
    }
    return -1;
}
/* 1=value, 0=no such property, -1=query or shape error. Never print untrusted strings. */
static int prop(U32 dev,const KEY *k,U32 want,const char *name,U32 *length) {
    U32 type=0,size=sizeof(buf),cr=CM_Get_DevNode_PropertyW(dev,k,&type,buf.b,&size,0);
    if(cr==MISSING) return 0;
    if(cr) {fail(name,cr);return -1;}
    if(type!=want || !size || size>sizeof(buf) || (size&1) || (want==GUID_TYPE && size!=16)) {
        fail("property_type_or_size",k->pid);return -1;
    }
    *length=size/2;
    if(want==STRING) {
        U32 p=0;while(p<*length && buf.w[p]) ++p;
        if(p==0 || p+1!=*length) { fail("string_format",k->pid);return -1; }
        *length=p;
    }
    return 1;
}
static const char *service_kind(U32 n) {
    if(same(buf.w,n,"MochaGpuGate")) return "MochaGpuGate";
    if(same(buf.w,n,"BasicDisplay")) return "BasicDisplay";
    if(same(buf.w,n,"nvlddmkm")) return "nvlddmkm";
    return "other";
}
static const char *class_kind(void) {
    static const U8 tail[]={0x25,0xe3,0xce,0x11,0xbf,0xc1,0x08,0,0x2b,0xe1,0x03,0x18};
    for(U32 i=0;i<sizeof(tail);++i) if(buf.b[4+i]!=tail[i]) return "other";
    U32 d=get32(buf.b);return d==0x4d36e968?"Display":d==0x4d36e97d?"System":"other";
}
static void binding(U32 dev) {
    U32 n=0;int r=prop(dev,&service,STRING,"service",&n);
    field("service",r<0?"unknown":!r?"missing":service_kind(n));
    r=prop(dev,&devclass,GUID_TYPE,"class",&n);
    field("setup_class",r<0?"unknown":!r?"missing":class_kind());
    r=prop(dev,&driver,STRING,"driver_key",&n);
    field("driver_key",r<0?"unknown":!r?"missing":"present");
    r=prop(dev,&selected,STRING,"selected_id",&n);
    field("selected_id",r<0?"unknown":!r?"missing":same(buf.w,n,hid)?"exact_hardware_id":"other");
    r=prop(dev,&inf,STRING,"inf",&n);
    /* Disclose only the Windows-assigned oem<n>.inf basename, never a path. */
    if(r==1 && n>=8 && n<=17 && same(buf.w,3,"oem") && same(buf.w+n-4,4,".inf")) {
        U32 p=3;while(p<n-4 && buf.w[p]>='0' && buf.w[p]<='9') ++p;
        if(p==n-4) {text("inf=");for(p=0;p<n;++p)ch((char)fold(buf.w[p]));nl();return;}
    }
    field("inf",r<0?"unknown":!r?"missing":"present_other");
}
static const char *resources(U32 dev) {
    U32 lc=0,rd=0,have=0,cr=CM_Get_First_Log_Conf(&lc,dev,ALLOC),baseerrs=errors;
    if(cr==NO_CONF) return "none";
    if(cr) {fail("allocated_config",cr);return "unknown";}
    BOARD_NODE s={0};ALLOCATION a;
    for(U32 i=0;;++i) {
        U32 next=0,type=0,size=0;
        cr=CM_Get_Next_Res_Des(&next,have?rd:lc,0,&type,0);
        if(have) {U32 f=CM_Free_Res_Des_Handle(rd);have=0;if(f)fail("free_resource",f);}
        if(cr==NO_DES) break;
        if(cr) {fail("next_resource",cr);break;}
        rd=next;have=1;
        if(i==DESC_LIMIT) {fail("resource_limit",i);break;}
        if(type!=RT_MEM && type!=RT_MEM_LARGE && type!=RT_IRQ) {++s.other;continue;}
        cr=CM_Get_Res_Des_Data_Size(&size,rd,0);
        if(cr || !size || size>sizeof(buf)) {fail("resource_size",cr?cr:size);break;}
        cr=CM_Get_Res_Des_Data(rd,buf.b,size,0);
        if(cr) {fail("resource_data",cr);break;}
        if(!decode(&s,type,buf.b,size,&a)) {fail("resource_format",type);break;}
        if(type==RT_IRQ) {num("irq_number",(U32)a.lo);num("irq_flags_group",a.flags);}
    }
    if(have) {cr=CM_Free_Res_Des_Handle(rd);if(cr)fail("free_resource",cr);}
    cr=CM_Free_Log_Conf_Handle(lc);if(cr)fail("free_config",cr);
    num("memory_count",s.mem);num("irq_count",s.irq);num("exact_window_mask",s.exact);num("other_count",s.other);
    return errors!=baseerrs?"unknown":board_shape(&s)?"two_windows_two_nonedge_irq_shape":"different";
}
static void examine(U32 dev) {
    U32 n=0;int r=prop(dev,&hardware,STRINGS,"hardware_ids",&n);
    if(r!=1) { if(!r)fail("missing_hardware_ids",hardware.pid);return; }
    r=multihit(buf.w,n);
    if(r<0) {fail("hardware_id_list_format",hardware.pid);return;}
    if(!r) return;
    r=prop(dev,&enumerator,STRING,"enumerator",&n);
    if(r!=1 || !same(buf.w,n,"ACPI")) {if(r>=0)fail("enumerator_mismatch",enumerator.pid);return;}
    num("target_ordinal",++exact);
    U32 status=0,problem=0,cr=CM_Get_DevNode_Status(&status,&problem,dev,0);
    if(cr) {fail("devnode_status",cr);field("started","unknown");field("driver_loaded_flag","unknown");field("problem_code","unknown");}
    else {
        num("devnode_flags",status);flag("started",status&STARTED);flag("driver_loaded_flag",status&LOADED);
        if(status&PROBLEM) num("problem_code",problem);else field("problem_code","none");
    }
    binding(dev);
    field("allocated",resources(dev));
    if(!cr) {
        U32 end=0,endproblem=0;cr=CM_Get_DevNode_Status(&end,&endproblem,dev,0);
        if(cr)fail("end_status",cr);
        else if(end!=status || ((end&PROBLEM) && endproblem!=problem)) fail("status_changed",end);
    }
}
static U32 probe(void) {
    U32 count=0,cr=0,attempt;
    output=GetStdHandle((U32)-11);field("probe","MochaGpuNode/1");field("target",hid);
    for(attempt=0;attempt<4;++attempt) {
        cr=CM_Get_Device_ID_List_SizeW(&count,acpi,PRESENT_ACPI);
        if(cr||!count||count>LIST_CAP) {fail("acpi_list_size",cr?cr:count);break;}
        for(U32 i=0;i<count;++i)ids[i]=0xffff;
        cr=CM_Get_Device_ID_ListW(acpi,ids,count,PRESENT_ACPI);
        if(cr==SMALL)continue;
        if(cr)fail("acpi_list",cr);
        break;
    }
    if(attempt==4)fail("acpi_list_churn",cr);
    if(!errors) {
        for(U32 pos=0;;) {
            if(pos>=count) {fail("list_terminator",pos);break;}
            if(!ids[pos])break;
            U32 start=pos,dev=0;while(pos<count && ids[pos])++pos;
            if(pos==count || pos-start>=200) {fail("list_entry",start);break;}
            cr=CM_Locate_DevNodeW(&dev,ids+start,0);++pos;
            if(cr)fail("locate",cr);else examine(dev);
        }
    }
    num("present_exact_nodes",exact);num("errors",errors);
    field("result",errors?"incomplete":exact>1?"ambiguous_multiple":exact?"one_present_target":"no_present_target");
    flush();return bad_out?3:errors||exact>1?2:0;
}
#ifndef HOST_TEST
void mainCRTStartup(void) {ExitProcess(probe());}
#endif
