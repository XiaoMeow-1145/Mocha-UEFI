/* ARM32 Windows or a native mock. Query allocated resources only, output on stdout only. */
#include "resource.h"
typedef unsigned short W;
typedef void *HANDLE;
#ifndef HOST_TEST
#define API __declspec(dllimport) __stdcall
_Static_assert(sizeof(void*)==4 && sizeof(W)==2,"native 32-bit process required");
#else
#define API
#endif
U32 API CM_Get_Device_ID_List_SizeW(U32 *,const W *,U32);
U32 API CM_Get_Device_ID_ListW(const W *,W *,U32,U32);
U32 API CM_Locate_DevNodeW(U32 *,W *,U32);
U32 API CM_Get_First_Log_Conf(U32 *,U32,U32);
U32 API CM_Get_Next_Res_Des(U32 *,U32,U32,U32 *,U32);
U32 API CM_Get_Res_Des_Data_Size(U32 *,U32,U32);
U32 API CM_Get_Res_Des_Data(U32,void *,U32,U32);
U32 API CM_Free_Res_Des_Handle(U32);
U32 API CM_Free_Log_Conf_Handle(U32);
HANDLE API GetStdHandle(U32);
int API WriteFile(HANDLE,const void *,U32,U32 *,void *);
void API ExitProcess(U32);
enum { ID_CAP=131072, DES_CAP=65536, DES_LIMIT=512, PRESENT=0x100, ALLOC=2, NO_CONF=14, NO_DES=15, SMALL=26 };
static W ids[ID_CAP];
static U8 desc[DES_CAP];
static HANDLE out;
static char stream[1024];
static U32 used,write_error;
static void flush(void) {
    U32 sent=0,off=0;
    while(!write_error && off<used) {
        if(!WriteFile(out,stream+off,used-off,&sent,0) || !sent || sent>used-off) write_error=1;
        else off+=sent;
    }
    used=0;
}
static void ch(char v) { if(used==sizeof(stream)) flush(); stream[used++]=v; }
static void text(const char *v) { while(*v) ch(*v++); }
static void hexpart(U32 v,U32 digits) {
    while(digits) { --digits; ch("0123456789abcdef"[(v>>(digits*4))&15]); }
}
static void hx(U32 v) { text("0x");hexpart(v,8); }
static void hx64(U64 v) { text("0x");hexpart((U32)(v>>32),8);hexpart((U32)v,8); }
static void key(const char *label,U32 val) { text(label);hx(val); }
static void nl(void) { text("\r\n"); }
static void id_text(const W *id,U32 n) {
    while(n--) { U32 c=*id++; if(c>=32 && c<127) ch((char)c); else { text("\\u");hexpart(c,4); } }
}
static void err(const char *where,U32 status) { text("  ERROR=");text(where);key(" value=",status);nl(); }
static void free_rd(U32 rd,BOARD_NODE *node) {
    U32 cr=CM_Free_Res_Des_Handle(rd);
    if(cr) {err("CM_Free_Res_Des_Handle",cr);++node->invalid;}
}
static void examine(W *id,U32 len,U32 *candidates,U32 *errors) {
    U32 dev=0,lc=0,rd=0,have=0,cr,n; BOARD_NODE node={0}; ALLOCATION a;
    text("DEV=");id_text(id,len);nl();
    cr=CM_Locate_DevNodeW(&dev,id,0);
    if(cr) {err("CM_Locate_DevNodeW",cr);++*errors;return;}
    cr=CM_Get_First_Log_Conf(&lc,dev,ALLOC);
    if(cr==NO_CONF) {text("  NO_ALLOC_LOG_CONF");nl();return;}
    if(cr) {err("CM_Get_First_Log_Conf",cr);++*errors;return;}
    for(n=0;n<DES_LIMIT;++n) {
        U32 next=0,type=0,size=0;
        cr=CM_Get_Next_Res_Des(&next,have?rd:lc,0,&type,0);
        if(have) {free_rd(rd,&node);have=0;}
        if(cr==NO_DES) break;
        if(cr) {err("CM_Get_Next_Res_Des",cr);++node.invalid;break;}
        rd=next;have=1;
        if(type!=RT_MEM && type!=RT_MEM_LARGE && type!=RT_IRQ) {key("  other type=",type);nl();++node.other;continue;}
        cr=CM_Get_Res_Des_Data_Size(&size,rd,0);
        if(cr || size>DES_CAP || !size) {err(cr?"CM_Get_Res_Des_Data_Size":"descriptor_size",cr?cr:size);++node.invalid;continue;}
        cr=CM_Get_Res_Des_Data(rd,desc,size,0);
        if(cr) {err("CM_Get_Res_Des_Data",cr);++node.invalid;continue;}
        if(!decode(&node,type,desc,size,&a)) {err("allocation_format",type);continue;}
        if(type==RT_IRQ) {key("  IRQ_ALLOC=",(U32)a.lo);key(" flags_group_word=",a.flags);}
        else {text(type==RT_MEM?"  MEM inclusive=":"  MEM_LARGE inclusive=");hx64(a.lo);text("..");hx64(a.hi);key(" flags=",a.flags);}
        nl();
    }
    if(have) free_rd(rd,&node);
    if(n==DES_LIMIT) {err("descriptor_limit",n);++node.invalid;}
    cr=CM_Free_Log_Conf_Handle(lc);if(cr) {err("CM_Free_Log_Conf_Handle",cr);++node.invalid;}
    key("  MEM_COUNT=",node.mem);key(" IRQ_COUNT=",node.irq);key(" EXACT_MASK=",node.exact);key(" OVERLAP_MASK=",node.overlaps);nl();
    if(node.invalid) ++*errors;
    if(board_shape(&node)) {++*candidates;text("  MATCH=GK20A_RESOURCE_SHAPE_ONLY");nl();}
}
static U32 probe(void) {
    U32 count=0,cr=0,attempt,pos=0,nodes=0,candidates=0,errors=0;
    out=GetStdHandle((U32)-11);text("MochaPnP ARM32 read-only present/allocated v1");nl();
    for(attempt=0;attempt<4;++attempt) {
        cr=CM_Get_Device_ID_List_SizeW(&count,0,PRESENT);
        if(cr || !count || count>ID_CAP) {err(cr?"CM_Get_Device_ID_List_SizeW":"list_size",cr?cr:count);++errors;break;}
        for(U32 i=0;i<count;++i) ids[i]=0xffff;
        cr=CM_Get_Device_ID_ListW(0,ids,count,PRESENT);
        if(cr==SMALL) continue;
        if(cr) {err("CM_Get_Device_ID_ListW",cr);++errors;}
        break;
    }
    if(attempt==4) {err("list_churn",cr);++errors;}
    if(!errors) {
        for(;;) {
            if(pos>=count) {err("missing_end_of_multisz",pos);++errors;break;}
            if(!ids[pos]) break;
            U32 start=pos; while(pos<count && ids[pos]) ++pos;
            if(pos==count || pos-start>=200) {err("bad_instance_id",start);++errors;break;}
            examine(ids+start,pos-start,&candidates,&errors);++nodes;++pos;
        }
    }
    key("NODES=",nodes);key(" RESOURCE_SHAPE_CANDIDATES=",candidates);key(" ERRORS=",errors);nl();
    text(errors?"RESULT=INCOMPLETE":candidates?"RESULT=RESOURCE_SHAPE_ONLY":"RESULT=NO_MATCHING_ALLOCATED_SHAPE");nl();flush();
    return write_error?3:errors?2:0;
}
#ifndef HOST_TEST
void mainCRTStartup(void) { ExitProcess(probe()); }
#endif
