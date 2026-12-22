/* Offline only. Exercise the Windows enumeration code by replacing its 12 imports. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define HOST_TEST 1
#include "pnp.c"
#define MUST(x) do { if(!(x)){ fprintf(stderr,"mock failure line %d: %s\n",__LINE__,#x);exit(1); } } while(0)
enum { NORMAL,SPLIT,NOALLOC,SIMUL,DISPLAY,WRONG_SPAN,DUP_IRQ,DUP_MEM,HIGH_MEM,SHORT,MISSING_ID_END,
       REQ_LIST,REVERSED,RACE_RECOVER,RACE_FOREVER,GET_FAIL,ACCESS_DENIED,NO_OUTPUT,OVERSIZED,WRONG_TYPE,BAD_HEADER_TYPE,EDGE_IRQ };
static int mode;
static U32 open_log[2],open_rd[2][8],get_calls;
static char received[16384];static size_t output_len;
static U32 nodecount(void) { return mode==SPLIT?2:1; }
static U32 llen(U32 n) {return mode==SPLIT?(n?1:3):(mode==SIMUL||mode==WRONG_TYPE?5:4);}
U32 CM_Get_Device_ID_List_SizeW(U32 *num,const W *filter,U32 flags) {
    MUST(!filter && flags==PRESENT);*num=(mode==MISSING_ID_END?2:nodecount()*2+1);return 0;
}
U32 CM_Get_Device_ID_ListW(const W *filter,W *list,U32 count,U32 flags) {
    MUST(!filter && flags==PRESENT);++get_calls;
    if(mode==RACE_FOREVER || (mode==RACE_RECOVER && get_calls==1))return SMALL;
    list[0]='A';list[1]=0;if(mode==MISSING_ID_END)return 0;
    if(count>3) {list[2]='B';list[3]=0;}list[count-1]=0;return 0;
}
U32 CM_Locate_DevNodeW(U32 *dev,W *id,U32 f) { MUST(!f);*dev=(U32)id[0]-'A';return 0; }
U32 CM_Get_First_Log_Conf(U32 *lc,U32 dev,U32 flags) {
    MUST(flags==ALLOC && dev<nodecount());if(mode==NOALLOC)return NO_CONF;if(mode==ACCESS_DENIED)return 0x33;
    *lc=16+dev;MUST(!open_log[dev]);open_log[dev]=1;return 0;
}
static U32 hd(U32 n,U32 i) {return 100+n*16+i;}
static U32 node(U32 h) {return (h-100)/16;}
static U32 ix(U32 h) {return (h-100)%16;}
static U32 idx(U32 n,U32 i) {if(mode!=SPLIT) return i;return n?1:i==0?0:i+1;}
static U32 typ(U32 index) {
    if(index==4)return mode==WRONG_TYPE?2:RT_MEM;
    if(index==0 && mode==HIGH_MEM)return RT_MEM_LARGE;
    return index<2?RT_MEM:RT_IRQ;
}
U32 CM_Get_Next_Res_Des(U32 *next,U32 prev,U32 any,U32 *type,U32 f) {
    U32 n,i;MUST(!f && !any);
    if(prev<100){n=prev-16;i=0;}else{n=node(prev);i=ix(prev)+1;MUST(open_rd[n][i-1]);}
    MUST(n<nodecount() && open_log[n]);if(i==llen(n))return NO_DES;
    *next=hd(n,i);*type=typ(idx(n,i));MUST(!open_rd[n][i]);open_rd[n][i]=1;return 0;
}
U32 CM_Get_Res_Des_Data_Size(U32 *num,U32 h,U32 f) {
    U32 n=node(h),i=ix(h),k=idx(n,i); MUST(!f && open_rd[n][i]);
    *num=mode==OVERSIZED && k==0?DES_CAP+1:mode==SHORT && k==0?31:typ(k)==RT_IRQ?20:32;return 0;
}
static void put32(U8 *p,U32 v) {for(U32 i=0;i<4;++i)p[i]=(U8)(v>>(8*i));}
static void put64(U8 *p,U64 v) {put32(p,(U32)v);put32(p+4,(U32)(v>>32));}
U32 CM_Get_Res_Des_Data(U32 h,void *data,U32 size,U32 f) {
    U32 n=node(h),i=ix(h),k=idx(n,i);U8 *b=(U8*)data;MUST(!f && open_rd[n][i]);
    if(mode==GET_FAIL && i==0)return 0x33;
    U8 tmp[32]={0};put32(tmp,mode==REQ_LIST && k==0?1:0);
    if(typ(k)==RT_IRQ) {put32(tmp+4,12); if(mode==EDGE_IRQ)put32(tmp+8,2); put32(tmp+12,k==2 || mode==DUP_IRQ?43:71);}
    else {U64 lo=k==0?0x57000000ull:k==1?0x58000000ull:0x538f0000ull,sz=k==4?0x1000ull:0x1000000ull;
        if(mode==DISPLAY && k==0){lo=0x54200000;sz=0x40000;}
        if(mode==HIGH_MEM && k==0)lo+=0x100000000ull;
        if(mode==DUP_MEM && k==1)lo=0x57000000;
        if(mode==WRONG_SPAN && k==1)sz-=1;
        put32(tmp+4,mode==BAD_HEADER_TYPE?0:typ(k)==RT_MEM_LARGE?40:36);put64(tmp+8,lo);put64(tmp+16,mode==REVERSED && k==0?lo-1:lo+sz-1);
    }
    MUST(size<=sizeof(tmp));memcpy(b,tmp,size);return 0;
}
U32 CM_Free_Res_Des_Handle(U32 h) {U32 n=node(h),i=ix(h);MUST(open_rd[n][i]);open_rd[n][i]=0;return 0;}
U32 CM_Free_Log_Conf_Handle(U32 h) {U32 n=h-16;MUST(open_log[n]);open_log[n]=0;return 0;}
HANDLE GetStdHandle(U32 f) {MUST(f==(U32)-11);return (HANDLE)received;}
int WriteFile(HANDLE outp,const void *buf,U32 size,U32 *n,void *over) {
    MUST(outp==(HANDLE)received && !over);if(mode==NO_OUTPUT){*n=0;return 0;}
    *n=size<31?size:31;MUST(output_len+*n<sizeof(received));memcpy(received+output_len,buf,*n);output_len+=*n;received[output_len]=0;return 1;
}
void ExitProcess(U32 code){exit((int)code);}
int main(void) {
    struct test {int m;const char *name;U32 status;const char *line;} cases[]={
        {NORMAL,"two_windows_two_distinct_runtime_irqs",0,"RESULT=RESOURCE_SHAPE_ONLY"},
        {SPLIT,"apertures_belong_to_different_devices",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {NOALLOC,"present_but_no_allocation",0,"NO_ALLOC_LOG_CONF"},
        {SIMUL,"extra_sim_only_aperture",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {DISPLAY,"DC0_not_GPU",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {WRONG_SPAN,"partial_window",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {DUP_IRQ,"repeated_interrupt_allocation",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {DUP_MEM,"duplicate_window",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {HIGH_MEM,"64_bit_base_not_truncated",0,"0x0000000157000000"},
        {SHORT,"truncated_alloc_header",2,"RESULT=INCOMPLETE"},
        {MISSING_ID_END,"unterminated_multisz",2,"missing_end_of_multisz"},
        {REQ_LIST,"requirements_are_not_allocations",2,"RESULT=INCOMPLETE"},
        {REVERSED,"inverted_inclusive_bounds",2,"RESULT=INCOMPLETE"},
        {RACE_RECOVER,"present_list_changes_once",0,"RESULT=RESOURCE_SHAPE_ONLY"},
        {RACE_FOREVER,"continued_list_churn",2,"list_churn"},
        {GET_FAIL,"descriptor_fails",2,"RESULT=INCOMPLETE"},
        {ACCESS_DENIED,"allocation_access_denied",2,"RESULT=INCOMPLETE"},
        {NO_OUTPUT,"stdout_write_fails",3,""},
        {OVERSIZED,"descriptor_size_bound",2,"descriptor_size"},
        {WRONG_TYPE,"extra_unexpected_resource",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"},
        {BAD_HEADER_TYPE,"wrong_SDK_range_stride",2,"RESULT=INCOMPLETE"},
        {EDGE_IRQ,"edge_not_board_level_trigger",0,"RESULT=NO_MATCHING_ALLOCATED_SHAPE"}};
    for(U32 i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
        mode=cases[i].m;output_len=used=write_error=get_calls=0;received[0]=0;
        U32 result=probe();MUST(result==cases[i].status && strstr(received,cases[i].line));
        if(mode!=NORMAL && mode!=RACE_RECOVER && mode!=NO_OUTPUT && mode!=MISSING_ID_END)
            MUST(!strstr(received,"MATCH=GK20A_RESOURCE_SHAPE_ONLY"));
        if(mode==RACE_RECOVER)MUST(get_calls==2);
        if(mode==RACE_FOREVER)MUST(get_calls==4);
        for(U32 n=0;n<2;++n) {MUST(!open_log[n]);for(U32 j=0;j<8;++j)MUST(!open_rd[n][j]);}
        printf("PASS %s\n",cases[i].name);
    }
    return 0;
}
