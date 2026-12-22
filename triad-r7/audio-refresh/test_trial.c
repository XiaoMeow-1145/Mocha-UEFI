/* Host replay of the actual field trial. No Windows services or devices are used. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
typedef uint32_t DWORD;
typedef int BOOL, HANDLE;
typedef const wchar_t *LPCWSTR;
typedef struct { BOOL valid; DWORD rc; BOOL fresh; } Result;
#define TRUE 1
#define FALSE 0
#define BAD (-1)
#define GENERIC_READ 1
#define GENERIC_WRITE 2
#define FILE_SHARE_READ 1
#define OPEN_EXISTING 3
#define FILE_ATTRIBUTE_NORMAL 128
#define BASE L"X:\\MochaTriad\\"
#define LOGS BASE L"Logs\\"
#define CK(x) do { if(!(x)){fprintf(stderr,"line %d: %s\n",__LINE__,#x);exit(1);} } while(0)
static const wchar_t *const files[]={LOGS L"RB-OWNER.TXT",LOGS L"RB-KS.TXT",LOGS L"RC-OWNER.TXT",LOGS L"RC-KS.TXT",LOGS L"RA-OWNER.TXT",LOGS L"RA-KS.TXT"};
static const char *data[6], *keys; static Result reply[6];
static size_t sizes[6],pos[6],chunk; static int open_count[6],pages[6];
static int calls,cycle,cycle_ok,pin_ok,guard,locked,locks,waits,io_fails_at,guard_fails_at,read_error,bad_open,bad_length;
static BOOL good_io; static char output[8192];
static int begins(const char *s,const char *p){return !strncmp(s,p,strlen(p));}
static void screen(const char *s){size_t n=strlen(output),m=strlen(s);CK(n+m<sizeof(output));memcpy(output+n,s,m+1);}
static void both(const char *s){screen(s);}
static int id(LPCWSTR p){for(int i=0;i<6;i++)if(!wcscmp(p,files[i]))return i;CK(0);return 0;}
static int key(void){return *keys?*keys++:-2;}
static BOOL safe_pe(void){return guard && calls<guard_fails_at;}
static BOOL group(unsigned g,unsigned n){CK(g==1 && n==3);return pin_ok;}
static HANDLE CreateFileW(LPCWSTR p,DWORD a,DWORD sh,void *sec,DWORD how,DWORD flags,void *tmpl){
    CK(!sec && !tmpl);
    if(!wcscmp(p,LOGS L"REFRESH.ONCE")){CK(a==GENERIC_WRITE && sh==0 && how==1 && flags==FILE_ATTRIBUTE_NORMAL);++locks;if(locked)return BAD;locked=1;return 101;}
    int i=id(p);CK(!(i%2) && a==GENERIC_READ && sh==FILE_SHARE_READ && how==OPEN_EXISTING && flags==0);
    if(bad_open || !data[i])return BAD;
    ++open_count[i];pos[i]=0;return i+1;
}
static BOOL ReadFile(HANDLE h,void *buf,DWORD cap,DWORD *got,void *overlap){
    int i=h-1;CK(i>=0 && i<6 && open_count[i]==1 && cap && !overlap);if(read_error)return 0;
    size_t n=sizes[i]-pos[i];if(n>cap)n=cap;if(n>chunk)n=chunk;
    memcpy(buf,data[i]+pos[i],n);pos[i]+=n;*got=bad_length?cap+1:(DWORD)n;return 1;
}
static void CloseHandle(HANDLE h){if(h==101)return;int i=h-1;CK(i>=0 && i<6 && open_count[i]==1);--open_count[i];}
static DWORD GetLastError(void){return 80;}
static void status(const char *name,const char *where,DWORD n){CK(!strcmp(name,"REFRESH")&&!strcmp(where,"not_started_lock_error")&&n==80);}
static Result action(const char *tag,unsigned g,LPCWSTR exe,LPCWSTR args,LPCWSTR p,DWORD ms){
    int i=id(p),k=i%2;CK(i==calls && i<6 && g==25u+(unsigned)k && ms==30000 && !*args);
    CK(!wcscmp(exe,k?BASE L"KSROUTE.EXE":BASE L"EPOWNER.EXE"));CK(!strcmp(tag,k?"REFRESH_KS":"REFRESH_OWNER"));
    if(++calls==io_fails_at)good_io=0;
    return reply[i];
}
static void Sleep(DWORD ms){CK(ms==8000 && ((waits==0 && calls==2) || (waits==1 && calls==4)));++waits;}
static int refresh_audio_services(void){CK(calls==4 && waits==1 && locked && good_io);++cycle;return cycle_ok;}
static void page(LPCWSTR p){++pages[id(p)];}
#include "menu.h"
static const char *const common[]={"board_guard_rc=0","", "  opaque_endpoint_id={0.0.0.00000000}.{abc}","  topology.verified_media=ACPI\\MOCH0002\\0","  pnp_parent step=CM_LOCATE CR=0x0000000d","", "render_owner board=1 foreign=0 unknown=0","EPOWNER status=SNAPSHOT_ONLY rc=20","","[triad] native_exit=20"};
static char absent[1024],active[1024],mut[22000];
static const char *line(unsigned i,int on){
    if(i==1)return on?"EP index=0 state=active owner=board basis=TOPOLOGY":"EP index=0 state=not-present owner=board basis=TOPOLOGY";
    if(i==5)return on?"system_render total=1 active=1 disabled=0 not-present=0 unplugged=0 unknown-state=0":"system_render total=1 active=0 disabled=0 not-present=1 unplugged=0 unknown-state=0";
    return common[i];
}
static void make(char *d,int on,int at,const char *replacement,int dup){d[0]=0;for(int i=0;i<10;i++){const char *s=i==at?replacement:line((unsigned)i,on);if(!s)continue;for(int n=0;n<1+(i==at && dup);n++){strcat(d,s);strcat(d,"\r\n");}}}
static void putfile(int i,const char *p,size_t n){data[i]=p;sizes[i]=n;}
static enum ar_state decode(const char *p,size_t n){putfile(0,p,n);enum ar_state s=ar_read_owner(files[0]);CK(!open_count[0]);return s;}
static void reset(void){calls=cycle=locked=locks=waits=read_error=bad_open=bad_length=0;io_fails_at=guard_fails_at=99;cycle_ok=good_io=guard=pin_ok=1;chunk=256;keys="1";output[0]=0;ar_used=0;memset(ar_fresh,0,sizeof(ar_fresh));memset(pages,0,sizeof(pages));for(int i=0;i<6;i++){CK(!open_count[i]);reply[i]=(Result){1,20,1};putfile(i,absent,strlen(absent));}}
static void outcome(int n,int w,int c,const char *msg){CK(calls==n && waits==w && cycle==c && strstr(output,msg)!=NULL);}
static void parser(void){
    reset();for(chunk=1;chunk<=256;chunk++){CK(decode(absent,strlen(absent))==AR_ABSENT);CK(decode(active,strlen(active))==AR_ACTIVE);}
    size_t n=strlen(absent);for(size_t i=0;i<n;i++)CK(decode(absent,i)==AR_UNKNOWN);
    int required[]={0,1,3,5,6,7,9};for(size_t i=0;i<sizeof(required)/sizeof(*required);i++){int j=required[i];make(mut,0,j,NULL,0);CK(decode(mut,strlen(mut))==AR_UNKNOWN);make(mut,0,j,line((unsigned)j,0),1);CK(decode(mut,strlen(mut))==AR_UNKNOWN);}
    const struct {int i;const char *s;} bad[]={ {0,"board_guard_rc=1"},{1,"EP index=1 state=not-present owner=board basis=TOPOLOGY"},{1,"EP index=0 state=not-present owner=foreign basis=TOPOLOGY"},{1,"EP index=0 state=not-present owner=board basis=PNP_PARENT"},{1,"EP index=0 state=not-present owner=board basis=TOPOLOGY?"},{3,"  topology.verified_media=ACPI\\MOCH0002\\01"},{5,"system_render total=2 active=0 disabled=0 not-present=2 unplugged=0 unknown-state=0"},{6,"render_owner board=1 foreign=0 unknown=1"},{7,"EPOWNER status=INCOMPLETE rc=21"},{8,"partial"},{9,"[triad] native_exit=NA"}};
    for(size_t i=0;i<sizeof(bad)/sizeof(*bad);i++){make(mut,0,bad[i].i,bad[i].s,0);CK(decode(mut,strlen(mut))==AR_UNKNOWN);}
    make(mut,0,5,line(5,1),0);CK(decode(mut,strlen(mut))==AR_UNKNOWN);
    make(mut,0,1,"EP index=0 state=not-present owner=board basis=BOTH",0);CK(decode(mut,strlen(mut))==AR_ABSENT);
    strcpy(mut,absent);memcpy(mut,"EP index=",9);CK(decode(mut,n)==AR_UNKNOWN);
    strcpy(mut,absent);strcat(mut,"\r\n");CK(decode(mut,n+2)==AR_UNKNOWN);
    for(size_t i=0;i<n;i++){memcpy(mut,absent,n);mut[i]=(char)(i%2?0:0xff);CK(decode(mut,n)==AR_UNKNOWN);}
    memcpy(mut,absent,n);*strchr(mut,'\r')='\n';CK(decode(mut,n)==AR_UNKNOWN);
    memset(mut,'x',512);memcpy(mut+512,"\r\n",2);memcpy(mut+514,absent,n);CK(decode(mut,514+n)==AR_UNKNOWN);
    for(int i=0;i<6000;i++)memcpy(mut+i*3,"x\r\n",3);
    memcpy(mut+18000,absent,n);CK(decode(mut,18000+n)==AR_UNKNOWN);
    read_error=1;CK(decode(active,strlen(active))==AR_UNKNOWN);read_error=0;bad_length=1;CK(decode(active,strlen(active))==AR_UNKNOWN);bad_length=0;bad_open=1;CK(decode(absent,n)==AR_UNKNOWN);
}
static void trial(void){
    reset();keys="0";ar_trial();outcome(0,0,0,"cancelled");CK(!locks && !ar_used);
    reset();good_io=0;ar_trial();outcome(0,0,0,"refused");CK(!locks);
    reset();guard=0;ar_trial();outcome(0,0,0,"refused");CK(!locks);
    reset();pin_ok=0;ar_trial();outcome(0,0,0,"package changed");CK(!locks);
    reset();locked=1;ar_trial();CK(!calls && !cycle && locks==1 && !ar_used);
    reset();putfile(0,active,strlen(active));ar_trial();outcome(2,0,0,"already ACTIVE");
    reset();putfile(2,active,strlen(active));ar_trial();outcome(4,1,0,"control changed");
    reset();io_fails_at=4;ar_trial();outcome(4,1,0,"control changed");
    reset();guard_fails_at=4;ar_trial();outcome(4,1,0,"control changed");
    Result errors[]={{0,20,1},{1,20,0},{0,0,0},{1,21,1},{1,22,1},{1,23,1},{1,24,1},{1,0,1}};
    for(size_t e=0;e<sizeof(errors)/sizeof(*errors);e++)for(int i=0;i<6;i++){
        reset();reply[i]=errors[e];ar_trial();outcome(2*(1+i/2),i/2,i>=4,i>=4?"RESULT=INCONCLUSIVE":i>=2?"control changed":"baseline incomplete");CK(ar_fresh[i/2][i%2]==reply[i].fresh);
    }
    reset();cycle_ok=0;putfile(4,active,strlen(active));ar_trial();outcome(6,2,1,"RESULT=INCONCLUSIVE");CK(!strstr(output,"RESULT=ACTIVE_AFTER"));
    reset();ar_trial();outcome(6,2,1,"RESULT=STILL_NOT_PRESENT");ar_trial();outcome(6,2,1,"already used");CK(locks==1);
    reset();putfile(4,active,strlen(active));ar_trial();outcome(6,2,1,"RESULT=ACTIVE_AFTER_CYCLE");keys="1234560";for(int i=0;i<7;i++)ar_reports();for(int i=0;i<6;i++)CK(pages[i]==1);CK(cycle==1 && calls==6);
    reset();keys="123456";for(int i=0;i<6;i++)ar_reports();for(int i=0;i<6;i++)CK(!pages[i]);CK(!cycle && !calls && !locks);
}
int main(void){make(absent,0,-1,NULL,0);make(active,1,-1,NULL,0);parser();trial();puts("PASS: actual trial; 256 read widths, every truncation, framing/identity/state failures, 48 native-result injections, no-change control, consent, once, recovery outcomes and navigation.");return 0;}
