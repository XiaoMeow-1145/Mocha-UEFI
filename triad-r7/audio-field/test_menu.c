/* Host-only: exercise the released menu implementation with controlled Windows I/O outcomes. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef int BOOL, HANDLE;
typedef uint32_t DWORD;
typedef const wchar_t *LPCWSTR;
typedef struct { BOOL valid; DWORD rc; BOOL fresh; } Result;
#define TRUE 1
#define FALSE 0
#define BAD (-1)
#define GENERIC_READ 1
#define FILE_SHARE_READ 2
#define OPEN_EXISTING 3
#define BASE L"X:\\MochaTriad\\"
#define LOGS BASE L"Logs\\"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"failed line %d: %s\n",__LINE__,#x); exit(1); } } while (0)

static const wchar_t *const paths[]={LOGS L"EPOWNER.TXT", LOGS L"KSROUTE.TXT"};
static const wchar_t *const programs[]={BASE L"EPOWNER.EXE", BASE L"KSROUTE.EXE"};
static const char *const tags[]={"EPOWNER","KSROUTE"};
static struct { const char *p; size_t size, pos; int opens, pages; } files[2];
static char output[8192];
static const char *keys;
static Result replies[2];
static int calls, guard=1;
static size_t chunk=512;

static int which(LPCWSTR path) { if (!wcscmp(path,paths[0])) return 0; CHECK(!wcscmp(path,paths[1])); return 1; }
static int begins(const char *s,const char *p) { return !strncmp(s,p,strlen(p)); }
static void screen(const char *s) { size_t n=strlen(output),m=strlen(s); CHECK(n+m<sizeof(output)); memcpy(output+n,s,m+1); }
static void both(const char *s) { screen(s); }
static HANDLE CreateFileW(LPCWSTR path,DWORD access,DWORD share,void *sec,DWORD disp,DWORD flags,void *tmpl) {
    int i=which(path); CHECK(access==GENERIC_READ && share==FILE_SHARE_READ && !sec && disp==OPEN_EXISTING && !flags && !tmpl);
    ++files[i].opens; files[i].pos=0; return files[i].p ? i+1 : BAD;
}
static BOOL ReadFile(HANDLE h,void *p,DWORD size,DWORD *got,void *overlapped) {
    int i=h-1; CHECK(i>=0 && i<=1 && !overlapped && size && chunk);
    size_t n=files[i].size-files[i].pos; if(n>size)n=size; if(n>chunk)n=chunk;
    memcpy(p,files[i].p+files[i].pos,n); files[i].pos+=n; *got=(DWORD)n; return TRUE;
}
static void CloseHandle(HANDLE h) { CHECK(h==1 || h==2); }
static void page(LPCWSTR p) { ++files[which(p)].pages; }
static int key(void) { return *keys ? *keys++ : -2; }
static BOOL safe_pe(void) { return guard; }
static Result action(const char *tag,unsigned group,LPCWSTR exe,LPCWSTR args,LPCWSTR path,DWORD timeout) {
    int i=which(path); CHECK(i==calls && group==25u+(unsigned)i && !strcmp(tag,tags[i]));
    CHECK(!wcscmp(exe,programs[i]) && !*args && timeout==30000); ++calls; return replies[i];
}
#include "menu.h"

static const char owner[]="EP index=0 state=NOTPRESENT owner=UNKNOWN basis=NO_PROVEN_PARENT";
static const char wave[]="Wave1.physical GET id=19 ok=0 win32=0x00000002 bytes=0 result=UNKNOWN";
static const char topo[]="Topology0.physical GET id=19 ok=1 win32=0x00000000 bytes=0 result=UNKNOWN";
static const char speaker[]="Topology1.no_external_peer_reported GET id=19 ok=0 win32=0x00000001 bytes=0 result=UNKNOWN";
static void report(int i,const char *s) { files[i].p=s; files[i].size=s?strlen(s):0; }
static void reset_io(const char *k) { output[0]=0; keys=k; calls=0; for(int i=0;i<2;i++)files[i].opens=files[i].pages=0; }
static void contains(const char *s,int yes) { CHECK((strstr(output,s)!=NULL)==yes); }

int main(void) {
    const Result ok={1,20,1},partial={1,21,1},timeout={1,23,1},missing={0,0,0},nonative={0,0,1};
    char o[1024],r[1024];
    snprintf(o,sizeof(o),"irrelevant\nEP index=1 state=OTHER\n%s\r\nEP index=0 state=DUP\n%s\n",owner,wave);
    snprintf(r,sizeof(r),"%s\r\n%s\n%s\r\n%s\n",speaker,wave,topo,owner);
    report(0,o); report(1,r);
    reset_io("0"); field_reports(); contains("No audio trace from this session.",1); CHECK(!calls && !files[0].opens && !files[1].opens);
    for(size_t n=1;n<=512;n++) {
        chunk=n; reset_io("120"); replies[0]=ok; replies[1]=partial; field_run();
        CHECK(calls==2 && files[0].opens==1 && files[1].opens==1 && files[0].pages==1 && files[1].pages==1);
        contains(owner,1); contains(wave,1); contains(topo,1); contains(speaker,1); contains("DUP",0); contains("EP index=1",0);
        contains("Endpoint owner: 20: ownership inventory complete",1); contains("KS path: 21: incomplete",1);
    }
    reset_io("120"); field_reports(); CHECK(calls==0 && files[0].pages==1 && files[1].pages==1);
    /* Old bytes remain in the mock filesystem when a fresh report cannot be created. */
    reset_io("120"); replies[0]=missing; replies[1]=timeout; field_run();
    CHECK(calls==2 && !files[0].opens && !files[1].opens && !files[0].pages && files[1].pages==1);
    contains(owner,0); contains(wave,0); contains("No fresh report for this attempt.",1); contains("23: timed out",1);
    reset_io("120"); replies[0]=nonative; replies[1]=(Result){1,22,1}; field_run();
    CHECK(calls==2 && !files[0].opens && !files[1].opens && files[0].pages==1 && files[1].pages==1);
    contains(owner,0); contains(wave,0); contains("no native result",1); contains("22: guard refused",1);
    guard=0; reset_io("12"); field_run(); field_reports(); CHECK(!field_attempted && !calls && !files[0].opens && !files[1].pages);
    contains("Audio trace refused",1); contains("No audio trace from this session.",1); contains(owner,0); guard=1;
    reset_io("0"); replies[0]=(Result){1,24,1}; replies[1]=(Result){1,24,1}; field_run();
    CHECK(calls==2 && !files[0].opens && files[1].opens==1); contains("unexpected exit",1); contains("a KS declaration differs",1); contains(wave,1);
    reset_io("0"); report(0,NULL); field_rows(ok,0,paths[0]); CHECK(files[0].opens==1 && !*output);
    /* Only complete, printable, bounded rows go to the summary. Raw paging stays independent. */
    memset(o,'x',sizeof(o)); memcpy(o,"EP index=0 state=",17); o[400]='\n';
    int tail=snprintf(o+401,sizeof(o)-401,"EP index=0 state=bad\rX\nEP index=0 state=bad\001X\nEP index=0 state=bad%cX\n%s\r\n",0,owner);
    CHECK(tail>0 && (size_t)tail<sizeof(o)-401); files[0].p=o; files[0].size=401+(size_t)tail;
    for(size_t n=1;n<=512;n++){ chunk=n; reset_io("0"); field_rows(ok,0,paths[0]); CHECK(strstr(output,owner)==output && strlen(output)==strlen(owner)+2); }
    report(0,owner); reset_io("0"); field_rows(ok,0,paths[0]); CHECK(!*output);
    for(unsigned c=0;c<=25;c++) for(int route=0;route<2;route++) {
        reset_io("0"); field_rows((Result){1,c,1},route,paths[route]); CHECK(files[route].opens==(c==20||c==21||(route&&c==24)));
        reset_io("0"); field_rows((Result){1,c,0},route,paths[route]); field_rows((Result){0,c,1},route,paths[route]); CHECK(!files[route].opens);
    }
    puts("PASS: actual field menu; 512 read sizes, stale/refused/timeout/malformed inputs, independent native status and raw navigation");
    return 0;
}
