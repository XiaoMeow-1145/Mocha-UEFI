/* Host replay of production menu.h; all Win32, process and disk calls below are fakes. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
typedef uint32_t DWORD; typedef uint8_t BYTE; typedef int BOOL; typedef int HANDLE;
#define TRUE 1
#define FALSE 0
#define BAD (-1)
#define BASE L"X:\\MochaTriad\\"
#define LOGS BASE L"Logs\\"
#define GENERIC_READ 1
#define GENERIC_WRITE 2
#define FILE_SHARE_READ 8
#define LU_REPARSE 0x400
#define LU_OPEN_REPARSE 0x200000
#define FILE_ATTRIBUTE_NORMAL 0x80
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define HP_OPEN_REPORT 3
typedef struct {DWORD attributes,links,sizeLow,sizeHigh;} LuFileInfo;
typedef struct {HANDLE base,logs;} LuDirs;
typedef struct {BOOL valid; DWORD rc; BOOL fresh;} Result;
static const char *const sample="  PCM-capability-64 HR=0x00000000 supported=FALSE\r\n  PCM-stereo-48000-104 HR=0x00000000 supported=TRUE\r\n  path_result=FORMAT_PAIR_SAMPLED\r\n";
static BYTE scratch[2u<<20]; static char stored[2048],body[1500],notice[256];
static unsigned hp_committed,creates,ran,shown; static int pos,held,pinned,scenario; static BOOL good_io=TRUE;
static DWORD rc=20;
static unsigned length(const char *s){return (unsigned)strlen(s);}
static BOOL begins(const char *s,const char *p){while(*p) if(*s++!=*p++)return FALSE; return TRUE;}
static BOOL safe_pe(void){return scenario!=1;}
static BOOL lu_dirs(LuDirs *d){assert(!pinned); if(scenario==3)return FALSE; d->base=1; d->logs=2; pinned=1; return TRUE;}
static void lu_done(LuDirs *d){assert(pinned && d->base==1 && d->logs==2); pinned=0;}
static void screen(const char *s){snprintf(notice,sizeof(notice),"%s",s);}
static void status(const char *a,const char *b,DWORD e){assert(!strcmp(a,"AUPATH")&&!strcmp(b,"new_report_win32")&&e==80);}
static DWORD GetLastError(void){return 80;}
static HANDLE CreateFileW(const wchar_t *p,DWORD access,DWORD share,void *sec,DWORD how,DWORD flag,void *tmpl){
    assert(!wcscmp(p,LOGS L"AUPATH.TXT") && access==(GENERIC_READ|GENERIC_WRITE) && share==FILE_SHARE_READ && !sec && how==1 && flag==(LU_OPEN_REPARSE|FILE_ATTRIBUTE_NORMAL) && !tmpl && pinned && !held);
    ++creates; if(scenario==4){assert(strstr(stored,"stale"));return BAD;} held=1; return 9;
}
static BOOL GetFileInformationByHandle(HANDLE h,LuFileInfo *i){assert(h==9 && held && pinned);
    *i=(LuFileInfo){scenario==5?LU_REPARSE:scenario==6?FILE_ATTRIBUTE_DIRECTORY:FILE_ATTRIBUTE_NORMAL,scenario==7?2:1,
        (DWORD)(scenario==16?400000u:strlen(stored)),scenario==8?1:0};return scenario!=9;}
static BOOL group(unsigned g,unsigned count){assert(g==28 && count==1 && held);return scenario!=10;}
static Result run(const char *tag,const wchar_t *exe,const wchar_t *args,DWORD timeout,HANDLE h){
    assert(!strcmp(tag,"AUPATH") && !wcscmp(exe,BASE L"AUPATH.EXE") && !args[0] && timeout==30000 && h==9 && held && pinned);
    ++ran; snprintf(stored,sizeof(stored),"%s",body);pos=(int)strlen(stored);return (Result){scenario!=11,rc,FALSE};}
static BOOL SetHandleInformation(HANDLE h,int mask,int flags){assert(h==9 && mask==1 && !flags);return scenario!=12;}
static DWORD SetFilePointer(HANDLE h,DWORD off,void *hi,int dir){assert(h==9 && !off && !hi && !dir);pos=0;return scenario==13?(DWORD)-1:0;}
static BOOL lu_read_at(HANDLE h,BYTE *dst,DWORD wanted,DWORD *got){assert(h==9 && !pos && wanted==strlen(stored));
    *got=wanted-(scenario==15);memcpy(dst,stored,*got);pos+=(int)*got;return scenario!=14;}
static void number(DWORD n,char b[12]){snprintf(b,12,"%u",n);}
static void put(HANDLE h,const char *s){assert(h==9 && held && pos==(int)strlen(stored)); if(scenario==17){good_io=FALSE;return;}
    assert(pos+strlen(s)+1<sizeof(stored));strcpy(stored+pos,s);pos+=(int)strlen(s);}
static void CloseHandle(HANDLE h){assert(h==9 && held);held=0;}
static void log_ui_open(int k){assert(k==HP_OPEN_REPORT && hp_committed && good_io && held && pinned);++shown;}
#include "menu.h"
static void reset(int state,DWORD code,const char *text){scenario=state;rc=code;hp_used=FALSE;hp_committed=0;creates=ran=shown=0;held=pinned=pos=0;good_io=scenario!=2;stored[0]=notice[0]=0;
    if(scenario==4)strcpy(stored,"stale prior report\r\n");
    snprintf(body,sizeof(body),"%s",text);}
static void rejected(int state,DWORD code,const char *text){reset(state,code,text);hp_field_run(); assert(!shown&&!hp_committed&&!held&&!pinned);unsigned old=ran,files=creates;
    hp_field_run(); assert(!shown&&ran==old&&creates==files); if(state==4)assert(!strcmp(stored,"stale prior report\r\n"));}
int main(void){
    char text[1024],expected[1200];
    const char *const states[]={"AUPATH FORMAT_PAIR_SAMPLED rc=20\r\n","AUPATH INCOMPLETE rc=21\r\n","AUPATH REFUSED rc=22\r\n","AUPATH TIMEOUT rc=23\r\n"};
    for(unsigned i=0;i<4;i++){DWORD code=20+i;assert(!strcmp(hp_status(code),states[i]));snprintf(text,sizeof(text),"%s%s",i?"Native detail.\r\n":sample,states[i]);reset(0,code,text);
        hp_field_run();snprintf(expected,sizeof(expected),"%s\r\n[triad] native_exit=%u\r\n",text,code);
        assert(shown==1&&ran==1&&creates==1&&hp_committed&&!strcmp(stored,expected)&&strstr(notice,"None is a playback result"));
        hp_field_run();assert(shown==2&&ran==1&&creates==1&&!strcmp(stored,expected));}
    snprintf(text,sizeof(text),"%s%s",sample,states[0]); for(int n=1;n<=17;n++)rejected(n,20,text);
    rejected(0,20,"");rejected(0,20,states[0]);rejected(0,20,"bad\r\nAUPATH FORMAT_PAIR_SAMPLED rc=20\r\n");
    rejected(0,21,text);rejected(0,24,text);rejected(0,21,"detail\r\nAUPATH INCOMPLETE rc=21\r\ntrailing");
    rejected(0,21,"[triad] native_exit=20\r\nAUPATH INCOMPLETE rc=21\r\n");rejected(0,21,"AUPATH REFUSED rc=22\r\nAUPATH INCOMPLETE rc=21\r\n");
    snprintf(text,sizeof(text),"%s%s%s",sample,sample,states[0]);rejected(0,20,text);
    snprintf(text,sizeof(text),"%s%s",sample,states[0]);DWORD n=(DWORD)strlen(text);text[1]=0;assert(!hp_transcript((BYTE*)text,n,20));
    puts("PASS host-path capture: four non-playback statuses, matched stdout/footer, one shot, preexisting/foreign/partial reports, RAM/hash/handle/I/O/timeout refusals");}
