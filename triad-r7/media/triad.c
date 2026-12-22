/* Mocha / ARM32 15035 / disposable X: only. The console accepts fixed choices, not commands. */
#include "../../desktop/win32.h"
#define BASE L"X:\\MochaTriad\\"
#define LOGS BASE L"Logs\\"
#define BIN L"X:\\Windows\\System32\\"
#define HKLM ((HANDLE)(UINT_PTR)0x80000002u)
#define COUNT(x) (sizeof(x)/sizeof((x)[0]))
#define BAD INVALID_HANDLE_VALUE
#define FOREVER ((DWORD)-1)
API UINT __stdcall GetSystemWindowsDirectoryW(LPWSTR,UINT);
API UINT __stdcall GetDriveTypeW(LPCWSTR);
API DWORD __stdcall QueryDosDeviceW(LPCWSTR,LPWSTR,DWORD);
API LONG __stdcall RegGetValueW(HANDLE,LPCWSTR,LPCWSTR,DWORD,DWORD *,void *,DWORD *);
API BOOL __stdcall CryptHashCertificate2(LPCWSTR,DWORD,void *,const BYTE *,DWORD,BYTE *,DWORD *);
API HANDLE __stdcall CertOpenStore(const char *,DWORD,HANDLE,DWORD,const void *);
API BOOL __stdcall CertAddEncodedCertificateToStore(HANDLE,DWORD,const BYTE *,DWORD,DWORD,void *);
API BOOL __stdcall CertCloseStore(HANDLE,DWORD);
API BOOL __stdcall CreateDirectoryW(LPCWSTR,void *);
API BOOL __stdcall SetEnvironmentVariableW(LPCWSTR,LPCWSTR);
API DWORD __stdcall WaitForSingleObject(HANDLE,DWORD);
API BOOL __stdcall TerminateProcess(HANDLE,UINT);
API BOOL __stdcall GetExitCodeProcess(HANDLE,DWORD *);
API BOOL __stdcall SetHandleInformation(HANDLE,DWORD,DWORD);
API BOOL __stdcall ReadConsoleW(HANDLE,void *,DWORD,DWORD *,void *);
API DWORD __stdcall SetErrorMode(DWORD);
typedef struct {LPCWSTR path; const char *sha; unsigned group;} Pin;
#include "pins.h"
void *memcpy(void *d,const void *s,SIZE_T n){BYTE *a=d;const BYTE *b=s;while(n--)*a++=*b++;return d;}
BOOL wappend(LPWSTR d,UINT cap,LPCWSTR s){UINT i=0;while(i<cap&&d[i])i++;while(*s&&i+1<cap)d[i++]=*s++;if(i>=cap)return FALSE;d[i]=0;return !*s;}
BOOL wcopy(LPWSTR d,UINT cap,LPCWSTR s){if(!cap)return FALSE;d[0]=0;return wappend(d,cap,s);}
static BYTE scratch[2u<<20];
static DWORD nbytes;
static HANDLE session=BAD, keyboard;
static DWORD keyboard_pid;
static int kb_display;
static BOOL good_io=TRUE;
static void emit(HANDLE h,const char *s,DWORD n){DWORD used=0;if(!h||h==BAD||!WriteFile(h,s,n,&used,NULL)||used!=n)good_io=FALSE;}
static unsigned length(const char *s){unsigned n=0;while(s[n])n++;return n;}
static void put(HANDLE h,const char *s){emit(h,s,length(s));}
static void screen(const char *s){put(GetStdHandle(STD_OUTPUT_HANDLE),s);}
static void both(const char *s){screen(s);put(session,s);}
static void number(DWORD n,char b[12]){unsigned k=0;do{b[k++]=(char)('0'+n%10);n/=10;}while(n);b[k]=0;for(unsigned j=0;j<k/2;j++){char a=b[j];b[j]=b[k-1-j];b[k-1-j]=a;}}
static void status(const char *tag,const char *field,DWORD n){char b[12];number(n,b);both(tag);both(": ");both(field);both("=");both(b);both("\r\n");}
static WCHAR lower(WCHAR a){return a>='A'&&a<='Z'?a+32:a;}
static BOOL prefix(LPCWSTR a,LPCWSTR b){while(*b)if(lower(*a++)!=lower(*b++))return FALSE;return TRUE;}
static BOOL same(LPCWSTR a,LPCWSTR b){return prefix(a,b)&&prefix(b,a);}
static BOOL word(LPCWSTR k,LPCWSTR v,LPCWSTR want){WCHAR b[120];DWORD n=sizeof(b);return !RegGetValueW(HKLM,k,v,2,NULL,b,&n)&&n>=2&&n<=sizeof(b)&&!(n&1)&&!b[n/2-1]&&same(b,want);}
static BOOL dword(LPCWSTR k,LPCWSTR v,DWORD want){DWORD n=4,val=0;return !RegGetValueW(HKLM,k,v,16,NULL,&val,&n)&&n==4&&val==want;}
static BOOL safe_pe(void){WCHAR b[512];UINT n=GetSystemWindowsDirectoryW(b,COUNT(b));if(!n||n>=COUNT(b)||!same(b,L"X:\\Windows"))return FALSE;
 if(!word(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinPE",L"Version",L"10.0.15035.0")||!word(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",L"InstallationType",L"WindowsPE"))return FALSE;
 if(GetDriveTypeW(L"X:\\")!=6 && !(QueryDosDeviceW(L"X:",b,COUNT(b))&&prefix(b,L"\\Device\\Ramdisk")))return FALSE;
 return dword(L"SYSTEM\\CurrentControlSet\\Services\\partmgr\\Parameters",L"SanPolicy",3)&&dword(L"SYSTEM\\CurrentControlSet\\Services\\mountmgr",L"NoAutoMount",1);}
static BOOL matches(const Pin *p){BYTE hash[32],extra;DWORD n=32,used=0,more=0;HANDLE h=CreateFileW(p->path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);if(h==BAD)return FALSE;
 BOOL ok=TRUE;while(used<sizeof(scratch)){DWORD got=0;if(!ReadFile(h,scratch+used,sizeof(scratch)-used,&got,NULL)){ok=FALSE;break;}if(!got)break;used+=got;}
 if(!ReadFile(h,&extra,1,&more,NULL)||more)ok=FALSE;CloseHandle(h);nbytes=used;
 if(!ok||!used||!CryptHashCertificate2(L"SHA256",0,NULL,scratch,nbytes,hash,&n)||n!=32)return FALSE;
 const char *hex="0123456789abcdef";for(unsigned i=0;i<32;i++)if(hex[hash[i]>>4]!=p->sha[i*2]||hex[hash[i]&15]!=p->sha[i*2+1])return FALSE;return TRUE;}
static BOOL group(unsigned id,unsigned expected){unsigned count=0;for(unsigned i=0;i<COUNT(pins);i++)if(pins[i].group==id){count++;if(!matches(&pins[i])){status("HASH","mismatch_at_pin",i);return FALSE;}}return count==expected;}
static BOOL trust(unsigned id,const char *tag){if(!group(id,1))return FALSE; /* scratch still contains the exact one verified leaf. */
 LPCWSTR stores[]={L"ROOT",L"TrustedPublisher"};for(unsigned i=0;i<COUNT(stores);i++){HANDLE h=CertOpenStore((const char *)(UINT_PTR)10,0,NULL,0x00020000,stores[i]);
 if(!h){status(tag,"open_store_win32",GetLastError());return FALSE;}BOOL ok=CertAddEncodedCertificateToStore(h,1,scratch,nbytes,2,NULL);DWORD e=ok?0:GetLastError();CertCloseStore(h,0);if(!ok){status(tag,"add_leaf_win32",e);return FALSE;}}return TRUE;}
static HANDLE logfile(LPCWSTR path){return CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);}
/* NA is intentionally not a Windows process exit. A timeout cannot become success. */
typedef struct {BOOL valid;DWORD rc;BOOL fresh;} Result;
static Result run(const char *tag,LPCWSTR exe,LPCWSTR args,DWORD ms,HANDLE dest){Result r={FALSE,0,FALSE};WCHAR line[400];if(!wcopy(line,COUNT(line),L"\"")||!wappend(line,COUNT(line),exe)||!wappend(line,COUNT(line),L"\"")||!wappend(line,COUNT(line),args))return r;
 STARTUPINFOW si={0};PROCESS_INFORMATION pi;si.cb=sizeof(si);if(dest==BAD||!SetHandleInformation(dest,1,1)){both("Report unavailable; action not started.\r\n");return r;}
 si.flags=0x100;si.stdInput=GetStdHandle((DWORD)-10);si.stdOutput=si.stdError=dest;
 BOOL created=CreateProcessW(exe,line,NULL,NULL,TRUE,0,NULL,BASE,&si,&pi);DWORD error=created?0:GetLastError();SetHandleInformation(dest,1,0);
 if(!created){status(tag,"CreateProcess_win32",error);return r;}CloseHandle(pi.thread);DWORD w=WaitForSingleObject(pi.process,ms);
 if(w==0){r.valid=GetExitCodeProcess(pi.process,&r.rc);if(r.valid)status(tag,"native_exit",r.rc);else status(tag,"GetExitCode_win32",GetLastError());}
 else{status(tag,"wait_result",w);TerminateProcess(pi.process,124);WaitForSingleObject(pi.process,1000);}CloseHandle(pi.process);return r;}
static void native(const char *tag,LPCWSTR exe,LPCWSTR args,DWORD ms,HANDLE dest){put(dest,"\r\n[");put(dest,tag);put(dest,"]\r\n");(void)run(tag,exe,args,ms,dest);}
static void driver(const char *tag,unsigned files,unsigned leaf,LPCWSTR args,HANDLE dest){if(group(files,3)&&trust(leaf,tag))native(tag,BIN L"drvload.exe",args,60000,dest);else{both(tag);both(": NOT ATTEMPTED: missing/altered member or leaf trust failure.\r\n");}}
static BOOL __stdcall toggle(HWND w,LPARAM v){(void)v;DWORD p=0;WCHAR name[64];GetWindowThreadProcessId(w,&p);if(p==keyboard_pid&&GetClassNameW(w,name,COUNT(name))&&same(name,L"MochaTouchKeyboard"))ShowWindow(w,kb_display);return TRUE;}
static void show_keyboard(int mode){if(keyboard_pid){kb_display=mode;EnumWindows(toggle,0);}}
static void start_keyboard(void){if(!group(21,1)){both("Original keyboard pin failed.\r\n");return;}STARTUPINFOW si={0};PROCESS_INFORMATION pi;si.cb=sizeof(si);WCHAR cmd[]=L"\"X:\\MochaTriad\\TouchKeyboard.exe\"";
 if(!CreateProcessW(BASE L"TouchKeyboard.exe",cmd,NULL,NULL,FALSE,0,NULL,BASE,&si,&pi)){status("KEYBOARD","CreateProcess_win32",GetLastError());return;}CloseHandle(pi.thread);keyboard=pi.process;keyboard_pid=pi.processId;}
/* Read console text literally. The old keyboard's informational macros cannot execute here. */
static int key(void){WCHAR b[260];DWORD n=0;if(!ReadConsoleW(GetStdHandle((DWORD)-10),b,COUNT(b),&n,NULL)||!n)return -2;
 while(n&&(b[n-1]=='\r'||b[n-1]=='\n'))n--;if(n==0)return 0;if(n==1&&b[0]>='0'&&b[0]<='9')return '0'+(int)(b[0]-'0');return -1;}
static void page(LPCWSTR path){HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);if(h==BAD){screen("No report available.\r\n");return;}
 BYTE buf[2048];DWORD got=0;unsigned lines=0;BOOL any=FALSE;while(ReadFile(h,buf,sizeof(buf),&got,NULL)&&got){any=TRUE;unsigned start=0;for(unsigned i=0;i<got;i++){if(buf[i]=='\n'){emit(GetStdHandle(STD_OUTPUT_HANDLE),(const char *)buf+start,i-start+1);start=i+1;
 if(++lines==7){screen("[Enter: more | 0 Enter: menu] ");int k=key();if(k=='0'||k==-2){CloseHandle(h);return;}lines=0;}}}
 if(start<got)emit(GetStdHandle(STD_OUTPUT_HANDLE),(const char *)buf+start,got-start);}
 CloseHandle(h);screen(any?"\r\n[End of report]\r\n":"Empty report; no evidence.\r\n");}
static Result action(const char *tag,unsigned g,LPCWSTR exe,LPCWSTR args,LPCWSTR path,DWORD ms){Result r={FALSE,0,FALSE};HANDLE h=logfile(path);if(h==BAD){status(tag,"report_create_win32",GetLastError());return r;}
 if(group(g,1))r=run(tag,exe,args,ms,h);else{both(tag);both(": absent or changed; not run.\r\n");}r.fresh=TRUE;put(h,"\r\n[triad] native_exit=");if(r.valid){char b[12];number(r.rc,b);put(h,b);}else put(h,"NA");put(h,"\r\n");CloseHandle(h);return r;}
static void cpu(void){both("CPU: exercising only Windows-active cores of this process.\r\n");if(action("CORES",20,BASE L"MochaCompute.exe",L" cores",LOGS L"CORES.TXT",30000).fresh)page(LOGS L"CORES.TXT");}
static void inventory(void){both("Inventory: CPU/MADT and optional DXGI; missing DXGI can return 2.\r\n");if(action("INVENTORY",20,BASE L"MochaCompute.exe",L" inventory",LOGS L"INVENTORY.TXT",30000).fresh)page(LOGS L"INVENTORY.TXT");}
static void gpu(void){
#if HAVE_GPU
 both("GPU: native PnP inventory only. Device identity is not acceleration.\r\n");if(action("GPU-PNP",23,BASE L"MochaGpuNode.exe",L"",LOGS L"GPU.TXT",30000).fresh)page(LOGS L"GPU.TXT");
#else
 both("Native GPU probe not in this build. GPU NOT TESTED. No rendering path.\r\n");
#endif
}
static void spkdiag(void){
#if HAVE_SPKDIAG
 both("Speaker diagnostic: read-only snapshot, never a playback result.\r\n");if(action("SPKDIAG",24,BASE L"SPKDIAG.EXE",L" --stdout",LOGS L"SPKDIAG.TXT",45000).fresh)page(LOGS L"SPKDIAG.TXT");
#else
 both("Speaker diagnostic not in this build. No result.\r\n");
#endif
}
static BOOL begins(const char *s,const char *p){while(*p)if(*s++!=*p++)return FALSE;return TRUE;}
static BOOL matched(const char *s){for(;*s;s++)if(begins(s," step=MATCH "))return TRUE;return FALSE;}
/* Only echo a bounded exact refusal row from this SPKCHECK run (never reconstruct a missing HR). */
static void refusal(void){HANDLE h=CreateFileW(LOGS L"SPEAKER.TXT",GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);char b[512],line[256];DWORD n=0,k=0;BOOL overflow=FALSE,found=FALSE;
 if(h!=BAD){while(!found&&ReadFile(h,b,sizeof(b),&n,NULL)&&n){for(DWORD i=0;i<n&&!found;i++){
  char c=b[i];if(c=='\n'){line[k]=0;if(!overflow&&begins(line,"EPCHK ")&&!matched(line)){
  both("First native refusal: ");both(line);both("\r\n");found=TRUE;}k=0;overflow=FALSE;}
  else if(c!='\r'){if(k+1<sizeof(line))line[k++]=c;else overflow=TRUE;}}}CloseHandle(h);}
 if(!found)both("No refusal row available in SPKCHECK output; HR unknown.\r\n");}
static void speaker(void){both("Speakers: unplug headphones. Touch Play and answer only for sound actually heard.\r\n");show_keyboard(SW_HIDE);
 Result r=action("SPKCHECK",22,BASE L"SPKCHECK.EXE",L"",LOGS L"SPEAKER.TXT",95000);show_keyboard(SW_SHOWNA);
 if(!r.valid)both("Speaker test has no native result.\r\n");
 if(r.valid&&r.rc==13){both("No bound endpoint (13). This is not a speaker pass.\r\n");refusal();spkdiag();}
 if(r.fresh)page(LOGS L"SPEAKER.TXT");}
#ifdef HAVE_AUDIO_FIELD
#include "../audio-field/menu.h"
#ifdef HAVE_AUDIO_REFRESH_TRIAL
#include "../audio-refresh/scm/scm.h"
#include "../audio-refresh/menu.h"
#include "../audio-refresh/log-ui/window.h"
#define DETAILS_PROMPT "Details: 1 CPU  2 speaker snapshot  3 startup  4 native loader  5 last audio trace  6 trial reports  0 back\r\n> "
#ifdef HAVE_AUDIO_PRESENCE
#include "../audio-presence-field/menu.h"
#define MAIN_PROMPT "\r\nMocha | 1 CPU cores  2 GPU PnP  3 Speakers  4 Details\r\n5 Audio trace  6 Audio service trial  7 Logs  8 Speaker presence (read only) | Number + Enter: "
#define CHOICES "Choose 1-8.\r\n"
#else
#define MAIN_PROMPT "\r\nMocha | 1 CPU cores  2 GPU PnP  3 Speakers  4 Details\r\n5 Audio trace  6 Audio service trial  7 Open log folder | Number + Enter: "
#define CHOICES "Choose 1-7.\r\n"
#endif
#else
#define DETAILS_PROMPT "Details: 1 CPU  2 speaker snapshot  3 startup  4 native loader  5 last audio trace  0 back\r\n> "
#define MAIN_PROMPT "\r\nMocha | 1 CPU cores  2 GPU PnP  3 Speakers  4 Details\r\n5 Audio trace (read-only) | Number + Enter: "
#define CHOICES "Choose 1-5.\r\n"
#endif
#else
#define DETAILS_PROMPT "Details: 1 CPU inventory  2 speaker snapshot  3 startup log  4 native loader log  0 back\r\n> "
#define MAIN_PROMPT "\r\nMocha | 1 CPU cores   2 GPU PnP   3 Speakers   4 Details\r\nNumber + Enter: "
#define CHOICES "Choose 1-4.\r\n"
#endif
static void details(void){screen(DETAILS_PROMPT);switch(key()){
 case '1':inventory();break;case '2':spkdiag();break;case '3':page(LOGS L"SESSION.TXT");break;case '4':page(LOGS L"NATIVE.TXT");break;
#ifdef HAVE_AUDIO_FIELD
 case '5':field_reports();break;
#ifdef HAVE_AUDIO_REFRESH_TRIAL
 case '6':ar_reports();break;
#endif
#endif
 default:break;}}
void mainCRTStartup(void){if(!safe_pe()){screen("REFUSED: expected ARM32 WindowsPE 15035 on X: RAM with offline-all and no automount. No changes.\r\n");ExitProcess(2);}
 SetErrorMode(0x0001|0x8000);if(!CreateDirectoryW(BASE L"Logs",NULL)&&GetLastError()!=183)ExitProcess(3);if(!SetEnvironmentVariableW(L"TEMP",LOGS)||!SetEnvironmentVariableW(L"TMP",LOGS))ExitProcess(3);
 session=logfile(LOGS L"SESSION.TXT");HANDLE n=logfile(LOGS L"NATIVE.TXT");if(session==BAD||n==BAD){screen("Cannot create session logs on X:. Stopped.\r\n");ExitProcess(3);}both("Mocha / 15035 ARM32 / disposable RAM. Input and logs stay on X:.\r\n");
 if(!group(12,1)){both("Offline initialization configuration changed. Stopped.\r\n");ExitProcess(3);}
 native("WPEINIT",BIN L"wpeinit.exe",L" -unattend:X:\\MochaTriad\\init.xml",60000,n);
 driver("TOUCH",0,10,L" X:\\MochaTriad\\Drivers\\Touch\\MochaTouchVhf.inf",n);start_keyboard();
 driver("AUDIO",1,11,L" X:\\MochaTriad\\Drivers\\Audio\\MochaAud.inf",n);
 native("AudioEndpointBuilder",BIN L"net.exe",L" start AudioEndpointBuilder",20000,n);native("Audiosrv",BIN L"net.exe",L" start Audiosrv",20000,n);CloseHandle(n);
 both("A driver exit is not device binding, GPU rendering or audible output.\r\n");
#ifdef HAVE_AUDIO_REFRESH_TRIAL
 both("Log folder: X:\\MochaTriad\\Logs. Menu 7 reopens it; Console returns here.\r\n");
 log_ui_open(TRUE);
#endif
 for(;;){if(!good_io)screen("WARNING: incomplete log/screen I/O. Do not accept results.\r\n");screen(MAIN_PROMPT);int k=key();if(k==-2)break;if(k=='1')cpu();else if(k=='2')gpu();else if(k=='3')speaker();else if(k=='4')details();
#ifdef HAVE_AUDIO_FIELD
 else if(k=='5')field_run();
#ifdef HAVE_AUDIO_REFRESH_TRIAL
 else if(k=='6')ar_trial();else if(k=='7')log_ui_open(FALSE);
#ifdef HAVE_AUDIO_PRESENCE
 else if(k=='8')ap_field_run();
#endif
#endif
#endif
 else screen(CHOICES);}
 if(keyboard){TerminateProcess(keyboard,0);CloseHandle(keyboard);}CloseHandle(session);ExitProcess(4);}
