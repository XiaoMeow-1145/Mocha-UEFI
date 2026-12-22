#include "probe.h"
#include <shellapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <winternl.h>
NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);
static BOOL failed;
void report(const char *fmt,...) {
    char buf[1400];va_list args;va_start(args,fmt);int n=_vsnprintf(buf,sizeof(buf)-2,fmt,args);va_end(args);
    if(n<0 || (unsigned)n>=sizeof(buf)-2){failed=TRUE;return;}buf[n++]='\r';buf[n++]='\n';DWORD done;
    if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),buf,n,&done,NULL)||done!=(DWORD)n)failed=TRUE;
}
void wide(const char *key,const WCHAR *s) {char b[1024];if(WideCharToMultiByte(CP_UTF8,0,s,-1,b,sizeof(b),NULL,NULL))report("%s=%s",key,b);}
void mainCRTStartup(void) {
    int argc=0;WCHAR **argv=CommandLineToArgvW(GetCommandLineW(),&argc);int rc=64;
    RTL_OSVERSIONINFOW v={0};v.dwOSVersionInfoSize=sizeof(v);
    SYSTEM_INFO sys;GetNativeSystemInfo(&sys);
    if(!argv || argc>2 || argc<1)goto done;
    BOOL inv=argc==1 || !lstrcmpW(argv[1],L"inventory"),cpu=argc==2 && !lstrcmpW(argv[1],L"cores"),gpu=argc==2 && !lstrcmpW(argv[1],L"draw");
    if(!inv && !cpu && !gpu)goto done;
    if(RtlGetVersion(&v)!=0 || sys.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_ARM || v.dwMajorVersion!=10 || v.dwBuildNumber!=15035) {report("target=not_ARM32_Windows_10_15035");rc=3;goto done;}
    report("probe=MochaCompute/2 build=%lu arch=%u mode=%s",v.dwBuildNumber,(unsigned)sys.wProcessorArchitecture,cpu?"cores":gpu?"draw":"inventory");
    if(cpu) rc=inspect_cpu(1);else if(gpu) rc=inspect_display(1);
    else {int c=inspect_cpu(0),g=inspect_display(0);report("inventory.cpu=%d display=%d",c,g);rc=c?c:g;}
done:if(rc==64)report("usage: MochaCompute [inventory|cores|draw]");report("probe.exit=%d",rc);if(argv)LocalFree(argv);ExitProcess(failed?4:rc);
}
