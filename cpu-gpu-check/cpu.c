#include "probe.h"
#include <stddef.h>
static void firmware(void) {
    const DWORD provider=0x41435049u, table=0x43495041u;
    UINT n=GetSystemFirmwareTable(provider,table,NULL,0);
    if(n<44 || n>1048576) {report("madt.unavailable=%lu size=%u",GetLastError(),n);return;}
    BYTE *p=HeapAlloc(GetProcessHeap(),0,n); if(!p) {report("madt.error=allocation");return;}
    struct madt m;
    if(GetSystemFirmwareTable(provider,table,p,n)==n && madt_parse(p,n,&m)) {
        report("madt.gicc_count=%u enabled=%u",m.count,m.enabled);
        for(unsigned i=0;i<m.count;i++) report("madt.gicc[%u].uid=%lu flags=0x%08lx park_version=%lu mailbox=0x%08lx%08lx", i,(DWORD)m.cpu[i].uid,(DWORD)m.cpu[i].flags,(DWORD)m.cpu[i].parking,(DWORD)m.cpu[i].addr_hi,(DWORD)m.cpu[i].addr_lo);
    } else report("madt.error=unreadable_or_malformed");
    HeapFree(GetProcessHeap(),0,p);
}
static int cores(void) {
    DWORD n=0;
    if(GetLogicalProcessorInformationEx(RelationProcessorCore,NULL,&n) || GetLastError()!=ERROR_INSUFFICIENT_BUFFER || !n || n>1048576) {report("cpu.core_query_error=%lu",GetLastError());return 0;}
    DWORD capacity=n; BYTE *p=HeapAlloc(GetProcessHeap(),0,n);if(!p) return 0;
    unsigned count=0,logical=0;int ok=0;
    if(!GetLogicalProcessorInformationEx(RelationProcessorCore,(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)p,&n) || n>capacity) goto end;
    for(DWORD off=0;off<n;) {
        const size_t head=offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,Processor.GroupMask);
        if(n-off<head) goto end;
        const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *r=(void*)(p+off);
        if(r->Size<head || r->Size>n-off || (r->Size&3) || r->Relationship!=RelationProcessorCore || !r->Processor.GroupCount || r->Processor.GroupCount>(r->Size-head)/sizeof(GROUP_AFFINITY)) goto end;
        for(WORD k=0;k<r->Processor.GroupCount;k++) {
            const GROUP_AFFINITY *g=&r->Processor.GroupMask[k]; DWORD_PTR v=g->Mask; if(!v) goto end;
            report("cpu.core[%u].group=%u mask=0x%08lx",count,(unsigned)g->Group,(DWORD)v);
            while(v){v&=v-1;logical++;}
        }
        count++;off+=r->Size;
    }
    report("cpu.windows_core_records=%u logical_in_records=%u",count,logical);ok=count!=0;
end: HeapFree(GetProcessHeap(),0,p);return ok;
}
static int exercise_cores(DWORD_PTR allowed,DWORD_PTR system,WORD groups,DWORD active) {
    if(groups!=1 || !allowed || !system || (allowed&system)!=allowed) {report("cpu.schedule=not_suitable");return 2;}
    const HANDLE self=GetCurrentThread();unsigned tested=0;
    for(unsigned i=0;i<32;i++) {
        DWORD_PTR b=(DWORD_PTR)1u<<i;if(!(b&allowed)) continue;
        DWORD_PTR previous=SetThreadAffinityMask(self,b);
        if(!previous){report("cpu.pin_error[%u]=%lu",i,GetLastError());return 4;}
        PROCESSOR_NUMBER before={0},after={0}; GetCurrentProcessorNumberEx(&before);
        volatile DWORD x=1;for(unsigned j=0;j<64;j++) x=x*1664525u+1013904223u;
        GetCurrentProcessorNumberEx(&after);DWORD got=x;
        if(!SetThreadAffinityMask(self,previous)){report("cpu.restore_error=%lu",GetLastError());return 4;}
        int ok=before.Group==0 && after.Group==0 && before.Number==i && after.Number==i && got==0x9c693a41u;
        report("cpu.schedule.request=%u before=%u:%u after=%u:%u checksum=0x%08lx ok=%d",i,(unsigned)before.Group,(unsigned)before.Number,(unsigned)after.Group,(unsigned)after.Number,got,ok);
        if(!ok) return 4;
        tested++;
    }
    report("cpu.scheduled_logical=%u all_windows_active=%s",tested,tested==active && allowed==system?"yes":"no");return tested==active && allowed==system?0:2;
}
int inspect_cpu(int exercise) {
    SYSTEM_INFO info;GetNativeSystemInfo(&info);
    WORD groups=GetActiveProcessorGroupCount(); DWORD active=GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    DWORD_PTR processMask=0,systemMask=0;
    report("cpu.arch=%u active_logical=%lu groups=%u native_count=%lu",(unsigned)info.wProcessorArchitecture,active,(unsigned)groups,info.dwNumberOfProcessors);
    if (!exercise) {
        WCHAR name[128];
        DWORD bytes = sizeof(name);
        LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
            L"ProcessorNameString", RRF_RT_REG_SZ, NULL, name, &bytes);
        if (status == ERROR_SUCCESS) {
            for (WCHAR *c = name; *c; ++c) {
                if (*c < 32 || *c == 127) *c = L' ';
            }
            wide("cpu.windows_name", name);
        } else {
            report("cpu.windows_name_status=%ld", (long)status);
        }
        report("cpu.native_level=%u native_revision=0x%04x",
               (unsigned)info.wProcessorLevel, (unsigned)info.wProcessorRevision);
    }
    BOOL masks=GetProcessAffinityMask(GetCurrentProcess(),&processMask,&systemMask);
    if(masks)report("cpu.process_mask=0x%08lx system_mask=0x%08lx",(DWORD)processMask,(DWORD)systemMask);
    int ok=cores();firmware();
    if(!ok || !groups || !active) return 4;
    if(exercise) return masks?exercise_cores(processMask,systemMask,groups,active):4;
    return 0;
}
