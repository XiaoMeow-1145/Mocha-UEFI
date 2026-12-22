/* Optional launcher feature, never invoked at startup. Existing menu 5 remains read-only. */
#include "owner-report.h"
enum { AR_SAMPLE_DELAY_MS=8000, AR_CREATE_NEW=1 };
static const struct { const char *label; LPCWSTR owner, route; } ar_files[]={
    {"BEFORE",LOGS L"RB-OWNER.TXT",LOGS L"RB-KS.TXT"},
    {"CONTROL",LOGS L"RC-OWNER.TXT",LOGS L"RC-KS.TXT"},
    {"AFTER",LOGS L"RA-OWNER.TXT",LOGS L"RA-KS.TXT"}
};
static BOOL ar_fresh[3][2], ar_used;
static int ar_ok(Result r){return r.fresh && r.valid && r.rc==20;}
static enum ar_state ar_sample(unsigned i) {
    if(!good_io || !safe_pe()) return AR_UNKNOWN;
    both("REFRESH sampling "); both(ar_files[i].label); both(" (owner, then KS; no playback)\r\n");
    Result o=action("REFRESH_OWNER",25,BASE L"EPOWNER.EXE",L"",ar_files[i].owner,30000);
    Result k=action("REFRESH_KS",26,BASE L"KSROUTE.EXE",L"",ar_files[i].route,30000);
    ar_fresh[i][0]=o.fresh; ar_fresh[i][1]=k.fresh;
    enum ar_state s=AR_UNKNOWN;
    /* The hash-pinned KS reader exits 20 only after all 12 GETs and its final board guard. */
    if(good_io && ar_ok(k) && ar_ok(o)) s=ar_read_owner(ar_files[i].owner);
    both("REFRESH ");both(ar_files[i].label);
    both(s==AR_ABSENT?": BOARD_NOT_PRESENT; KS matched\r\n":s==AR_ACTIVE?
         ": BOARD_ACTIVE; KS matched; not a listening result\r\n":": UNCLASSIFIED; see raw reports\r\n");
    return good_io?s:AR_UNKNOWN;
}
static void ar_reports(void) {
    screen("Trial raw: 1/2 before owner/KS, 3/4 control, 5/6 after, 0 back\r\n> ");
    int n=key(); if(n<'1' || n>'6') return;
    unsigned i=(unsigned)(n-'1')/2, k=(unsigned)(n-'1')%2;
    if(ar_fresh[i][k]) page(k?ar_files[i].route:ar_files[i].owner);
    else screen("No fresh report from this trial stage.\r\n");
}
static void ar_trial(void) {
    if(ar_used){both("Trial already used in this boot. Details 6 shows reports.\r\n");return;}
    if(!safe_pe() || !good_io){screen("Trial refused: RAM or log guard.\r\n");return;}
    screen("Audio service trial (X: only, once per boot). 1 + Enter authorizes stopping then starting\r\n"
           "Audiosrv and AudioEndpointBuilder only if the original fault persists. Other input cancels.\r\n> ");
    if(key()!='1'){both("Trial cancelled. No service changes.\r\n");return;}
    if(!safe_pe() || !good_io || !group(1,3)){both("Trial refused: environment or audio package changed.\r\n");return;}
    HANDLE lock=CreateFileW(LOGS L"REFRESH.ONCE",GENERIC_WRITE,0,NULL,AR_CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    if(lock==BAD){status("REFRESH","not_started_lock_error",GetLastError());return;}
    ar_used=TRUE;CloseHandle(lock);
    enum ar_state before=ar_sample(0);
    if(before!=AR_ABSENT){
        both(before==AR_ACTIVE?"No service changes: board endpoint already ACTIVE.\r\n":
                               "No service changes: baseline incomplete or different; see raw reports.\r\n");return;
    }
    both("CONTROL: leaving services alone for 8 s.\r\n");Sleep(AR_SAMPLE_DELAY_MS);
    if(ar_sample(1)!=AR_ABSENT || !good_io || !safe_pe()){
        both("No service changes: control changed or was inconclusive.\r\n");return;
    }
    int cycled=refresh_audio_services();
    both(cycled?"REFRESH cycle=complete\r\n":"REFRESH cycle=not_complete; see service log in Details 3\r\n");
    if(!safe_pe() || !good_io){screen("No valid after observation.\r\n");return;}
    both("AFTER: waiting 8 s before a fresh sample.\r\n");Sleep(AR_SAMPLE_DELAY_MS);
    enum ar_state after=ar_sample(2);
    if(!cycled || after==AR_UNKNOWN) both("REFRESH RESULT=INCONCLUSIVE. No playback tested.\r\n");
    else if(after==AR_ACTIVE) both("REFRESH RESULT=ACTIVE_AFTER_CYCLE. Unplug headphones; use menu 3 for a separate listening test.\r\n");
    else both("REFRESH RESULT=STILL_NOT_PRESENT. No playback tested; no second cycle.\r\n");
}
