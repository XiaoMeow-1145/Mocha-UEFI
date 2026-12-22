/* Host-only fakes for the new one-shot launcher and board-owned row filter. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "../endpoint-owner/owner.h"
typedef int BOOL;
typedef struct { BOOL valid; unsigned rc; BOOL fresh; } Result;
#define TRUE 1
#define FALSE 0
#define BASE L"X:\\MochaTriad\\"
#define LOGS BASE L"Logs\\"
#define AP_OPEN_REPORT 2
static int good_io=1, permit=1, runs, opens, refuses, no_native;
static Result next={1,20,1};
static int safe_pe(void) { return permit; }
static void screen(const char *msg) { assert(*msg); ++refuses; }
static void both(const char *msg) { assert(strstr(msg,"no native result")); ++no_native; }
static Result action(const char *tag, unsigned group, const wchar_t *exe, const wchar_t *args,
                     const wchar_t *log, unsigned ms) {
    assert(!strcmp(tag,"AUPRES") && group==27 && !wcscmp(exe,BASE L"AUPRES.EXE") && !*args &&
           !wcscmp(log,LOGS L"AUPRES.TXT") && ms==30000); ++runs; return next;
}
static void log_ui_open(int mode) { assert(mode==AP_OPEN_REPORT); ++opens; }
#include "menu.h"

typedef struct { int i; } IMMDevice;
static IMMDevice original;
static int samples, skips;
static void note(const char *s) { assert(strstr(s,"SKIPPED")); ++skips; }
static void ap_report_presence(IMMDevice *ep) { assert(ep==&original); ++samples; }
#include "row.h"

int main(void) {
    permit=0; ap_field_run(); assert(!runs && !ap_used && refuses==1);
    permit=1; good_io=0; ap_field_run(); assert(!runs && !ap_used && refuses==2);
    good_io=1; ap_field_run(); ap_field_run(); assert(runs==1 && opens==2 && ap_used && ap_fresh);
    good_io=0; ap_field_run(); assert(opens==2 && refuses==3);
    good_io=1; ap_used=ap_fresh=0; next=(Result){0,0,0}; ap_field_run(); ap_field_run();
    assert(runs==2 && opens==2 && no_native==1 && refuses==5);
    ap_used=ap_fresh=0; next=(Result){0,0,1}; ap_field_run(); ap_field_run();
    assert(runs==3 && opens==4 && no_native==2); /* new NA report, not a stale previous file */
    struct eo_row row={0}; row.state=EO_NOTPRESENT; row.owner=EO_BOARD;
    ap_measure_row(&row,NULL); assert(!samples && !ap_sampled);
    row.owner=EO_FOREIGN; ap_measure_row(&row,&original);
    row.owner=EO_UNKNOWN_OWNER; ap_measure_row(&row,&original);
    row.owner=EO_BOARD; row.topology.status=EO_STOP("no topology"); ap_measure_row(&row,&original);
    row.topology.status=EO_OK;
    for (unsigned s=0;s<EO_STATES;++s) if (s!=EO_NOTPRESENT) {row.state=s; ap_measure_row(&row,&original);}
    row.state=EO_NOTPRESENT; row.state_read=EO_STOP("failed"); ap_measure_row(&row,&original);
    assert(!samples && !ap_sampled && skips==9);
    row.state_read=EO_OK; ap_measure_row(&row,&original); assert(samples==1 && ap_sampled);
    puts("PASS presence gate: only board+topology+NOTPRESENT; one guarded launch and fresh-log-only reopen");
}
