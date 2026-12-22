/* Production viewer + original Win32 fakes. Test distinct, last-request-wins routes. */
#define HAVE_AUDIO_PRESENCE 1
#define HAVE_AUDIO_HOST_PATH 1
#define main legacy_viewer_fixtures
#include "test_window.c"
#undef main
int main(void) {
    assert(legacy_viewer_fixtures()==0);
    BYTE presence[40],host[40];
    start_files(); f[nf]=(File){L"AUPRES.TXT",0,0,presence,FALSE}; contents(&f[nf],"menu 8 only\n",12); ++nf;
    f[nf]=(File){L"AUPATH.TXT",0,0,host,TRUE}; contents(&f[nf],"menu 9 only\n",12); ++nf;
    LuPage page; LuSnapshot snap;
    assert(!lu_name_ok(L"AuPaTh.TxT") && !lu_snapshot(L"AUPATH.TXT",&snap));
    assert(lu_scan(0,LU_ROWS,&page) && page.count==3); /* no stale output, including folder */
    log_ui_open(HP_OPEN_REPORT);lu_present(FALSE);assert(!lu_reading); /* private route also refuses */
    log_ui_open(AP_OPEN_REPORT);lu_present(FALSE);assert(lu_reading && lu_eq(lu_file,L"AUPRES.TXT") && lu_eq(displayed,L"menu 8 only\r\n"));
    __atomic_store_n(&hp_committed,1,__ATOMIC_RELEASE);
    log_ui_open(AP_OPEN_REPORT);log_ui_open(HP_OPEN_REPORT);lu_present(FALSE);
    assert(lu_reading && lu_eq(lu_file,L"AUPATH.TXT") && lu_eq(displayed,L"menu 9 only\r\n") && focus==top());
    log_ui_open(HP_OPEN_REPORT);log_ui_open(AP_OPEN_REPORT);lu_present(FALSE);assert(lu_reading && lu_eq(lu_file,L"AUPRES.TXT"));
    log_ui_open(HP_OPEN_REPORT);log_ui_open(FALSE);lu_present(FALSE);assert(!lu_reading && lu_page.count==4);
    log_ui_open(HP_OPEN_REPORT);flags[1]=LU_REPARSE;lu_present(FALSE);assert(!*displayed && lu_eq(as(lu_header)->label,L"AUPATH.TXT  |  Cannot read file"));flags[1]=0;
    log_ui_open(TRUE);lu_present(TRUE);assert(!lu_reading && starts==1);closed_all();
    puts("PASS viewer: distinct 7/8/9/startup, coalesced requests, unpublished file hidden from folder and open, read-only shared writer and reparse refusal");return 0;
}
