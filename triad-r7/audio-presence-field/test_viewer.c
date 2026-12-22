/* Reuse the existing mock GUI and file backend. Never start a Windows process. */
#define HAVE_AUDIO_PRESENCE 1
#define main legacy_viewer_fixtures
#include "../audio-refresh/log-ui/test_window.c"
#undef main
int main(void) {
    assert(legacy_viewer_fixtures()==0);
    start_files(); f[nf]=(File){L"AUPRES.TXT",0,0,extra,FALSE}; contents(&f[nf],"raw measured\n",13); ++nf;
    log_ui_open(AP_OPEN_REPORT); assert(signaled && starts==1); lu_present(FALSE);
    assert(lu_reading && lu_eq(lu_file,L"AUPRES.TXT") && lu_eq(displayed,L"raw measured\r\n") && focus==top());
    flags[0]=LU_REPARSE; lu_present(FALSE); assert(!*displayed && lu_eq(as(lu_header)->label,L"AUPRES.TXT  |  Cannot read file")); flags[0]=0;
    log_ui_open(FALSE); lu_present(FALSE); assert(!lu_reading && lu_visible && starts==1); closed_all();
    puts("PASS named presence report: manual foreground open, guarded file read and normal folder reopen");
}
