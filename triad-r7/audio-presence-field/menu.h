/* One read-only launch per boot. Reopen the same RAM report on subsequent requests. */
static BOOL ap_used, ap_fresh;
static void ap_field_run(void) {
    if (!safe_pe() || !good_io) { screen("Presence refused: RAM or log guard.\r\n"); return; }
    if (!ap_used) {
        ap_used = TRUE;
        Result r = action("AUPRES",27,BASE L"AUPRES.EXE",L"",LOGS L"AUPRES.TXT",30000);
        ap_fresh = r.fresh;
        if (!r.valid || !r.fresh) both("Presence: no native result for this attempt.\r\n");
    }
    if (ap_fresh && good_io) log_ui_open(AP_OPEN_REPORT);
    else screen("No complete log I/O for this attempt; do not use an earlier report.\r\n");
}
