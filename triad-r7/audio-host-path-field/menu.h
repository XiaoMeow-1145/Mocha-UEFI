/* Menu 9 only. No inherited boot action or service command. */
static BOOL hp_used;

static const char *hp_status(DWORD rc) {
    switch (rc) {
    case 20: return "AUPATH FORMAT_PAIR_SAMPLED rc=20\r\n";
    case 21: return "AUPATH INCOMPLETE rc=21\r\n";
    case 22: return "AUPATH REFUSED rc=22\r\n";
    case 23: return "AUPATH TIMEOUT rc=23\r\n";
    default: return NULL;
    }
}

/* Check the native bytes before adding the separate launcher footer. A process
 * exit, partial/foreign output, or an old file alone is never a report. */
static BOOL hp_transcript(const BYTE *data, DWORD n, DWORD rc) {
    const char *tail=hp_status(rc);
    if (!tail) return FALSE;
    DWORD count=length(tail);
    if (n<=count+2) return FALSE;
    DWORD at=n-count;
    if (data[at-2]!='\r' || data[at-1]!='\n') return FALSE;
    for (DWORD i=0;i<count;++i) if (data[at+i]!=(BYTE)tail[i]) return FALSE;
    unsigned short_rows=0, full_rows=0, path_rows=0;
    for (DWORD i=0;i<at;++i) {
        if (!data[i]) return FALSE;
        if (i && data[i-1]!='\n') continue;
        const char *row=(const char *)data+i;
        if (begins(row,"AUPATH ") || begins(row,"[triad]")) return FALSE;
        if (begins(row,"  PCM-capability-64 HR=0x00000000 supported=TRUE\r\n") ||
            begins(row,"  PCM-capability-64 HR=0x00000000 supported=FALSE\r\n")) ++short_rows;
        if (begins(row,"  PCM-stereo-48000-104 HR=0x00000000 supported=TRUE\r\n") ||
            begins(row,"  PCM-stereo-48000-104 HR=0x00000000 supported=FALSE\r\n")) ++full_rows;
        if (begins(row,"  path_result=FORMAT_PAIR_SAMPLED\r\n")) ++path_rows;
    }
    return rc!=20 || (short_rows==1 && full_rows==1 && path_rows==1);
}

static BOOL hp_info(HANDLE h, LuFileInfo *i) {
    return GetFileInformationByHandle(h,i) && !(i->attributes & (FILE_ATTRIBUTE_DIRECTORY|LU_REPARSE)) &&
           i->links==1 && !i->sizeHigh;
}

static BOOL hp_capture(void) {
    LuDirs dirs;
    if (!lu_dirs(&dirs)) return FALSE;
    /* CREATE_NEW + no share-write/delete. Never truncate or follow an earlier
     * file; keep this handle and both non-inheritable parent directory pins
     * until process exit on commit, so the viewer cannot reopen a substitute. */
    HANDLE h=CreateFileW(LOGS L"AUPATH.TXT",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,NULL,
                         1 /* CREATE_NEW */,LU_OPEN_REPARSE|FILE_ATTRIBUTE_NORMAL,NULL);
    LuFileInfo i;
    if (h==BAD) { status("AUPATH","new_report_win32",GetLastError()); goto fail; }
    if (!hp_info(h,&i) || i.sizeLow || !group(28,1) || !good_io) goto fail;
    Result r=run("AUPATH",BASE L"AUPATH.EXE",L"",30000,h);
    if (!SetHandleInformation(h,1,0) || !good_io || !r.valid || !hp_status(r.rc) || !hp_info(h,&i) ||
        !i.sizeLow || i.sizeLow>384u*1024u+128u || i.sizeLow>=sizeof(scratch) || SetFilePointer(h,0,NULL,0)!=0) goto fail;
    DWORD got;
    if (!lu_read_at(h,scratch,i.sizeLow,&got) || got!=i.sizeLow) goto fail;
    scratch[got]=0;
    if (!hp_transcript(scratch,got,r.rc)) goto fail;
    char rc[12]; number(r.rc,rc);
    put(h,"\r\n[triad] native_exit="); put(h,rc); put(h,"\r\n");
    if (!good_io) goto fail;
    __atomic_store_n(&hp_committed,1,__ATOMIC_RELEASE);
    return TRUE;
fail:
    if (h!=BAD) CloseHandle(h);
    lu_done(&dirs);
    return FALSE;
}

static void hp_field_run(void) {
    if (!safe_pe() || !good_io) { screen("Host path refused: RAM or log guard.\r\n"); return; }
    if (!hp_used) { hp_used=TRUE; (void)hp_capture(); }
    if (__atomic_load_n(&hp_committed,__ATOMIC_ACQUIRE) && good_io) {
        screen("Host path: 20=format pair sampled, 21=incomplete, 22=refused, 23=timeout. None is a playback result.\r\n");
        if (good_io) log_ui_open(HP_OPEN_REPORT);
    } else screen("No verified host-path report for this attempt. Do not use an earlier log.\r\n");
}
