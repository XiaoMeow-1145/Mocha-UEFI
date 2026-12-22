/* Included only by the field candidate, after the guarded launcher helpers. */
#define FIELD_OWNER_LOG LOGS L"EPOWNER.TXT"
#define FIELD_ROUTE_LOG LOGS L"KSROUTE.TXT"

static Result field_owner, field_route;
static BOOL field_attempted;

static const char *field_meaning(Result r, int route) {
    if (!r.fresh || !r.valid) return "no native result";
    switch (r.rc) {
    case 20: return route ? "20: KS declarations matched" : "20: ownership inventory complete";
    case 21: return "21: incomplete";
    case 22: return "22: guard refused";
    case 23: return "23: timed out";
    case 24: if (route) return "24: a KS declaration differs"; break;
    }
    return "unexpected exit; see raw report";
}

/* Copy selected complete native rows verbatim. Omitted, malformed and long
   rows never become inferred results. Full unfiltered output stays on X:. */
static void field_rows(Result r, int route, LPCWSTR path) {
    if (!r.fresh || !r.valid || (r.rc!=20 && r.rc!=21 && !(route && r.rc==24))) return;
    HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if (h==BAD) return;
    char buf[512], row[192]; DWORD n; unsigned k=0, seen=0, scanned=0; BOOL bad=FALSE, cr=FALSE;
    const char *const prefixes[]={"EP index=0 state=","Wave1.physical GET ","Topology0.physical GET ",
                                 "Topology1.no_external_peer_reported GET "};
    while (scanned<65536 && ReadFile(h,buf,sizeof(buf),&n,NULL) && n) {
        scanned+=n;
        for (DWORD i=0;i<n;i++) {
            unsigned char c=(unsigned char)buf[i];
            if (c=='\n') {
                row[k]=0;
                for (unsigned j=route?1:0;j<(route?4u:1u);j++) {
                    if (!bad && !(seen&(1u<<j)) && begins(row,prefixes[j])) {
                        screen(row); screen("\r\n"); seen|=1u<<j;
                    }
                }
                k=0; bad=cr=FALSE;
            } else if (c=='\r' && !cr) cr=TRUE;
            else if (cr || c<32 || c>126 || k+1>=sizeof(row)) bad=TRUE;
            else row[k++]=(char)c;
        }
    }
    CloseHandle(h);
}

static void field_reports(void) {
    if (!field_attempted) {screen("No audio trace from this session.\r\n");return;}
    screen("Endpoint owner: "); screen(field_meaning(field_owner,0)); screen("\r\n");
    field_rows(field_owner,0,FIELD_OWNER_LOG);
    screen("KS path: "); screen(field_meaning(field_route,1)); screen("\r\n");
    field_rows(field_route,1,FIELD_ROUTE_LOG);
    for (;;) {
        screen("Raw reports: 1 all endpoints  2 all KS queries  0 back\r\n> ");
        int k=key();
        if (k=='0'||k==-2) return;
        if (k=='1' && field_owner.fresh) page(FIELD_OWNER_LOG);
        else if (k=='2' && field_route.fresh) page(FIELD_ROUTE_LOG);
        else if (k=='1'||k=='2') screen("No fresh report for this attempt.\r\n");
    }
}

static void field_run(void) {
    field_owner=(Result){FALSE,0,FALSE}; field_route=field_owner; field_attempted=FALSE;
    if (!safe_pe()) {both("Audio trace refused: RAM PE guard changed.\r\n");return;}
    both("Audio trace: two separate snapshots; no playback.\r\n");
    field_owner=action("EPOWNER",25,BASE L"EPOWNER.EXE",L"",FIELD_OWNER_LOG,30000);
    field_route=action("KSROUTE",26,BASE L"KSROUTE.EXE",L"",FIELD_ROUTE_LOG,30000);
    field_attempted=TRUE;
    field_reports();
}
