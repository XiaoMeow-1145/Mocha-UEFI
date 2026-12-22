/* Decode only the singleton board states needed by this trial, never a friendly name. */
enum ar_state { AR_UNKNOWN, AR_ABSENT, AR_ACTIVE };
struct ar_rows { unsigned seen; enum ar_state endpoint, totals; };
enum { AR_EP=1, AR_MEDIA=2, AR_TOTAL=4, AR_OWNER=8, AR_GUARD=16, AR_NATIVE=32, AR_END=64 };
static int ar_equal(const char *a,const char *b) { while(*a && *a==*b){a++;b++;} return *a==*b; }
static int ar_row(struct ar_rows *s,const char *p) {
    unsigned bit=0;
    if(s->seen & AR_END) return 0;
    if(begins(p,"EP index=")) {
        bit=AR_EP;
        if(begins(p,"EP index=0 state=not-present owner=board basis=")) s->endpoint=AR_ABSENT;
        else if(begins(p,"EP index=0 state=active owner=board basis=")) s->endpoint=AR_ACTIVE;
        else return 0;
        while(*p && !begins(p,"basis=")) p++;
        if(!ar_equal(p,"basis=TOPOLOGY") && !ar_equal(p,"basis=BOTH")) return 0;
    } else if(begins(p,"  topology.verified_media=")) {
        if(!ar_equal(p,"  topology.verified_media=ACPI\\MOCH0002\\0")) return 0;
        bit=AR_MEDIA;
    } else if(begins(p,"system_render ")) {
        bit=AR_TOTAL;
        if(ar_equal(p,"system_render total=1 active=0 disabled=0 not-present=1 unplugged=0 unknown-state=0")) s->totals=AR_ABSENT;
        else if(ar_equal(p,"system_render total=1 active=1 disabled=0 not-present=0 unplugged=0 unknown-state=0")) s->totals=AR_ACTIVE;
        else return 0;
    } else if(begins(p,"render_owner ")) {
        if(!ar_equal(p,"render_owner board=1 foreign=0 unknown=0")) return 0;
        bit=AR_OWNER;
    } else if(begins(p,"board_guard_rc=")) {
        if(!ar_equal(p,"board_guard_rc=0")) return 0;
        bit=AR_GUARD;
    } else if(begins(p,"EPOWNER status=")) {
        if(!ar_equal(p,"EPOWNER status=SNAPSHOT_ONLY rc=20") || s->seen!=31) return 0;
        bit=AR_NATIVE;
    } else if(begins(p,"[triad]")) {
        if(!ar_equal(p,"[triad] native_exit=20") || s->seen!=63) return 0;
        bit=AR_END;
    } else if((s->seen & AR_NATIVE) && *p) return 0;
    /* The pinned reader emits guard, EP, verified media, totals, owner and its trailer in order. */
    if(bit==AR_GUARD ? s->seen!=0 : bit==AR_EP ? s->seen!=AR_GUARD :
       bit==AR_MEDIA ? s->seen!=(AR_GUARD|AR_EP) :
       bit==AR_TOTAL ? s->seen!=(AR_GUARD|AR_EP|AR_MEDIA) :
       bit==AR_OWNER ? s->seen!=(AR_GUARD|AR_EP|AR_MEDIA|AR_TOTAL) : 0) return 0;
    s->seen |= bit;
    return 1;
}
static enum ar_state ar_read_owner(LPCWSTR path) {
    HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(h==BAD) return AR_UNKNOWN;
    struct ar_rows s={0}; char buf[256],row[512]; unsigned used=0,total=0; BOOL cr=FALSE;
    enum ar_state result=AR_UNKNOWN;
    for(;;) {
        DWORD n=0;
        if(!ReadFile(h,buf,sizeof(buf),&n,NULL) || n>sizeof(buf) || total+n>16384) break;
        total+=n;
        if(!n) {
            if(!used && !cr && s.seen==127 && s.endpoint==s.totals) result=s.endpoint;
            break;
        }
        for(DWORD i=0;i<n;i++) {
            unsigned char c=(unsigned char)buf[i];
            if(cr) {
                if(c!='\n') goto done;
                row[used]=0; if(!ar_row(&s,row)) goto done;
                used=0; cr=FALSE;
            } else if(c=='\r') cr=TRUE;
            else if(c<32 || c>126 || used+1>=sizeof(row)) goto done;
            else row[used++]=(char)c;
        }
    }
done:
    CloseHandle(h);return result;
}
