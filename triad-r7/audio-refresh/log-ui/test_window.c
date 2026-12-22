/* No Windows DLL, device, shell, or service exists in this replay. The only
 * functions supplied to the actual production headers are the Win32 fakes here. */
#include <assert.h>
#include <iconv.h>
#include <stdio.h>
#include <string.h>
#include "host_sdk.h"
#define COUNT(x) (sizeof(x)/sizeof((x)[0]))
#define BAD INVALID_HANDLE_VALUE
#define BASE L"X:\\MochaTriad\\"
#define LOGS BASE L"Logs\\"
static BOOL permit=TRUE, refused;
static BOOL safe_pe(void) { return permit; }
static void both(const char *s) { assert(strstr(s,"refused")); refused=TRUE; }
static void status(const char *a,const char *b,DWORD e) { (void)a;(void)b;(void)e; assert(0); }
DWORD WaitForSingleObject(HANDLE,DWORD);
#include "window.h"

BOOL wcopy(LPWSTR d,UINT cap,LPCWSTR src) {
    assert(cap); d[0]=0; return wappend(d,cap,src);
}
BOOL wappend(LPWSTR d,UINT cap,LPCWSTR src) {
    UINT n=lu_len(d); assert(n<cap);
    while (*src && n+1<cap) d[n++]=*src++;
    d[n]=0; return !*src;
}
#define FH(n) ((HANDLE)(UINT_PTR)(n))
#define FILENUM(h) ((int)(UINT_PTR)(h)-100)
typedef struct { LPCWSTR name; DWORD attrs, length; BYTE *data; BOOL writer; } File;
static BYTE session[2*LU_BYTES], native[16], extra[16];
static File f[18]; static UINT nf, fidx, seen, opens, chunk=512, writesSeen;
static DWORD pos, lasterr, dirs[2], flags[2], high, enumError;
static BOOL fileOpen, enumOpen, readFail, lengthFault;
static ULONG starts, events, enters, callsWait;
static BOOL signaled;
static HANDLE guiThread=FH(1), guiEvent=FH(2);
static void start_files(void) {
    nf=0; f[nf++]=(File){L"SESSION.TXT",0,0,session,TRUE};
    f[nf++]=(File){L"NATIVE.TXT",0,0,native,FALSE};
    f[nf++]=(File){L"LOCK.ONCE",0,0,NULL,FALSE};
    f[nf++]=(File){L"SUB.TXT",FILE_ATTRIBUTE_DIRECTORY,0,NULL,FALSE};
    f[nf++]=(File){L"JUMP.TXT",LU_REPARSE,0,NULL,FALSE};
    f[nf++]=(File){L"..\\ESCAPE.TXT",0,0,NULL,FALSE};
}
static void contents(File *entry,const void *data,UINT len) {
    memcpy(entry->data,data,len); entry->length=len;
}
HANDLE CreateFileW(LPCWSTR p,DWORD a,DWORD share,LPVOID sec,DWORD how,DWORD fl,HANDLE templ) {
    assert(!sec && !templ && how==OPEN_EXISTING);
    assert(share==(FILE_SHARE_READ|FILE_SHARE_WRITE));
    if (lu_eq(p,L"X:\\MochaTriad") || lu_eq(p,LU_FOLDER)) {
        UINT i=lu_eq(p,LU_FOLDER)?1u:0u;
        assert(a==0x80 && fl==(LU_OPEN_REPARSE|LU_BACKUP_SEMANTICS));
        assert(!dirs[i] && (!i || dirs[0])); ++dirs[i]; return FH(10+i);
    }
    assert(a==GENERIC_READ && fl==LU_OPEN_REPARSE && dirs[0] && dirs[1] && !fileOpen);
    LPCWSTR prefix=L"\\\\?\\" LOGS; UINT k=0;
    while (prefix[k]) { assert(p[k]==prefix[k]); ++k; }
    for (UINT i=0;i<nf;++i) if (lu_eq(p+k,f[i].name)) {
        /* Existing writer: GENERIC_WRITE, FILE_SHARE_READ (triad.c logfile()).
         * Verify compatibility both ways, including its old desired access. */
        if (f[i].writer) { assert(a==GENERIC_READ && (share&FILE_SHARE_WRITE)); ++writesSeen; }
        ++opens; pos=0; fileOpen=TRUE; return FH(100+i);
    }
    return BAD;
}
BOOL CloseHandle(HANDLE h) {
    if (h==FH(10) || h==FH(11)) { UINT i=h==FH(11); assert(dirs[i]); --dirs[i]; }
    else if (h!=guiThread && h!=guiEvent) { assert(FILENUM(h)>=0 && fileOpen); fileOpen=FALSE; }
    return TRUE;
}
BOOL GetFileInformationByHandle(HANDLE h,LuFileInfo *i) {
    memset(i,0,sizeof(*i));
    if (h==FH(10) || h==FH(11)) i->attributes=FILE_ATTRIBUTE_DIRECTORY|flags[h==FH(11)];
    else { File *item=&f[FILENUM(h)]; i->attributes=item->attrs; i->sizeLow=item->length; i->sizeHigh=high; }
    return TRUE;
}
DWORD SetFilePointer(HANDLE h,LONG off,LONG *hi,DWORD from) {
    assert(fileOpen && FILENUM(h)>=0 && !hi && !from && off>=0); pos=(DWORD)off; return pos;
}
BOOL ReadFile(HANDLE h,LPVOID buf,DWORD len,DWORD *got,LPVOID ov) {
    assert(fileOpen && !ov && len && FILENUM(h)>=0); File *item=&f[FILENUM(h)];
    if (readFail) return FALSE;
    DWORD n=pos<item->length?item->length-pos:0;
    if (n>len) n=len;
    if (n>chunk) n=chunk;
    if (n) memcpy(buf,item->data+pos,n);
    pos+=n; *got=lengthFault?len+1:n; return TRUE;
}
static void found(WIN32_FIND_DATAW *out) {
    out->attributes=f[fidx].attrs; assert(wcopy(out->name,COUNT(out->name),f[fidx].name));
}
HANDLE FindFirstFileW(LPCWSTR pattern,WIN32_FIND_DATAW *out) {
    assert(dirs[0] && dirs[1] && !enumOpen && lu_eq(pattern,LOGS L"*.TXT"));
    ++seen; if (!nf) { lasterr=2; return BAD; }
    enumOpen=TRUE; fidx=0; found(out); return FH(21);
}
BOOL FindNextFileW(HANDLE h,WIN32_FIND_DATAW *out) {
    assert(h==FH(21) && enumOpen);
    if (++fidx==nf) { lasterr=enumError?enumError:18; return FALSE; }
    found(out); return TRUE;
}
BOOL FindClose(HANDLE h) { assert(h==FH(21) && enumOpen); enumOpen=FALSE; return TRUE; }
DWORD GetLastError(void) { return lasterr; }
UINT GetConsoleOutputCP(void) { return 437; }
INT MultiByteToWideChar(UINT cp,DWORD opts,LPCSTR src,INT len,LPWSTR dst,INT cap) {
    assert(cp==437 || cp==65001); assert(opts==0 || opts==8); assert(len>=0 && cap>0);
    iconv_t c=iconv_open("UTF-16LE",cp==65001?"UTF-8":"CP437"); assert(c!=(iconv_t)-1);
    char *in=(char *)src,*out=(char *)dst; size_t n=(size_t)len,m=sizeof(WCHAR)*(size_t)cap;
    size_t ret=iconv(c,&in,&n,&out,&m); iconv_close(c);
    return ret==(size_t)-1?0:cap-(INT)(m/2);
}

typedef struct { RECT b; BOOL visible; WCHAR label[520]; } FakeWin;
static FakeWin windows[20]; static UINT wc, foregrounds, timer, updates;
static HWND focus, capture;
static DWORD selectedA,selectedB;
static INT topLine,scrollCmd;
static WCHAR displayed[2*LU_BYTES+1];
static WNDPROC proc;
static BOOL guiRun, iconic, queueQuit;
static DWORD (__stdcall *worker)(LPVOID);
static HWND top(void) { return &windows[0]; }
static HWND console(void) { return &windows[19]; }
static FakeWin *as(HWND w) { assert(w && (FakeWin *)w>=windows && (FakeWin *)w<windows+20); return w; }
HANDLE CreateEventW(LPVOID a,BOOL manual,BOOL initial,LPCWSTR name) {
    assert(!a && !manual && !initial && !name); ++events; return guiEvent;
}
BOOL SetEvent(HANDLE h) { assert(h==guiEvent); signaled=TRUE; return TRUE; }
HANDLE CreateThread(LPVOID a,SIZE_T stack,DWORD (__stdcall *fn)(LPVOID),LPVOID arg,DWORD flags0,DWORD *id) {
    assert(!a && !stack && !arg && !flags0 && !id); ++starts; worker=fn; guiRun=TRUE; return guiThread;
}
DWORD WaitForSingleObject(HANDLE h,DWORD ms) { assert(h==guiThread && !ms); ++callsWait; return guiRun?258:0; }
BOOL GetExitCodeThread(HANDLE h,DWORD *out) { assert(h==guiThread); *out=4; return TRUE; }
HMODULE GetModuleHandleW(LPCWSTR name) { assert(!name); return FH(31); }
HCURSOR LoadCursorW(HINSTANCE h,LPCWSTR name) { assert(!h && (UINT_PTR)name==32512); return FH(33); }
WORD RegisterClassW(const WNDCLASSW *c) { ++enters; proc=c->lpfnWndProc; return 1; }
HWND CreateWindowExW(DWORD ex,LPCWSTR cls,LPCWSTR label,DWORD style,INT x,INT y,INT w,INT h,HWND parent,
                     HMENU menu,HINSTANCE inst,LPVOID param) {
    assert(wc<19 && inst==lu_module && !param); FakeWin *fwin=&windows[wc++];
    fwin->b=(RECT){x,y,x+w,y+h}; assert(wcopy(fwin->label,COUNT(fwin->label),label));
    if (!parent) {
        assert(lu_eq(cls,L"MochaTriadRamLogView") && lu_eq(label,LU_FOLDER L"  |  Mocha logs"));
        assert(!(ex&WS_EX_TOPMOST) && !(style&WS_VISIBLE) && !menu && proc); proc(fwin,WM_CREATE,0,0);
    } else { assert(parent==top() && (style&WS_CHILD)); if (lu_eq(cls,L"EDIT")) assert(!(style&0x80) && (style&0x804)==0x804); }
    return fwin;
}
HWND GetConsoleWindow(void) { return console(); }
BOOL IsIconic(HWND w) { return w==top() && iconic; }
BOOL SetForegroundWindow(HWND w) { assert(w==top() || w==console()); ++foregrounds; focus=w; return TRUE; }
BOOL ShowWindow(HWND w,INT mode) {
    FakeWin *p=as(w); BOOL prev=p->visible; p->visible=mode!=SW_HIDE;
    if (w==top() && mode==SW_RESTORE) iconic=FALSE;
    return prev;
}
BOOL SetWindowPos(HWND w,HWND after,INT x,INT y,INT width,INT height,UINT flags0) {
    assert(w==top() && !after && flags0==SWP_NOACTIVATE);
    as(w)->b=(RECT){x,y,x+width,y+height}; return TRUE;
}
BOOL MoveWindow(HWND w,INT x,INT y,INT width,INT height,BOOL repaint) {
    assert(w!=console() && w!=top() && repaint && width>0 && height>0); as(w)->b=(RECT){x,y,x+width,y+height}; return TRUE;
}
BOOL GetClientRect(HWND w,RECT *r) { RECT b=as(w)->b; *r=(RECT){0,0,b.right-b.left,b.bottom-b.top}; return TRUE; }
INT GetSystemMetrics(INT i) { return i==SM_CXSCREEN?1024:768; }
BOOL SystemParametersInfoW(UINT code,UINT b,LPVOID out,UINT e) { assert(code==SPI_GETWORKAREA && !b && !e); *(RECT *)out=(RECT){0,0,1024,768}; return TRUE; }
BOOL SetWindowTextW(HWND w,LPCWSTR text) {
    if (w==lu_edit) { ++updates; topLine=selectedA=selectedB=0; return wcopy(displayed,COUNT(displayed),text); }
    return wcopy(as(w)->label,COUNT(as(w)->label),text);
}
LRESULT SendMessageW(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    assert(w==lu_edit);
    switch (msg) {
    case EM_LIMITTEXT: assert(wp==2*LU_BYTES && !lp); return 0;
    case LU_FIRSTLINE: return topLine;
    case 0xb0: *(DWORD *)(UINT_PTR)wp=selectedA; *(DWORD *)(UINT_PTR)lp=selectedB; return 0;
    case LU_SELECT: selectedA=(DWORD)wp; selectedB=(DWORD)lp; return 0;
    case LU_LINESCROLL: topLine+=(INT)lp; return 1;
    case 0xb5: scrollCmd=(INT)wp; return 0;
    default: assert(0); return 0;
    }
}
UINT_PTR SetTimer(HWND w,UINT_PTR id,UINT ms,LPVOID x) { assert(w==top() && id==1 && ms==1500 && !x); timer=1; return id; }
BOOL KillTimer(HWND w,UINT_PTR id) { assert(w==top() && id==1); timer=0; return TRUE; }
HWND GetCapture(void) { return capture; }
LRESULT DefWindowProcW(HWND w,UINT m,WPARAM a,LPARAM b) { (void)w;(void)m;(void)a;(void)b; return 0; }
BOOL DestroyWindow(HWND w) { assert(w==top()); proc(w,WM_DESTROY,0,0); return TRUE; }
void PostQuitMessage(INT r) { assert(!r); queueQuit=TRUE; }
BOOL TranslateMessage(const MSG *m) { (void)m; assert(0); return FALSE; }
LRESULT DispatchMessageW(const MSG *m) { (void)m; assert(0); return 0; }
BOOL PeekMessageW(MSG *m,HWND w,UINT a,UINT b,UINT rm) {
    assert(!w && !a && !b && rm==1); if (!queueQuit) return FALSE;
    queueQuit=FALSE; m->message=0x12; return TRUE;
}
static void interact(void);
DWORD MsgWaitForMultipleObjectsEx(DWORD n,const HANDLE *ev,DWORD wait,DWORD mask,DWORD flags0) {
    assert(n==1 && *ev==guiEvent && wait==(DWORD)-1 && mask==0x4ff && flags0==4);
    static UINT round;
    if (!round++) { assert(!foregrounds && as(top())->visible && timer && !lu_reading && signaled); signaled=FALSE; return 0; }
    if (round==2) { assert(foregrounds==1 && focus==top()); interact(); assert(signaled); signaled=FALSE; return 0; }
    assert(round==3 && lu_visible && !lu_reading && !iconic && focus==top());
    queueQuit=TRUE; return 1;
}

static void closed_all(void) { assert(!dirs[0] && !dirs[1] && !fileOpen && !enumOpen); }
static void expect(const unsigned char *data,UINT n,LPCWSTR wide) {
    contents(&f[0],data,n);
    for (chunk=1;chunk<=32;++chunk) {
        LuSnapshot s; assert(lu_snapshot(L"SESSION.TXT",&s)); lu_decode(&s); assert(lu_eq(lu_text,wide)); closed_all();
    }
    chunk=512;
}
static void data_cases(void) {
    const LPCWSTR invalid[]={L"",L".",L"..",L".txt",L"x.exe",L"../a.TXT",L"..\\a.txt",L"X:foo.txt",L"x:ads.TXT",L"x?.txt",L"x*.txt",L"x\rt.TXT",L"a<b.txt",L"CON.TXT",L"aux .txt",L"NUL.foo.txt",L"COM1.txt",L"lpt\u00b2.txt",L"conout$.TXT"};
    LuSnapshot s;
    for (UINT i=0;i<COUNT(invalid);++i) { assert(!lu_name_ok(invalid[i]) && !lu_snapshot(invalid[i],&s)); }
    assert(!opens && !seen && lu_name_ok(L"\u65e5\u5fd7 & status.tXt") && lu_name_ok(L"COMM.TXT"));
    WCHAR longname[261]; for (UINT i=0;i<COUNT(longname);++i) longname[i]='A';
    assert(!lu_name_ok(longname)); longname[255]=0; assert(wappend(longname,COUNT(longname),L".TXT") && lu_name_ok(longname));
    LuPage page; nf=0; assert(lu_scan(0,5,&page) && !page.shown && !page.count);
    start_files(); assert(lu_scan(0,5,&page) && page.count==2 && page.shown==2);
    assert(lu_eq(page.names[0],L"SESSION.TXT") && lu_eq(page.names[1],L"NATIVE.TXT"));
    assert(lu_scan(1,1,&page) && page.shown==1 && lu_eq(page.names[0],L"NATIVE.TXT"));
    enumError=5; assert(!lu_scan(0,2,&page) && !page.shown && !page.count); enumError=0;
    for (UINT i=0;i<2;++i) { flags[i]=LU_REPARSE; assert(!lu_scan(0,5,&page) && !lu_snapshot(f[0].name,&s)); closed_all(); flags[i]=0; }
    assert(!lu_snapshot(L"JUMP.TXT",&s) && !lu_snapshot(L"SUB.TXT",&s) && !lu_snapshot(L"missing.TXT",&s)); closed_all();
    const BYTE ascii[]={'a','\r','\n','b','\n','\t','c','\r','d',0,'z'};
    expect(ascii,sizeof(ascii),L"a\r\nb\r\n\tc\r\nd\ufffdz");
    const BYTE utf[]={0xef,0xbb,0xbf,'X',0xf0,0x9f,0x93,0x8b,0xe6,0x97,0xa5};
    expect(utf,sizeof(utf),L"X\U0001f4cb\u65e5"); expect(utf+3,sizeof(utf)-3,L"X\U0001f4cb\u65e5");
    const BYTE le[]={0xff,0xfe,0xe5,0x65,10,0,0x3d,0xd8,0xcb,0xdc,0,0xd8,'A',0,'F'};
    expect(le,sizeof(le),L"\u65e5\r\n\U0001f4cb\ufffdA\ufffd");
    const BYTE be[]={0xfe,0xff,0x65,0xe5,0,10}; expect(be,sizeof(be),L"\u65e5\r\n");
    const BYTE oem[]={'c','a','f',0x82}; expect(oem,sizeof(oem),L"caf\u00e9");
    expect(ascii,0,L""); assert(writesSeen);
    memset(session,'a',sizeof(session)); f[0].length=LU_BYTES+5; session[5]='Z'; session[f[0].length-1]='Q';
    assert(lu_snapshot(f[0].name,&s) && s.start==5 && s.n==LU_BYTES); lu_cached=FALSE;
    assert(lu_changed(&s) && !lu_changed(&s)); lu_decode(&s);
    assert(lu_len(lu_text)==LU_BYTES && lu_text[0]=='Z' && lu_text[LU_BYTES-1]=='Q');
    session[16]='X'; assert(lu_snapshot(f[0].name,&s) && lu_changed(&s));
    memset(session,'\n',LU_BYTES); f[0].length=LU_BYTES;
    assert(lu_snapshot(f[0].name,&s)); lu_decode(&s); assert(lu_len(lu_text)==2*LU_BYTES);
    high=1; assert(!lu_snapshot(f[0].name,&s)); high=0;
    readFail=TRUE; assert(!lu_snapshot(f[0].name,&s)); readFail=FALSE;
    lengthFault=TRUE; assert(!lu_snapshot(f[0].name,&s)); lengthFault=FALSE; closed_all();
}
static void click(UINT id,HWND child) { proc(top(),WM_COMMAND,id,(LPARAM)(UINT_PTR)child); }
static void tick(void) { proc(top(),WM_TIMER,1,0); }
static void interact(void) {
    assert(lu_page.shown==2 && lu_rows>=2 && lu_eq(as(lu_row[0])->label,L"SESSION.TXT"));
    assert(lu_eq(as(lu_header)->label,L"1-2 of 2 text logs") && !as(lu_row[2])->visible);
    click(LU_ROW_ID,lu_nav[0]); assert(!lu_reading); /* reject control-handle mismatch */
    click(LU_ROW_ID,lu_row[0]); assert(lu_reading && as(lu_edit)->visible && lu_eq(displayed,L"startup\r\n"));
    UINT old=updates; tick(); assert(updates==old);
    topLine=3; selectedA=2; selectedB=4;
    contents(&f[0],"startup\ntime=2\n",15); capture=lu_edit; tick(); assert(updates==old);
    capture=NULL; tick(); assert(updates==old+1 && lu_eq(displayed,L"startup\r\ntime=2\r\n") && topLine==3 && selectedA==2 && selectedB==4);
    click(LU_NAV_ID+LU_NEXT,lu_nav[LU_NEXT]); assert(scrollCmd==3);
    click(LU_NAV_ID+LU_PREV,lu_nav[LU_PREV]); assert(scrollCmd==2);
    f[0].attrs=LU_REPARSE; tick(); assert(!*displayed && !lu_cached); f[0].attrs=0;
    f[0].length=0; tick(); assert(lu_eq(as(lu_header)->label,L"SESSION.TXT  |  Empty log"));
    memset(session,'!',LU_BYTES+1); f[0].length=LU_BYTES+1; tick();
    assert(lu_eq(as(lu_header)->label,L"SESSION.TXT  |  Last 48 KiB") && lu_len(displayed)==LU_BYTES);
    click(LU_NAV_ID+LU_FILES,lu_nav[LU_FILES]); assert(!lu_reading && !as(lu_edit)->visible);
    const LPCWSTR names[]={L"R&A.TXT",L"4.TXT",L"5.TXT",L"6.TXT",L"7.TXT",L"\u65e5\u5fd7.TXT"};
    for (UINT i=0;i<COUNT(names);++i) f[nf++]=(File){names[i],0,0,extra,FALSE};
    tick(); assert(lu_page.count==8 && lu_eq(as(lu_row[2])->label,L"R&&A.TXT"));
    click(LU_NAV_ID+LU_NEXT,lu_nav[LU_NEXT]); assert(lu_first>0 && lu_first<8);
    UINT last=7-lu_first; assert(lu_eq(as(lu_row[last])->label,L"\u65e5\u5fd7.TXT"));
    click(LU_ROW_ID+last,lu_row[last]); assert(lu_reading && lu_eq(lu_file,L"\u65e5\u5fd7.TXT"));
    nf=0; click(LU_NAV_ID+LU_FILES,lu_nav[LU_FILES]); assert(!lu_page.count && !lu_first && lu_eq(as(lu_header)->label,L"No .TXT logs in this folder."));
    start_files(); click(LU_NAV_ID+LU_REFRESH,lu_nav[LU_REFRESH]); assert(lu_page.shown==2 && lu_page.count==2);
    proc(top(),WM_CLOSE,0,0); assert(!lu_visible && !timer && focus==console() && !as(top())->visible);
    UINT scans=seen; tick(); assert(scans==seen && !queueQuit);
    lu_present(FALSE); click(LU_NAV_ID+LU_CONSOLE,lu_nav[LU_CONSOLE]); assert(!lu_visible && !timer && focus==console());
    iconic=TRUE; log_ui_open(FALSE); log_ui_open(FALSE); assert(starts==1 && events==1 && signaled); closed_all();
}
int main(void) {
    start_files(); data_cases(); start_files(); contents(&f[0],"startup\n",8);
    const INT screens[][2]={{320,240},{480,800},{640,480},{1024,768},{1536,2048},{2048,1536}};
    for (UINT i=0;i<COUNT(screens);++i) {
        INT w=screens[i][0],h=screens[i][1]; RECT a=lu_bounds((RECT){0,0,w,h},h);
        assert(a.left>=0 && a.right==w && a.right>a.left && a.top==0 && a.bottom>0 && a.bottom<=h/2);
    }
    permit=FALSE; log_ui_open(TRUE); assert(refused && !starts && !events); permit=TRUE;
    log_ui_open(TRUE); assert(starts==1 && events==1 && worker && !callsWait && !enters);
    /* Reopen requested before CreateWindow / any message queue exists. */
    log_ui_open(FALSE); assert(starts==1 && signaled && callsWait==1 && !enters);
    assert(worker(NULL)==0 && enters==1 && writesSeen>0); closed_all();
    puts("PASS log UI: paths/held writer, encodings/bounds, live additions/rewrites, one-tap read/Back/Console, startup focus and early/duplicate reopen");
    return 0;
}
