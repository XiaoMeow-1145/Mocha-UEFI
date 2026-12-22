#ifndef MOCHA_LOG_UI_WINDOW_H
#define MOCHA_LOG_UI_WINDOW_H
/* Candidate-only. Include in triad.c after safe_pe(), both(), status(), BASE and LOGS. */
#include "data.h"
API HANDLE __stdcall CreateEventW(LPVOID,BOOL,BOOL,LPCWSTR);
API BOOL __stdcall SetEvent(HANDLE);
API BOOL __stdcall GetExitCodeThread(HANDLE,DWORD *);
API HANDLE __stdcall CreateThread(LPVOID,SIZE_T,DWORD (__stdcall *)(LPVOID),LPVOID,DWORD,DWORD *);
API DWORD __stdcall MsgWaitForMultipleObjectsEx(DWORD,const HANDLE *,DWORD,DWORD,DWORD);
API BOOL __stdcall PeekMessageW(MSG *,HWND,UINT,UINT,UINT);
API HWND __stdcall GetCapture(void);

/* Launcher owns lu_thread and lu_request; worker only reads lu_request. Never wait
 * for the GUI on the console thread. Reopen is a coalescing, private auto-reset event. */
static HANDLE lu_thread;
#ifdef HAVE_AUDIO_PRESENCE
#define AP_OPEN_REPORT 2
/* Last console request wins; GUI thread alone touches lu_file and the controls. */
static unsigned lu_presence_request;
#endif
static struct { HANDLE wake; BOOL startup; } lu_request;
/* Everything below (including all file I/O) belongs to the GUI thread. */
static HWND lu_win, lu_header, lu_edit, lu_row[LU_ROWS], lu_nav[5];
static HINSTANCE lu_module;
static BOOL lu_ready, lu_visible, lu_reading;
static UINT lu_first, lu_rows;
static LuPage lu_page, lu_next;
static WCHAR lu_file[260], lu_heading[352];
#define LU_ROW_ID 101
#define LU_NAV_ID 201
enum { LU_FILES, LU_PREV, LU_NEXT, LU_REFRESH, LU_CONSOLE };
#define LU_SELECT 0xb1u
#define LU_FIRSTLINE 0xceu
#define LU_LINESCROLL 0xb6u
static INT lu_min(INT a, INT b) { return a < b ? a : b; }
static INT lu_max(INT a, INT b) { return a > b ? a : b; }

/* Keyboard in this image occupies at most the bottom half. Use the upper right,
 * cap against the shell's work area, and never resize the console or keyboard. */
static RECT lu_bounds(RECT area, INT screenHeight) {
    INT width = area.right-area.left, height = area.bottom-area.top;
    INT w = width < 640 ? width : lu_min(960,lu_max(420,width*3/5));
    INT space = screenHeight/2-area.top;
    INT h = lu_min(800,space > 0 ? lu_min(space,height) : height);
    RECT r = {area.right-w,area.top,area.right,area.top+h}; return r;
}
static RECT lu_position(void) {
    INT w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    RECT a;
    if (!SystemParametersInfoW(SPI_GETWORKAREA,0,&a,0) || a.right<=a.left || a.bottom<=a.top) {
        a.left=a.top=0; a.right=w>0?w:640; a.bottom=h>0?h:480;
    }
    return lu_bounds(a,h>0?h:a.bottom);
}
static void lu_status(LPCWSTR text) {
    if (!lu_eq(lu_heading,text) && SetWindowTextW(lu_header,text)) wcopy(lu_heading,COUNT(lu_heading),text);
}
static void lu_num(WCHAR *out,UINT cap,UINT n) {
    WCHAR tmp[12]; UINT k=0;
    do { tmp[k++]=(WCHAR)('0'+n%10); n/=10; } while(n);
    for (UINT i=0;i<k/2;++i) { WCHAR x=tmp[i]; tmp[i]=tmp[k-1-i]; tmp[k-1-i]=x; }
    tmp[k]=0; wappend(out,cap,tmp);
}
static void lu_row_label(HWND btn,LPCWSTR name) {
    /* A standard BUTTON treats ampersands as mnemonics. Names must display literally. */
    WCHAR label[520]; UINT n=0;
    while (*name) { if (*name=='&') label[n++]='&'; label[n++]=*name++; }
    label[n]=0; SetWindowTextW(btn,label);
}
static void lu_listing(void) {
    if (!lu_rows) return;
    BOOL ok=lu_scan(lu_first,lu_rows,&lu_next);
    if (ok && lu_first && !lu_next.shown) {
        lu_first=lu_next.count?(lu_next.count-1)/lu_rows*lu_rows:0;
        ok=lu_scan(lu_first,lu_rows,&lu_next);
    }
    for (UINT i=0;i<LU_ROWS;++i) {
        if (i<lu_next.shown) {
            if (i>=lu_page.shown || !lu_eq(lu_page.names[i],lu_next.names[i]))
                lu_row_label(lu_row[i],lu_next.names[i]);
            ShowWindow(lu_row[i],SW_SHOWNA);
            wcopy(lu_page.names[i],COUNT(lu_page.names[0]),lu_next.names[i]);
        } else ShowWindow(lu_row[i],SW_HIDE);
    }
    lu_page.count=lu_next.count; lu_page.shown=lu_next.shown;
    WCHAR msg[96]; msg[0]=0;
    if (!ok) lu_status(L"Cannot read the RAM log folder.");
    else if (!lu_page.shown) lu_status(L"No .TXT logs in this folder.");
    else {
        lu_num(msg,COUNT(msg),lu_first+1); wappend(msg,COUNT(msg),L"-");
        lu_num(msg,COUNT(msg),lu_first+lu_page.shown); wappend(msg,COUNT(msg),L" of ");
        lu_num(msg,COUNT(msg),lu_page.count); wappend(msg,COUNT(msg),L" text logs"); lu_status(msg);
    }
}
static void lu_show_file(void) {
    LuSnapshot s;
    WCHAR title[352]; wcopy(title,COUNT(title),lu_file);
    if (!lu_snapshot(lu_file,&s)) {
        lu_cached=FALSE; SetWindowTextW(lu_edit,L"");
        wappend(title,COUNT(title),L"  |  Cannot read file"); lu_status(title); return;
    }
    BOOL sameFile=lu_cached;
    if (lu_changed(&s)) {
        DWORD selA=0, selB=0;
        INT first=sameFile?(INT)SendMessageW(lu_edit,LU_FIRSTLINE,0,0):0;
        if (sameFile) SendMessageW(lu_edit,0xb0 /* EM_GETSEL */,(WPARAM)(UINT_PTR)&selA,(LPARAM)(UINT_PTR)&selB);
        lu_decode(&s);
        if (!SetWindowTextW(lu_edit,lu_text)) {
            lu_cached=FALSE; SetWindowTextW(lu_edit,L"");
            wappend(title,COUNT(title),L"  |  Display failed"); lu_status(title); return;
        }
        SendMessageW(lu_edit,LU_SELECT,selA,(LPARAM)selB);
        INT now=(INT)SendMessageW(lu_edit,LU_FIRSTLINE,0,0);
        SendMessageW(lu_edit,LU_LINESCROLL,0,(LPARAM)(first-now));
    }
    wappend(title,COUNT(title),s.start?L"  |  Last 48 KiB":s.n?L"  |  Read only":L"  |  Empty log");
    lu_status(title);
}
static void lu_refresh(void) { if (lu_reading) lu_show_file(); else lu_listing(); }

static void lu_layout(void) {
    if (!lu_ready) return;
    RECT r; if (!GetClientRect(lu_win,&r) || r.right<=0 || r.bottom<=0) return;
    INT w=r.right,h=r.bottom;
    /* Keep Console in the top bar, including after a manual resize. */
    INT gap=lu_min(6,lu_min(w/40,h/36));
    INT bar=lu_min(60,lu_max(1,lu_min(lu_max(38,h/10),h/3)));
    INT hdr=lu_min(32,lu_max(1,lu_min(lu_max(22,h/18),h/4)));
    INT top=gap+bar+gap+hdr+gap;
    INT body=lu_max(1,h-top-gap);
    INT col=0, n=lu_reading?5:4;
    for (INT i=0;i<5;++i) {
        if (!lu_reading && i==LU_FILES) { ShowWindow(lu_nav[i],SW_HIDE); continue; }
        INT x=gap+(w-gap)*col/n, end=(w-gap)*(col+1)/n;
        MoveWindow(lu_nav[i],x,gap,lu_max(1,end-x),bar,TRUE);
        ShowWindow(lu_nav[i],SW_SHOWNA); ++col;
    }
    MoveWindow(lu_header,gap,gap+bar+gap,lu_max(1,w-2*gap),hdr,TRUE);
    MoveWindow(lu_edit,gap,top,lu_max(1,w-2*gap),body,TRUE);
    UINT old=lu_rows;
    lu_rows=(UINT)lu_min(LU_ROWS,lu_max(1,body/44));
    if (lu_rows!=old) lu_first=lu_first/lu_rows*lu_rows;
    for (UINT i=0;i<LU_ROWS;++i) {
        if (lu_reading || i>=lu_rows) ShowWindow(lu_row[i],SW_HIDE);
        else {
            INT y=top+body*(INT)i/(INT)lu_rows, end=top+body*(INT)(i+1)/(INT)lu_rows;
            MoveWindow(lu_row[i],gap,y,lu_max(1,w-2*gap),lu_max(1,end-y-gap),TRUE);
        }
    }
}
static void lu_mode(BOOL reader) {
    lu_reading=reader; lu_cached=FALSE;
    SetWindowTextW(lu_nav[LU_PREV],reader?L"Page up":L"Previous");
    SetWindowTextW(lu_nav[LU_NEXT],reader?L"Page down":L"Next");
    ShowWindow(lu_edit,reader?SW_SHOWNA:SW_HIDE);
    lu_layout(); lu_refresh();
}
static void lu_hide(void) {
    lu_visible=FALSE; KillTimer(lu_win,1); ShowWindow(lu_win,SW_HIDE);
    HWND console=GetConsoleWindow();
    if (console) { if (IsIconic(console)) ShowWindow(console,SW_RESTORE); SetForegroundWindow(console); }
}
static void lu_present(BOOL startup) {
    RECT r=lu_position(); lu_first=0;
    if (!startup && IsIconic(lu_win)) ShowWindow(lu_win,SW_RESTORE);
    SetWindowPos(lu_win,NULL,r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOACTIVATE);
#ifdef HAVE_AUDIO_PRESENCE
    if (__atomic_load_n(&lu_presence_request, __ATOMIC_ACQUIRE)) {
        wcopy(lu_file, COUNT(lu_file), L"AUPRES.TXT"); lu_mode(TRUE);
    } else
#endif
    lu_mode(FALSE);
    lu_visible=TRUE; SetTimer(lu_win,1,1500,NULL);
    ShowWindow(lu_win,SW_SHOWNA);
    if (!startup) SetForegroundWindow(lu_win);
}
static HWND lu_child(HWND parent,LPCWSTR cls,LPCWSTR name,DWORD style,DWORD ex,UINT id) {
    return CreateWindowExW(ex,cls,name,WS_CHILD|style,0,0,1,1,parent,(HMENU)(UINT_PTR)id,lu_module,NULL);
}
static LRESULT __stdcall lu_proc(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        lu_win=w;
        lu_header=lu_child(w,L"STATIC",L"",WS_VISIBLE|0x80|0x4000 /* NOPREFIX, ENDELLIPSIS */,0,0);
        lu_edit=lu_child(w,L"EDIT",L"",WS_TABSTOP|WS_VSCROLL|0x804|0x40 /* READONLY, MULTILINE, AUTOVSCROLL */,
                         WS_EX_CLIENTEDGE,1);
        if (!lu_header || !lu_edit) return -1;
        SendMessageW(lu_edit,EM_LIMITTEXT,2*LU_BYTES,0);
        const LPCWSTR nav[]={L"Files",L"Previous",L"Next",L"Refresh",L"Console"};
        for (UINT i=0;i<COUNT(lu_nav);++i)
            if (!(lu_nav[i]=lu_child(w,L"BUTTON",nav[i],WS_TABSTOP,0,LU_NAV_ID+i))) return -1;
        for (UINT i=0;i<LU_ROWS;++i)
            if (!(lu_row[i]=lu_child(w,L"BUTTON",L"",WS_TABSTOP|0x100 /* BS_LEFT */,0,LU_ROW_ID+i))) return -1;
        lu_ready=TRUE; return 0;
    }
    case WM_COMMAND: {
        if (!lu_ready || !lu_visible || HIWORD(wp)!=BN_CLICKED || !lp) return 0;
        UINT id=LOWORD(wp);
        if (!lu_reading && id>=LU_ROW_ID && id-LU_ROW_ID<lu_page.shown) {
            UINT row=id-LU_ROW_ID;
            if ((HWND)(UINT_PTR)lp==lu_row[row]) {
                wcopy(lu_file,COUNT(lu_file),lu_page.names[row]); lu_mode(TRUE);
            }
        } else if (id>=LU_NAV_ID && id<LU_NAV_ID+COUNT(lu_nav)) {
            UINT nav=id-LU_NAV_ID;
            if ((HWND)(UINT_PTR)lp!=lu_nav[nav]) return 0;
            if (nav==LU_CONSOLE) lu_hide();
            else if (nav==LU_FILES) lu_mode(FALSE);
            else if (nav==LU_REFRESH) lu_refresh();
            else if (lu_reading) SendMessageW(lu_edit,0xb5 /* EM_SCROLL */,nav==LU_PREV?2:3,0);
            else {
                if (nav==LU_PREV) lu_first=lu_first>=lu_rows?lu_first-lu_rows:0;
                if (nav==LU_NEXT && lu_first+lu_page.shown<lu_page.count) lu_first+=lu_rows;
                lu_listing();
            }
        }
        return 0;
    }
    case WM_TIMER:
        if (wp==1 && lu_visible && !IsIconic(w) && !GetCapture()) lu_refresh(); return 0;
    case WM_SIZE:
        if (lu_ready && wp!=1 /* SIZE_MINIMIZED */) {
            lu_layout(); if (lu_visible && !lu_reading) lu_listing();
        }
        return 0;
    case WM_DISPLAYCHANGE:
        if (lu_visible && !IsIconic(w)) {
            RECT r=lu_position(); SetWindowPos(w,NULL,r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOACTIVATE);
        }
        return 0;
    case WM_CLOSE: lu_hide(); return 0;
    case WM_DESTROY: KillTimer(w,1); lu_ready=lu_visible=FALSE; PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w,msg,wp,lp);
}

static DWORD __stdcall lu_worker(LPVOID unused) {
    (void)unused;
    if (!safe_pe()) return 2;
    lu_module=GetModuleHandleW(NULL);
    WNDCLASSW wc={0}; wc.lpfnWndProc=lu_proc; wc.hInstance=lu_module;
    wc.hCursor=LoadCursorW(NULL,MAKEINTRESOURCEW(32512)); wc.hbrBackground=(HBRUSH)(UINT_PTR)(COLOR_WINDOW+1);
    wc.lpszClassName=L"MochaTriadRamLogView";
    if (!RegisterClassW(&wc) && GetLastError()!=1410 /* class already registered on retry */) return 3;
    lu_ready=lu_visible=lu_reading=FALSE; lu_heading[0]=0; lu_page.shown=0;
    RECT r=lu_position();
    HWND w=CreateWindowExW(WS_EX_TOOLWINDOW,wc.lpszClassName,LU_FOLDER L"  |  Mocha logs",
                           WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,r.left,r.top,r.right-r.left,r.bottom-r.top,
                           NULL,NULL,lu_module,NULL);
    if (!w) return 4;
    lu_present(lu_request.startup);
    for (;;) {
        DWORD which=MsgWaitForMultipleObjectsEx(1,&lu_request.wake,(DWORD)-1,
                                                0x4ff /* QS_ALLINPUT */,4 /* MWMO_INPUTAVAILABLE */);
        if (which==0) lu_present(FALSE);
        else if (which!=1) break;
        MSG m;
        while (PeekMessageW(&m,NULL,0,0,1 /* PM_REMOVE */)) {
            if (m.message==0x12 /* WM_QUIT */) return 0;
            TranslateMessage(&m); DispatchMessageW(&m);
        }
    }
    DestroyWindow(w); return 5;
}

/* Console thread only. A second call while initialization is in progress cannot
 * post to a not-yet-created HWND, miss the open request, or create a second worker. */
static void log_ui_open(BOOL startup) {
    if (!safe_pe()) { both("Log folder refused: expected the guarded X: RAM PE.\r\n"); return; }
#ifdef HAVE_AUDIO_PRESENCE
    __atomic_store_n(&lu_presence_request, startup == AP_OPEN_REPORT, __ATOMIC_RELEASE);
    startup = startup == TRUE;
#endif
    if (lu_thread) {
        DWORD state=WaitForSingleObject(lu_thread,0);
        if (state==258 /* WAIT_TIMEOUT: worker running */) {
            if (!SetEvent(lu_request.wake)) status("LOG_UI","reopen_win32",GetLastError());
            return;
        }
        if (state!=0) { status("LOG_UI","thread_state_win32",GetLastError()); return; }
        DWORD rc=0; if (GetExitCodeThread(lu_thread,&rc)) status("LOG_UI","previous_ui_exit",rc);
        CloseHandle(lu_thread); CloseHandle(lu_request.wake); lu_thread=NULL; lu_request.wake=NULL;
    }
    lu_request.wake=CreateEventW(NULL,FALSE,FALSE,NULL); /* unnamed, non-inheritable */
    if (!lu_request.wake) { status("LOG_UI","event_win32",GetLastError()); return; }
    lu_request.startup=startup;
    lu_thread=CreateThread(NULL,0,lu_worker,NULL,0,NULL);
    if (!lu_thread) {
        DWORD e=GetLastError(); CloseHandle(lu_request.wake); lu_request.wake=NULL;
        status("LOG_UI","thread_win32",e);
    }
}
#endif
