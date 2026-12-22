#include "spk.h"
#include <stdio.h>

#define ACCEPT_ID 201
#define REJECT_ID 202
struct prompt { HWND yes,no,label,timer; DWORD began,limit; int answer; BOOL armed; };
static LRESULT CALLBACK window_proc(HWND w,UINT m,WPARAM wp,LPARAM lp) {
    struct prompt *p=(struct prompt *)(LONG_PTR)GetWindowLongPtrW(w,GWLP_USERDATA);
    if (m==WM_NCCREATE) {
        p=((CREATESTRUCTW *)lp)->lpCreateParams;
        SetWindowLongPtrW(w,GWLP_USERDATA,(LONG_PTR)p);
    }
    if (p) {
        if (m==WM_CLOSE || (m==WM_KEYDOWN && wp==VK_ESCAPE)) { p->answer=SPK_NO_WITNESS; return 0; }
        if (m==WM_COMMAND && HIWORD(wp)==BN_CLICKED) {
            if (LOWORD(wp)==REJECT_ID && (HWND)lp==p->no) p->answer=SPK_NO_WITNESS;
            if (LOWORD(wp)==ACCEPT_ID && (HWND)lp==p->yes && p->armed &&
                GetTickCount()-p->began<p->limit) p->answer=SPK_OK;
            return 0;
        }
    }
    return DefWindowProcW(w,m,wp,lp);
}
static HWND child(HWND parent,const WCHAR *cls,const WCHAR *s,DWORD style,int x,int y,int width,int height,int id) {
    return CreateWindowExW(0,cls,s,WS_CHILD|WS_VISIBLE|style,x,y,width,height,parent,(HMENU)(INT_PTR)id,GetModuleHandleW(NULL),NULL);
}
int ask_listener(void *context,int heard) {
    (void)context;
    static const WCHAR name[]=L"MochaSpeakerFieldR6"; HINSTANCE h=GetModuleHandleW(NULL);
    WNDCLASSW wc={0}; wc.lpfnWndProc=window_proc; wc.hInstance=h; wc.hCursor=LoadCursorW(NULL,MAKEINTRESOURCEW(32512));
    wc.hbrBackground=(HBRUSH)(COLOR_WINDOW+1); wc.lpszClassName=name;
    if (!RegisterClassW(&wc) && GetLastError()!=ERROR_CLASS_ALREADY_EXISTS) return SPK_INTERNAL;
    RECT area;
    if (!SystemParametersInfoW(SPI_GETWORKAREA,0,&area,0)) return SPK_NO_WITNESS;
    int sw=area.right-area.left, sh=area.bottom-area.top, width=sw>888?860:sw-14, height=sh>572?550:sh-14;
    if (width<310 || height<305) { note("no usable interactive display"); return SPK_NO_WITNESS; }
    struct prompt p={0}; p.answer=-1; p.limit=heard?32000:28000;
    HWND w=CreateWindowExW(WS_EX_TOPMOST,name,heard?L"Mocha speakers | 2 of 2: listening result":L"Mocha speakers | 1 of 2: playback consent",
        WS_CAPTION|WS_SYSMENU,area.left+(sw-width)/2,area.top+(sh-height)/2,width,height,NULL,NULL,h,&p);
    if (!w) return SPK_NO_WITNESS;
    RECT box={0}; GetClientRect(w,&box); int x=16,cw=box.right-2*x,ch=box.bottom;
    int bh=(ch*17)/100, first=ch-2*bh-20, last=ch-bh-8;
    const WCHAR *explain=heard ? L"Did you hear BOTH tones from the tablet itself?\r\nLower on the left, then higher on the right.\r\nIf either was missing or uncertain, choose No."
        : L"Disconnect headphones and external audio.\r\nListen to the tablet's own speakers.\r\nOne quiet, short tone per side. Existing volume stays unchanged.";
    p.label=child(w,L"STATIC",explain,SS_LEFT,x,12,cw,first-ch/9-16,0);
    p.timer=child(w,L"STATIC",L"",SS_LEFT,x,first-ch/9-2,cw,ch/9,0);
    /* Different positions make a second tap at the old Play location a negative answer. */
    p.yes=child(w,L"BUTTON",heard?L"Heard BOTH from tablet":L"Play once",BS_PUSHBUTTON|WS_DISABLED,x,heard?last:first,cw,bh,ACCEPT_ID);
    p.no=child(w,L"BUTTON",heard?L"No / not sure":L"Cancel",BS_PUSHBUTTON,x,heard?first:last,cw,bh,REJECT_ID);
    int font_px=cw/31; if (font_px<17) font_px=17; if (font_px>28) font_px=28;
    HFONT font=CreateFontW(-font_px,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,DEFAULT_QUALITY,DEFAULT_PITCH,L"Segoe UI");
    if (!p.yes || !p.no || !p.label || !p.timer) { p.answer=SPK_NO_WITNESS; goto done; }
    HWND ctrls[]={p.yes,p.no,p.label,p.timer};
    for (unsigned i=0;i<4;i++) SendMessageW(ctrls[i],WM_SETFONT,(WPARAM)(font?font:GetStockObject(DEFAULT_GUI_FONT)),FALSE);
    ShowWindow(w,SW_SHOW); SetForegroundWindow(w); SetFocus(p.no); UpdateWindow(w);
    p.began=GetTickCount(); DWORD last_second=0xffffffffu;
    note(heard?"awaiting human hearing confirmation":"awaiting human Play tap; no stream opened");
    while (p.answer<0) {
        DWORD elapsed=GetTickCount()-p.began;
        if (elapsed>=p.limit) { p.answer=SPK_TIMEOUT; break; }
        if (!p.armed && elapsed>=900 && !(GetAsyncKeyState(VK_LBUTTON)&0x8000)) { p.armed=TRUE; EnableWindow(p.yes,TRUE); }
        DWORD secs=(p.limit-elapsed+999)/1000;
        if (secs!=last_second) {
            WCHAR t[64]; _snwprintf(t,63,L"Time remaining: %lu s",secs); t[63]=0; SetWindowTextW(p.timer,t); last_second=secs;
        }
        DWORD wait=MsgWaitForMultipleObjects(0,NULL,FALSE,100,QS_ALLINPUT);
        if (wait==WAIT_FAILED) { p.answer=SPK_INTERNAL; break; }
        MSG msg;
        for (unsigned n=0;n<50 && p.answer<0 && PeekMessageW(&msg,NULL,0,0,PM_REMOVE);n++) {
            if (msg.message==WM_QUIT || (msg.message==WM_KEYDOWN && msg.wParam==VK_ESCAPE)) { p.answer=SPK_NO_WITNESS; break; }
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
    }
done:
    DestroyWindow(w); if (font) DeleteObject(font);
    if (!p.answer) note(heard?"listener explicitly reported BOTH tones from tablet":"listener requested one playback");
    return p.answer;
}
