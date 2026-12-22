#ifndef MOCHA_WIN32_H
#define MOCHA_WIN32_H

/* The small, public Win32 ABI surface used by this freestanding ARM32 payload. */
typedef unsigned char BYTE;
typedef unsigned short WORD, WCHAR;
typedef unsigned int UINT, DWORD, ULONG, UINT_PTR, WPARAM, SIZE_T;
typedef int BOOL, LONG, INT, LONG_PTR, LPARAM, LRESULT;
typedef void *HANDLE, *HWND, *HINSTANCE, *HMODULE, *HICON, *HCURSOR;
typedef void *HBRUSH, *HDC, *HFONT, *HGDIOBJ, *HMENU;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef const WCHAR *LPCWSTR;
typedef WCHAR *LPWSTR;
typedef const char *LPCSTR;
typedef DWORD COLORREF;
typedef LRESULT (__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (__stdcall *WNDENUMPROC)(HWND, LPARAM);
typedef void (__stdcall *FARPROC)(void);
typedef struct { LONG x, y; } POINT;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct { DWORD low, high; } FILETIME;
typedef struct { WORD year, month, dayOfWeek, day, hour, minute, second, ms; } SYSTEMTIME;
typedef struct {
    UINT style; WNDPROC lpfnWndProc; INT cbClsExtra, cbWndExtra;
    HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground;
    LPCWSTR lpszMenuName, lpszClassName;
} WNDCLASSW;
typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; DWORD lPrivate; } MSG;
typedef struct { HDC hdc; BOOL erase; RECT rcPaint; BOOL restore, incUpdate; BYTE reserved[32]; } PAINTSTRUCT;
typedef struct {
    DWORD attributes; FILETIME created, accessed, written; DWORD sizeHigh, sizeLow;
    DWORD reserved0, reserved1; WCHAR name[260], alternate[14];
} WIN32_FIND_DATAW;
typedef struct {
    DWORD cb; LPWSTR reserved, desktop, title; DWORD x, y, width, height;
    DWORD xChars, yChars, fill, flags; WORD show, cbReserved; BYTE *reservedBytes;
    HANDLE stdInput, stdOutput, stdError;
} STARTUPINFOW;
typedef struct { HANDLE process, thread; DWORD processId, threadId; } PROCESS_INFORMATION;
typedef struct { UINT type; union { struct { LONG dx, dy; DWORD data, flags, time; UINT_PTR extra; } mouse; struct { WORD vk, scan; DWORD flags, time; UINT_PTR extra; } key; struct { DWORD msg; WORD low, high; } hardware; } u; } INPUT;
typedef struct { DWORD cbSize, flags; HWND active, focus, capture, menuOwner, moveSize, caret; RECT caretRect; } GUITHREADINFO;
typedef struct { UINT type, id, item, action, state; HWND hwnd; HDC dc; RECT rect; UINT_PTR data; } DRAWITEMSTRUCT;
typedef struct { LPVOID param; HINSTANCE instance; HMENU menu; HWND parent; INT cy, cx, y, x; LONG style; LPCWSTR name, className; DWORD exStyle; } CREATESTRUCTW;

_Static_assert(sizeof(void *) == 4, "The payload requires ARM32 pointers");
_Static_assert(sizeof(WCHAR) == 2, "Win32 strings require UTF-16 code units");
_Static_assert(sizeof(WNDCLASSW) == 40, "WNDCLASSW ABI");
_Static_assert(sizeof(MSG) == 32, "MSG ABI");
_Static_assert(sizeof(PAINTSTRUCT) == 64, "PAINTSTRUCT ABI");
_Static_assert(sizeof(WIN32_FIND_DATAW) == 592, "WIN32_FIND_DATAW ABI");
_Static_assert(sizeof(STARTUPINFOW) == 68, "STARTUPINFOW ABI");
_Static_assert(sizeof(INPUT) == 28, "INPUT ABI");
_Static_assert(sizeof(DRAWITEMSTRUCT) == 48, "DRAWITEMSTRUCT ABI");

#define API __declspec(dllimport)
#define NULL ((void *)0)
#define TRUE 1
#define FALSE 0
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define RGB(r,g,b) ((COLORREF)((r)|((g)<<8)|((b)<<16)))
#define LOWORD(v) ((WORD)(v))
#define HIWORD(v) ((WORD)(((DWORD)(v))>>16))
#define MAKEINTRESOURCEW(v) ((LPCWSTR)(UINT_PTR)(WORD)(v))
#define HWND_TOPMOST ((HWND)-1)
#define HWND_BOTTOM ((HWND)1)
#define GWL_EXSTYLE (-20)
#define GWLP_USERDATA (-21)
#define GW_OWNER 4
#define WS_POPUP 0x80000000u
#define WS_CHILD 0x40000000u
#define WS_VISIBLE 0x10000000u
#define WS_CLIPCHILDREN 0x02000000u
#define WS_TABSTOP 0x00010000u
#define WS_VSCROLL 0x00200000u
#define WS_HSCROLL 0x00100000u
#define WS_BORDER 0x00800000u
#define WS_OVERLAPPEDWINDOW 0x00cf0000u
#define WS_EX_TOPMOST 8
#define WS_EX_TOOLWINDOW 0x80
#define WS_EX_CLIENTEDGE 0x200
#define WS_EX_NOACTIVATE 0x08000000
#define BS_OWNERDRAW 0xb
#define ES_AUTOHSCROLL 0x80
#define LBS_NOTIFY 1
#define LBS_SORT 2
#define LBS_NOINTEGRALHEIGHT 0x100
#define CBS_DROPDOWNLIST 3
#define CBS_HASSTRINGS 0x200
#define WM_CREATE 1
#define WM_DESTROY 2
#define WM_SIZE 5
#define WM_ACTIVATE 6
#define WM_SETFOCUS 7
#define WM_CLOSE 0x10
#define WM_PAINT 0xf
#define WM_ERASEBKGND 0x14
#define WM_MOUSEACTIVATE 0x21
#define WM_DRAWITEM 0x2b
#define WM_SETFONT 0x30
#define WM_GETFONT 0x31
#define WM_COMMAND 0x111
#define WM_TIMER 0x113
#define WM_DISPLAYCHANGE 0x7e
#define WM_APP 0x8000
#define BN_CLICKED 0
#define LBN_DBLCLK 2
#define CBN_SELCHANGE 1
#define LB_ADDSTRING 0x180
#define LB_RESETCONTENT 0x184
#define LB_GETCURSEL 0x188
#define LB_GETTEXT 0x189
#define LB_GETTEXTLEN 0x18a
#define LB_SETITEMHEIGHT 0x1a0
#define LB_SETITEMDATA 0x19a
#define CB_ADDSTRING 0x143
#define CB_GETCURSEL 0x147
#define CB_SETCURSEL 0x14e
#define EM_LIMITTEXT 0xc5
#define SW_HIDE 0
#define SW_SHOWNORMAL 1
#define SW_MINIMIZE 6
#define SW_RESTORE 9
#define SW_SHOWNA 8
#define SWP_NOSIZE 1
#define SWP_NOMOVE 2
#define SWP_NOACTIVATE 0x10
#define SPI_GETWORKAREA 0x30
#define SPI_SETWORKAREA 0x2f
#define SM_CXSCREEN 0
#define SM_CYSCREEN 1
#define MA_NOACTIVATE 3
#define ODS_SELECTED 1
#define ODS_FOCUS 0x10
#define DT_CENTER 1
#define DT_VCENTER 4
#define DT_SINGLELINE 0x20
#define DT_END_ELLIPSIS 0x8000
#define DT_WORDBREAK 0x10
#define TRANSPARENT 1
#define COLOR_WINDOW 5
#define MB_OK 0
#define MB_ICONERROR 0x10
#define MB_ICONINFORMATION 0x40
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define FILE_ATTRIBUTE_NORMAL 0x80
#define INVALID_FILE_ATTRIBUTES 0xffffffffu
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define FILE_SHARE_READ 1
#define FILE_SHARE_WRITE 2
#define CREATE_ALWAYS 2
#define OPEN_EXISTING 3
#define OPEN_ALWAYS 4
#define FILE_END 2
#define HEAP_ZERO_MEMORY 8
#define STARTF_USESHOWWINDOW 1
#define CREATE_NEW_CONSOLE 0x10
#define KEYEVENTF_KEYUP 2
#define KEYEVENTF_UNICODE 4
#define INPUT_KEYBOARD 1
#define VK_BACK 8
#define VK_RETURN 13
#define VK_LEFT 0x25
#define VK_RIGHT 0x27
#define VK_UP 0x26
#define VK_DOWN 0x28
#define STD_OUTPUT_HANDLE ((DWORD)-11)

API void __stdcall ExitProcess(UINT);
API DWORD __stdcall GetLastError(void);
API void __stdcall SetLastError(DWORD);
API HMODULE __stdcall GetModuleHandleW(LPCWSTR);
API HMODULE __stdcall LoadLibraryW(LPCWSTR);
API FARPROC __stdcall GetProcAddress(HMODULE,LPCSTR);
API DWORD __stdcall GetModuleFileNameW(HMODULE,LPWSTR,DWORD);
API DWORD __stdcall GetSystemDirectoryW(LPWSTR,UINT);
API DWORD __stdcall GetTempPathW(DWORD,LPWSTR);
API DWORD __stdcall GetLogicalDriveStringsW(DWORD,LPWSTR);
API DWORD __stdcall GetFileAttributesW(LPCWSTR);
API HANDLE __stdcall FindFirstFileW(LPCWSTR,WIN32_FIND_DATAW *);
API BOOL __stdcall FindNextFileW(HANDLE,WIN32_FIND_DATAW *);
API BOOL __stdcall FindClose(HANDLE);
API HANDLE __stdcall CreateFileW(LPCWSTR,DWORD,DWORD,LPVOID,DWORD,DWORD,HANDLE);
API BOOL __stdcall ReadFile(HANDLE,LPVOID,DWORD,DWORD *,LPVOID);
API BOOL __stdcall WriteFile(HANDLE,LPCVOID,DWORD,DWORD *,LPVOID);
API DWORD __stdcall SetFilePointer(HANDLE,LONG,LONG *,DWORD);
API BOOL __stdcall CloseHandle(HANDLE);
API HANDLE __stdcall GetStdHandle(DWORD);
API LPWSTR __stdcall GetCommandLineW(void);
API HWND __stdcall GetConsoleWindow(void);
API BOOL __stdcall AttachConsole(DWORD);
API BOOL __stdcall FreeConsole(void);
API HANDLE __stdcall GetCurrentProcess(void);
API BOOL __stdcall CreateProcessW(LPCWSTR,LPWSTR,LPVOID,LPVOID,BOOL,DWORD,LPVOID,LPCWSTR,STARTUPINFOW *,PROCESS_INFORMATION *);
API HANDLE __stdcall GetProcessHeap(void);
API LPVOID __stdcall HeapAlloc(HANDLE,DWORD,SIZE_T);
API BOOL __stdcall HeapFree(HANDLE,DWORD,LPVOID);
API void __stdcall GetLocalTime(SYSTEMTIME *);
API DWORD __stdcall GetFirmwareEnvironmentVariableW(LPCWSTR,LPCWSTR,LPVOID,DWORD);
API void __stdcall OutputDebugStringW(LPCWSTR);

API WORD __stdcall RegisterClassW(const WNDCLASSW *);
API HWND __stdcall CreateWindowExW(DWORD,LPCWSTR,LPCWSTR,DWORD,INT,INT,INT,INT,HWND,HMENU,HINSTANCE,LPVOID);
API LRESULT __stdcall DefWindowProcW(HWND,UINT,WPARAM,LPARAM);
API BOOL __stdcall DestroyWindow(HWND);
API BOOL __stdcall ShowWindow(HWND,INT);
API BOOL __stdcall UpdateWindow(HWND);
API BOOL __stdcall MoveWindow(HWND,INT,INT,INT,INT,BOOL);
API BOOL __stdcall SetWindowPos(HWND,HWND,INT,INT,INT,INT,UINT);
API BOOL __stdcall GetClientRect(HWND,RECT *);
API BOOL __stdcall GetWindowRect(HWND,RECT *);
API BOOL __stdcall InvalidateRect(HWND,const RECT *,BOOL);
API BOOL __stdcall GetMessageW(MSG *,HWND,UINT,UINT);
API BOOL __stdcall TranslateMessage(const MSG *);
API LRESULT __stdcall DispatchMessageW(const MSG *);
API void __stdcall PostQuitMessage(INT);
API BOOL __stdcall PostMessageW(HWND,UINT,WPARAM,LPARAM);
API LRESULT __stdcall SendMessageW(HWND,UINT,WPARAM,LPARAM);
API LONG __stdcall SetWindowLongW(HWND,INT,LONG);
API LONG __stdcall GetWindowLongW(HWND,INT);
API BOOL __stdcall SetWindowTextW(HWND,LPCWSTR);
API INT __stdcall GetWindowTextW(HWND,LPWSTR,INT);
API HWND __stdcall GetForegroundWindow(void);
API BOOL __stdcall SetForegroundWindow(HWND);
API HWND __stdcall SetFocus(HWND);
API BOOL __stdcall IsWindow(HWND);
API BOOL __stdcall IsWindowVisible(HWND);
API BOOL __stdcall IsIconic(HWND);
API HWND __stdcall GetWindow(HWND,UINT);
API BOOL __stdcall EnumWindows(WNDENUMPROC,LPARAM);
API INT __stdcall GetClassNameW(HWND,LPWSTR,INT);
API DWORD __stdcall GetWindowThreadProcessId(HWND,DWORD *);
API BOOL __stdcall GetGUIThreadInfo(DWORD,GUITHREADINFO *);
API UINT __stdcall SendInput(UINT,INPUT *,INT);
API INT __stdcall GetSystemMetrics(INT);
API BOOL __stdcall SystemParametersInfoW(UINT,UINT,LPVOID,UINT);
API UINT_PTR __stdcall SetTimer(HWND,UINT_PTR,UINT,LPVOID);
API BOOL __stdcall KillTimer(HWND,UINT_PTR);
API HICON __stdcall LoadIconW(HINSTANCE,LPCWSTR);
API HCURSOR __stdcall LoadCursorW(HINSTANCE,LPCWSTR);
API BOOL __stdcall DrawIconEx(HDC,INT,INT,HICON,INT,INT,UINT,HBRUSH,UINT);
API HDC __stdcall BeginPaint(HWND,PAINTSTRUCT *);
API BOOL __stdcall EndPaint(HWND,const PAINTSTRUCT *);
API INT __stdcall FillRect(HDC,const RECT *,HBRUSH);
API INT __stdcall DrawTextW(HDC,LPCWSTR,INT,RECT *,UINT);
API INT __stdcall MessageBoxW(HWND,LPCWSTR,LPCWSTR,UINT);

API HBRUSH __stdcall CreateSolidBrush(COLORREF);
API HFONT __stdcall CreateFontW(INT,INT,INT,INT,INT,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCWSTR);
API HGDIOBJ __stdcall SelectObject(HDC,HGDIOBJ);
API BOOL __stdcall DeleteObject(HGDIOBJ);
API COLORREF __stdcall SetTextColor(HDC,COLORREF);
API INT __stdcall SetBkMode(HDC,INT);

void *memset(void *,int,SIZE_T);
void *memcpy(void *,const void *,SIZE_T);
SIZE_T wlen(LPCWSTR);
BOOL wcopy(LPWSTR,UINT,LPCWSTR);
BOOL wappend(LPWSTR,UINT,LPCWSTR);
BOOL wequal(LPCWSTR,LPCWSTR);
void log_event(LPCWSTR,DWORD);

#endif
