/* A docked touch keyboard that types into the cmd.exe console of the RAM PE.
   It never takes activation: touches arrive as WM_POINTER messages on this
   topmost window and are written to the parent console input buffer. */
#include "../../desktop/win32.h"

#define WM_POINTERUPDATE 0x245
#define WM_POINTERDOWN 0x246
#define WM_POINTERUP 0x247
#define WM_POINTERCAPTURECHANGED 0x24c
#define WM_LBUTTONDOWN 0x201
#define WM_LBUTTONUP 0x202
#define WM_MOUSEACTIVATE 0x21
#define MA_NOACTIVATE 3
#define HWND_TOP ((HWND)0)
#define SWP_SHOWWINDOW 0x0040

typedef struct {
    UINT pointerType, pointerId, frameId, pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation, ptHimetricLocation, ptPixelLocationRaw, ptHimetricLocationRaw;
    DWORD dwTime;
    UINT historyCount;
    INT inputData;
    DWORD dwKeyStates;
    unsigned long long performanceCount;
    INT buttonChangeType;
} MtPointerInfo;

typedef struct {
    BOOL down;
    WORD repeat, vk, scan;
    union { WCHAR unicode; char ascii; } ch;
    DWORD control;
} KeyEvent;

typedef struct {
    WORD type;
    union { KeyEvent key; BYTE padding[16]; } event;
} InputRecord;

enum { ROWS = 6, KEY_SHIFT = 200, KEY_SPACE = 201, KEY_EVENT = 1, PT_TOUCH = 2 };

_Static_assert(sizeof(KeyEvent) == 16, "KEY_EVENT_RECORD ABI");
_Static_assert(sizeof(InputRecord) == 20, "INPUT_RECORD ABI");
_Static_assert(sizeof(MtPointerInfo) == 88, "POINTER_INFO ABI");
_Static_assert(__builtin_offsetof(MtPointerInfo, ptPixelLocation) == 24, "pointer pixel offset");

API BOOL __stdcall GetPointerInfo(UINT, MtPointerInfo *);
API BOOL __stdcall ScreenToClient(HWND, POINT *);
API BOOL __stdcall SetProcessDPIAware(void);
API BOOL __stdcall WriteConsoleInputW(HANDLE, const InputRecord *, DWORD, DWORD *);
extern LPCWSTR log_filename;

static const WCHAR *const letters[4] = {
    L"1234567890-=", L"qwertyuiop[]", L"asdfghjkl;'\\", L"zxcvbnm,./_%"
};
static const WCHAR *const macroLabels[5] = { L"NCPU", L"GPU", L"CLS", L"BKSP", L"ENTER" };
static const WCHAR *const macroHints[5] = { L"echo cpu count", L"gpu acpi id",
                                            L"clear screen", L"delete char", L"run command" };

static HFONT keyFont, hintFont;
static HBRUSH backBrush, keyBrush, activeBrush;
static HANDLE console;
static BOOL consoleReady, shifted, tracking, havePointer;
static UINT activeId;
static INT pressedKey = -1;

static void emit(WORD vk, WCHAR ch);
static void press(INT key);

static int key_at(HWND window, INT x, INT y)
{
    RECT area;
    INT unit;
    if (!GetClientRect(window, &area) || area.right <= 0 || area.bottom <= 0) return -1;
    unit = area.bottom / ROWS;
    if (unit <= 0 || x < 0 || x >= area.right || y < 0 || y >= area.bottom) return -1;
    INT row = y / unit;
    if (row == 0) {
        INT slot = x * 5 / area.right;
        if (slot < 0) slot = 0;
        if (slot > 4) slot = 4;
        return slot;
    }
    if (row == 5) return (x < area.right / 12) ? KEY_SHIFT : KEY_SPACE;
    INT slot = x * 12 / area.right;
    if (slot < 0) slot = 0;
    if (slot > 11) slot = 11;
    return 100 + (row - 1) * 12 + slot;
}

static void paint(HWND window)
{
    PAINTSTRUCT ps;
    RECT area;
    HDC dc = BeginPaint(window, &ps);
    if (!GetClientRect(window, &area) || area.right <= 0 || area.bottom <= 0) {
        EndPaint(window, &ps);
        return;
    }
    INT unit = area.bottom / ROWS;
    RECT whole = { 0, 0, area.right, area.bottom };
    FillRect(dc, &whole, backBrush);
    SetBkMode(dc, TRANSPARENT);
    for (INT row = 0; row < ROWS; ++row) {
        INT count = row == 0 ? 5 : row == 5 ? 2 : 12;
        for (INT slot = 0; slot < count; ++slot) {
            INT id, left, right;
            if (row == 0) {
                id = slot;
                left = slot * area.right / 5;
                right = (slot + 1) * area.right / 5;
            } else if (row == 5) {
                if (slot == 0) { id = KEY_SHIFT; left = 0; right = area.right / 12; }
                else { id = KEY_SPACE; left = area.right / 12; right = area.right; }
            } else {
                id = 100 + (row - 1) * 12 + slot;
                left = slot * area.right / 12;
                right = (slot + 1) * area.right / 12;
            }
            RECT cell = { left + 3, row * unit + 3, right - 3, (row + 1) * unit - 3 };
            BOOL active = pressedKey == id || (id == KEY_SHIFT && shifted);
            FillRect(dc, &cell, active ? activeBrush : keyBrush);
            SetTextColor(dc, active ? RGB(8, 22, 28) : RGB(235, 242, 245));
            if (row == 0) {
                RECT top = cell, bottom = cell;
                top.bottom = cell.top + unit * 3 / 5;
                bottom.top = cell.top + unit * 3 / 5;
                SelectObject(dc, keyFont);
                DrawTextW(dc, macroLabels[slot], -1, &top, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                SelectObject(dc, hintFont);
                DrawTextW(dc, macroHints[slot], -1, &bottom,
                          DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            } else if (row == 5) {
                SelectObject(dc, keyFont);
                DrawTextW(dc, slot == 0 ? L"Shift" : L"Space", -1, &cell,
                          DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            } else {
                WCHAR text[2] = { letters[row - 1][slot], 0 };
                if (shifted && text[0] >= L'a' && text[0] <= L'z') text[0] -= 32;
                SelectObject(dc, keyFont);
                DrawTextW(dc, text, -1, &cell, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }
        }
    }
    EndPaint(window, &ps);
}

static void append_key(InputRecord *records, DWORD *count, WORD vk, WCHAR ch)
{
    InputRecord *down = &records[*count], *up = &records[*count + 1];
    memset(down, 0, 2 * sizeof(InputRecord));
    down->type = up->type = KEY_EVENT;
    down->event.key.down = TRUE;
    up->event.key.down = FALSE;
    down->event.key.repeat = up->event.key.repeat = 1;
    down->event.key.vk = up->event.key.vk = vk;
    down->event.key.ch.unicode = up->event.key.ch.unicode = ch;
    *count += 2;
}

static void emit_console(WORD vk, WCHAR ch)
{
    InputRecord records[4];
    DWORD count = 0, written = 0;
    append_key(records, &count, vk, ch);
    if (!WriteConsoleInputW(console, records, count, &written))
        log_event(L"KEYBOARD_CONSOLE_WRITE_ERROR", GetLastError());
}

static void emit_input(WORD vk, WCHAR ch)
{
    INPUT inputs[2];
    memset(inputs, 0, sizeof(inputs));
    inputs[0].type = inputs[1].type = INPUT_KEYBOARD;
    if (vk) {
        inputs[0].u.key.vk = inputs[1].u.key.vk = vk;
    } else {
        inputs[0].u.key.scan = inputs[1].u.key.scan = ch;
        inputs[0].u.key.flags = KEYEVENTF_UNICODE;
        inputs[1].u.key.flags = KEYEVENTF_UNICODE;
    }
    inputs[1].u.key.flags |= KEYEVENTF_KEYUP;
    if (SendInput(2, inputs, sizeof(INPUT)) != 2)
        log_event(L"KEYBOARD_SENDINPUT_ERROR", GetLastError());
}

static void emit(WORD vk, WCHAR ch)
{
    if (consoleReady) emit_console(vk, ch);
    else emit_input(vk, ch);
}

static void type_text(LPCWSTR text)
{
    if (!consoleReady) {
        for (; *text; ++text) emit(0, *text);
        return;
    }
    InputRecord records[512];
    DWORD count = 0, written = 0;
    for (; *text; ++text) {
        if (count + 2 > 512) break;
        append_key(records, &count, *text == L'\r' ? VK_RETURN : 0, *text);
    }
    if (count && !WriteConsoleInputW(console, records, count, &written))
        log_event(L"KEYBOARD_CONSOLE_WRITE_ERROR", GetLastError());
}

static void press(INT key)
{
    if (key < 0) return;
    if (key == KEY_SHIFT) { shifted = !shifted; return; }
    if (key == KEY_SPACE) { emit(0, L' '); return; }
    if (key < 5) {
        switch (key) {
        case 0: type_text(L"echo %NUMBER_OF_PROCESSORS%\r"); break;
        case 1: type_text(L"reg query HKLM\\SYSTEM\\CurrentControlSet\\Enum\\ACPI /s /f MOCH0016\r"); break;
        case 2: type_text(L"cls\r"); break;
        case 3: emit(VK_BACK, 0); break;
        default: emit(VK_RETURN, L'\r'); break;
        }
        return;
    }
    INT index = key - 100;
    INT row = index / 12, slot = index % 12;
    if (row < 0 || row > 3) return;
    WCHAR ch = letters[row][slot];
    if (shifted && ch >= L'a' && ch <= L'z') ch -= 32;
    emit(0, ch);
}

static void pointer_event(HWND window, UINT message, UINT id)
{
    if (message == WM_POINTERCAPTURECHANGED) {
        tracking = FALSE;
        pressedKey = -1;
        InvalidateRect(window, NULL, FALSE);
        return;
    }
    MtPointerInfo info;
    if (!GetPointerInfo(id, &info) || info.pointerType != PT_TOUCH) return;
    havePointer = TRUE;
    POINT point = info.ptPixelLocation;
    if (!ScreenToClient(window, &point)) return;
    INT key = key_at(window, point.x, point.y);
    if (message == WM_POINTERDOWN) {
        if (tracking) return;
        tracking = TRUE;
        activeId = id;
        pressedKey = key;
        InvalidateRect(window, NULL, FALSE);
    } else if (tracking && id == activeId) {
        if (message == WM_POINTERUP) {
            tracking = FALSE;
            if (key == pressedKey) press(key);
            pressedKey = -1;
        } else if (key != pressedKey) {
            pressedKey = key;
        }
        InvalidateRect(window, NULL, FALSE);
    }
}

static void mouse_event(HWND window, UINT message, LPARAM position)
{
    if (havePointer) return;
    INT key = key_at(window, (INT)(short)LOWORD(position), (INT)(short)HIWORD(position));
    if (message == WM_LBUTTONDOWN) {
        tracking = TRUE;
        pressedKey = key;
        InvalidateRect(window, NULL, FALSE);
    } else if (tracking) {
        tracking = FALSE;
        if (key == pressedKey) press(key);
        pressedKey = -1;
        InvalidateRect(window, NULL, FALSE);
    }
}

static LRESULT __stdcall messages(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_PAINT:
        paint(window);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
    case WM_POINTERDOWN: case WM_POINTERUPDATE: case WM_POINTERUP: case WM_POINTERCAPTURECHANGED:
        pointer_event(window, message, LOWORD(wparam));
        return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONUP:
        mouse_event(window, message, lparam);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static BOOL open_console(void)
{
    if (!GetConsoleWindow() && !AttachConsole((DWORD)-1)) return FALSE;
    console = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    return console != INVALID_HANDLE_VALUE;
}

void mainCRTStartup(void)
{
    log_filename = L"MochaTouchKeyboard.log";
    log_event(L"TOUCH_KEYBOARD_START", 1);
    SetProcessDPIAware();
    consoleReady = open_console();
    log_event(L"TOUCH_KEYBOARD_CONSOLE", consoleReady ? 1 : 0);
    INT width = GetSystemMetrics(SM_CXSCREEN), height = GetSystemMetrics(SM_CYSCREEN);
    if (width <= 0 || height <= 0) ExitProcess(1);
    INT unit = width / 12;
    if (unit < 16) unit = 16;
    if (unit * ROWS > height / 2) unit = height / 2 / ROWS;
    INT keyboardHeight = unit * ROWS, keyboardTop = height - keyboardHeight;

    backBrush = CreateSolidBrush(RGB(16, 24, 32));
    keyBrush = CreateSolidBrush(RGB(44, 62, 74));
    activeBrush = CreateSolidBrush(RGB(111, 226, 196));
    keyFont = CreateFontW(-(unit * 2 / 5), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, L"Tahoma");
    hintFont = CreateFontW(-(unit / 4), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, L"Tahoma");
    if (!backBrush || !keyBrush || !activeBrush || !keyFont || !hintFont)
        ExitProcess(2);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = messages;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MochaTouchKeyboard";
    if (!RegisterClassW(&wc)) ExitProcess(3);
    HWND window = CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                                  wc.lpszClassName, L"Mocha touch keyboard", WS_POPUP,
                                  0, keyboardTop, width, keyboardHeight,
                                  NULL, NULL, wc.hInstance, NULL);
    if (!window) ExitProcess(4);

    HWND consoleWindow = GetConsoleWindow();
    if (consoleWindow) {
        ShowWindow(consoleWindow, SW_RESTORE);
        if (!MoveWindow(consoleWindow, 0, 0, width, keyboardTop, TRUE))
            log_event(L"KEYBOARD_CONSOLE_MOVE_ERROR", GetLastError());
    }
    SetWindowPos(window, HWND_TOPMOST, 0, keyboardTop, width, keyboardHeight,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
    ShowWindow(window, SW_SHOWNA);
    UpdateWindow(window);
    log_event(L"TOUCH_KEYBOARD_SHOWN", (DWORD)keyboardHeight);

    MSG msg;
    INT result;
    while ((result = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ExitProcess(result < 0 ? 5 : 0);
}
