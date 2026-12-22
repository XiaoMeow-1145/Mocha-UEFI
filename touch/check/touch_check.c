/* Observe Windows pointer messages from the digitizer on the foreground window. */
#include "health.h"
#include "events.h"

enum { WM_POINTERUPDATE = 0x245, WM_POINTERDOWN = 0x246, WM_POINTERUP = 0x247,
       WM_POINTERCAPTURECHANGED = 0x24c, SM_DIGITIZER = 94, SM_MAXIMUMTOUCHES = 95,
       MAX_TRACE = 160 };

typedef struct { UINT device, origin; } MessageSource;
API BOOL __stdcall GetPointerInfo(UINT, MtPointerInfo *);
API BOOL __stdcall GetCurrentInputMessageSource(MessageSource *);
API BOOL __stdcall ScreenToClient(HWND, POINT *);
API BOOL __stdcall SetProcessDPIAware(void);
API HGDIOBJ __stdcall CreatePen(INT, INT, COLORREF);
API BOOL __stdcall Polyline(HDC, const POINT *, INT);
extern LPCWSTR log_filename;

static POINT trace[MAX_TRACE], start;
static UINT trace_head, trace_count, pointer_id, taps, drags, tick;
static UINT pointer_down, pointer_move, pointer_up, injected, unknown, other;
static UINT last_fw_tick, last_windows_tick;
static BOOL tracking, moved, cancelled;
static INT digitizer, max_touches;

static void add_point(POINT point)
{
    if (trace_count) {
        POINT last = trace[(trace_head + MAX_TRACE - 1) % MAX_TRACE];
        if (last.x == point.x && last.y == point.y) return;
    }
    trace[trace_head] = point;
    trace_head = (trace_head + 1) % MAX_TRACE;
    if (trace_count < MAX_TRACE) ++trace_count;
}

static void cancel_stroke(void)
{
    if (!tracking) return;
    check_log(L"POINTER_CANCEL", pointer_id);
    tracking = FALSE;
    cancelled = TRUE;
}

static void observe(HWND window, UINT message, UINT id)
{
    MtPointerInfo pointer;
    MessageSource source = {0};
    if (message == WM_POINTERCAPTURECHANGED) {
        if (id == pointer_id) cancel_stroke();
        return;
    }
    BOOL source_ok = GetCurrentInputMessageSource(&source);
    BOOL pointer_ok = GetPointerInfo(id, &pointer);
    BOOL matched = pointer_ok && pointer.pointerType == MT_PT_TOUCH && mocha_hid_handle(pointer.sourceDevice);
    int origin = pointer_origin(pointer_ok, pointer_ok ? pointer.pointerType : 0,
                                source_ok, source.device, source.origin, matched);
    if (origin != MOCHA_POINTER_HARDWARE) {
        if (origin == MOCHA_POINTER_INJECTED) ++injected;
        else if (origin == MOCHA_POINTER_UNKNOWN) ++unknown;
        else ++other;
        if (tracking && id == pointer_id) cancel_stroke();
        return;
    }
    if (message == WM_POINTERDOWN) ++pointer_down;
    else if (message == WM_POINTERUP) ++pointer_up;
    else ++pointer_move;
    if (pointer.pointerFlags & MT_CANCELED) {
        if (id == pointer_id) cancel_stroke();
        return;
    }
    POINT point = pointer.ptPixelLocation;
    if (!ScreenToClient(window, &point)) return;
    if (message == WM_POINTERDOWN) {
        if (tracking || !(pointer.pointerFlags & MT_INCONTACT)) return;
        tracking = TRUE;
        moved = cancelled = FALSE;
        trace_head = trace_count = 0;
        pointer_id = id;
        start = point;
        check_log(L"WINDOWS_PT_TOUCH_DOWN_ID", id);
    } else if (!tracking || id != pointer_id) {
        return;
    }
    if (message == WM_POINTERUPDATE) {
        if (!(pointer.pointerFlags & MT_INCONTACT)) return;
        INT dx = point.x - start.x, dy = point.y - start.y;
        if (!moved && (dx >= 12 || dx <= -12 || dy >= 12 || dy <= -12)) {
            moved = TRUE;
            check_log(L"WINDOWS_PT_TOUCH_DRAG_ID", id);
        }
    }
    add_point(point);
    if (message == WM_POINTERUP) {
        tracking = FALSE;
        if (moved) ++drags; else ++taps;
        check_log(moved ? L"WINDOWS_PT_TOUCH_DRAG_UP_ID" : L"WINDOWS_PT_TOUCH_TAP_UP_ID", id);
    }
}

static void fill(HDC dc, const RECT *rect, COLORREF color)
{
    HBRUSH brush = CreateSolidBrush(color);
    FillRect(dc, rect, brush);
    DeleteObject(brush);
}

static void label(HDC dc, INT x, INT y, INT right, INT pixels, INT weight, COLORREF color, LPCWSTR text)
{
    HFONT font = CreateFontW(-pixels, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, L"Tahoma");
    HGDIOBJ old = SelectObject(dc, font);
    RECT area = { x, y, right, y + pixels * 2 };
    SetTextColor(dc, color);
    DrawTextW(dc, text, -1, &area, DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(dc, old);
    DeleteObject(font);
}

static void draw_frame(HDC dc, RECT area, const RECT *dirty)
{
    WCHAR title[96], stats[144], raw[144], pointer[144], excluded[144];
    INT scale = area.right / 49;
    if (scale > area.bottom / 28) scale = area.bottom / 28;
    if (scale < 11) scale = 11;
    if (scale > 38) scale = 38;
    INT margin = scale, y = margin;
    COLORREF ink = RGB(228, 237, 241), muted = RGB(175, 193, 201), accent = RGB(111, 226, 196);
    fill(dc, dirty, RGB(19, 33, 42));
    SetBkMode(dc, TRANSPARENT);
    if (trace_count) {
        UINT first = (trace_head + MAX_TRACE - trace_count) % MAX_TRACE;
        HGDIOBJ pen = CreatePen(0, scale / 3, accent), old = SelectObject(dc, pen);
        UINT tail = MAX_TRACE - first;
        if (tail > trace_count) tail = trace_count;
        if (tail > 1) Polyline(dc, trace + first, (INT)tail);
        if (tail < trace_count) {
            POINT seam[2] = {trace[MAX_TRACE - 1], trace[0]};
            Polyline(dc, seam, 2);
            if (trace_count - tail > 1) Polyline(dc, trace, (INT)(trace_count - tail));
        }
        SelectObject(dc, old);
        DeleteObject(pen);
        POINT last = trace[(trace_head + MAX_TRACE - 1) % MAX_TRACE];
        RECT dot = {last.x - 5, last.y - 5, last.x + 6, last.y + 6};
        fill(dc, &dot, accent);
    }
    wsprintfW(title, L"Touch check R6    %u s", tick);
    label(dc, margin, y, area.right-margin, scale*3/2, 600, ink, title);
    y += scale*2;
    wsprintfW(stats, L"Completed taps   %u       Completed drags   %u       %s", taps, drags,
              tracking ? (moved ? L"dragging" : L"contact") : (cancelled ? L"cancelled" : L"ready for tap and drag"));
    wsprintfW(raw, L"Mocha raw HID %u   tip/lift %u/%u   other %u   raw error %u", raw_reports,
              raw_tip, raw_lift, raw_unmatched, raw_error);
    wsprintfW(pointer, L"Mocha PT_TOUCH D/M/U %u/%u/%u   digitizer %X   max touches %d",
              pointer_down, pointer_move, pointer_up, (UINT)digitizer, max_touches);
    wsprintfW(excluded, L"Excluded injected %u   unknown %u   other %u   FW/Windows age %u/%u s",
              injected, unknown, other, tick - last_fw_tick, tick - last_windows_tick);
    LPCWSTR lines[] = {stats, health.fw[0] ? health.fw : L"Firmware read pending...",
        health.bus, health.before, health.after, health.probe, health.runtime,
        health.pnp[0] ? health.pnp : L"PnP enumeration pending...", health.driver, health.samples, health.edges,
        health.vhf, raw, pointer, excluded, L"Tap once and lift. Drag a finger across the screen and lift."};
    for (UINT i = 0; i < COUNT(lines); ++i) {
        if (!*lines[i]) continue;
        label(dc, margin, y, area.right - margin, scale, i == 0 ? 600 : 400,
              i == 0 ? accent : i < 12 ? ink : muted, lines[i]);
        y += scale * 3 / 2;
    }
}

API HDC __stdcall CreateCompatibleDC(HDC);
API HGDIOBJ __stdcall CreateCompatibleBitmap(HDC, INT, INT);
API BOOL __stdcall DeleteDC(HDC);
API BOOL __stdcall BitBlt(HDC, INT, INT, INT, INT, HDC, INT, INT, DWORD);

static struct {
    HDC dc;
    HGDIOBJ bitmap, original;
    INT width, height;
} frame;

static void release_frame(void)
{
    if (frame.original) SelectObject(frame.dc, frame.original);
    if (frame.bitmap) DeleteObject(frame.bitmap);
    if (frame.dc) DeleteDC(frame.dc);
    memset(&frame, 0, sizeof(frame));
}

static BOOL prepare_frame(HDC screen, INT width, INT height)
{
    if (frame.dc && frame.width == width && frame.height == height) return TRUE;
    release_frame();
    frame.dc = CreateCompatibleDC(screen);
    if (frame.dc) frame.bitmap = CreateCompatibleBitmap(screen, width, height);
    if (frame.bitmap) frame.original = SelectObject(frame.dc, frame.bitmap);
    if (!frame.original) {
        release_frame();
        return FALSE;
    }
    frame.width = width;
    frame.height = height;
    return TRUE;
}

static void paint(HWND window)
{
    PAINTSTRUCT ps;
    RECT area;
    HDC screen = BeginPaint(window, &ps);
    if (GetClientRect(window, &area) && area.right > 0 && area.bottom > 0) {
        RECT dirty = ps.rcPaint;
        INT width = dirty.right - dirty.left, height = dirty.bottom - dirty.top;
        if (width > 0 && height > 0) {
            BOOL copied = FALSE;
            if (prepare_frame(screen, area.right, area.bottom)) {
                /* Preserve the previous photographable frame while composing the next.
                 * Coordinates always refer to the full client, including partial exposes. */
                draw_frame(frame.dc, area, &dirty);
                copied = BitBlt(screen, dirty.left, dirty.top, width, height,
                                frame.dc, dirty.left, dirty.top, 0x00cc0020); /* SRCCOPY */
            }
            if (!copied) draw_frame(screen, area, &dirty);
        }
    }
    EndPaint(window, &ps);
}

static LRESULT __stdcall messages(HWND window, UINT message, WPARAM w, LPARAM l)
{
    switch (message) {
    case WM_CREATE:
        start_raw(window);
        refresh_health(window, 0);
        SetTimer(window, 1, 1000, NULL);
        return 0;
    case WM_HEALTH_READY:
        complete_health(w);
        if (w) last_windows_tick = tick; else last_fw_tick = tick;
        /* Each worker publishes independently. The one-second UI timer presents both. */
        return 0;
    case 0xff: /* WM_INPUT: DefWindowProc releases foreground raw input */
        observe_raw((HANDLE)(UINT_PTR)l);
        return DefWindowProcW(window, message, w, l);
    case WM_TIMER:
        ++tick;
        digitizer = GetSystemMetrics(SM_DIGITIZER);
        max_touches = GetSystemMetrics(SM_MAXIMUMTOUCHES);
        refresh_health(window, tick);
        if (!(tick % 10)) {
            check_log(L"SM_DIGITIZER", (DWORD)digitizer);
            check_log(L"WINDOWS_RAW_HID", raw_reports);
            check_log(L"WINDOWS_RAW_TIP", raw_tip);
            check_log(L"WINDOWS_RAW_LIFT", raw_lift);
            check_log(L"WINDOWS_POINTER_INJECTED", injected);
            check_log(L"WINDOWS_POINTER_UNKNOWN", unknown);
            check_log(L"WINDOWS_POINTER_OTHER", other);
            check_log(L"WINDOWS_COMPLETED_TAPS", taps);
            check_log(L"WINDOWS_COMPLETED_DRAGS", drags);
        }
        InvalidateRect(window, NULL, FALSE);
        return 0;
    case WM_POINTERDOWN: case WM_POINTERUPDATE: case WM_POINTERUP: case WM_POINTERCAPTURECHANGED:
        observe(window, message, LOWORD(w));
        InvalidateRect(window, NULL, FALSE);
        return 0;
    case WM_PAINT:
        paint(window);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_DESTROY:
        release_frame();
        cancel_stroke();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

void mainCRTStartup(void)
{
    log_filename = L"MochaTouchCheck.log";
    check_log(L"TOUCH_CHECK_START", 1);
    (void)SetProcessDPIAware();
    digitizer = GetSystemMetrics(SM_DIGITIZER);
    max_touches = GetSystemMetrics(SM_MAXIMUMTOUCHES);
    check_log(L"SM_DIGITIZER", (DWORD)digitizer);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = messages;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    wc.lpszClassName = L"MochaTouchCheck";
    if (!RegisterClassW(&wc)) ExitProcess(1);
    HWND window = CreateWindowExW(0, wc.lpszClassName, L"Mocha touch check", WS_OVERLAPPEDWINDOW,
        0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);
    if (!window) ExitProcess(2);
    ShowWindow(window, 3); /* SW_SHOWMAXIMIZED */
    UpdateWindow(window);
    MSG msg;
    INT result;
    while ((result = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ExitProcess(result < 0 ? 3 : 0);
}
