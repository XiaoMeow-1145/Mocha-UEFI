#include "touch_status.c"

static TouchStatus touchStatus;
static char touchLogBytes[TOUCH_LOG_LIMIT];

static RECT touch_status_area(void) {
    RECT area = { unit, 7 * unit, width - unit, 10 * unit };
    return area;
}

static void update_touch_status(void) {
    TouchStatus next;
    WCHAR path[300];
    DWORD bytes = 0, length = GetTempPathW(260, path);
    touch_status_reset(&next);
    if (!length || length >= 260 || (path[0] != 'X' && path[0] != 'x') ||
        path[1] != ':' || path[2] != '\\' || !wappend(path, 300, L"mocha-touch.log")) {
        touch_text_copy(next.result, sizeof(next.result), "Touch log unavailable  TEMP requires X: RAM disk");
    } else {
        HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE) {
            touch_status_error(&next, "LOG_OPEN_ERROR", GetLastError());
        } else {
            if (ReadFile(file, touchLogBytes, sizeof(touchLogBytes), &bytes, NULL))
                touch_status_parse(&next, touchLogBytes, bytes);
            else
                touch_status_error(&next, "LOG_READ_ERROR", GetLastError());
            CloseHandle(file);
        }
    }
    if (touch_text_equal(touchStatus.source, next.source) &&
        touch_text_equal(touchStatus.backend, next.backend) &&
        touch_text_equal(touchStatus.result, next.result)) return;
    touchStatus = next;
    RECT area = touch_status_area();
    InvalidateRect(desktop, &area, FALSE);
    log_event(L"TOUCH_STATUS_REFRESHED", bytes);
    log_event(L"TOUCH_STATUS_LAST_VALUE", next.last_value);
}

static void paint_touch_status(HDC dc) {
    const char *lines[] = { touchStatus.source, touchStatus.backend, touchStatus.result };
    RECT area = touch_status_area();
    for (unsigned row = 0; row < 3; ++row) {
        WCHAR text[160];
        unsigned at = 0;
        while (lines[row][at] && at + 1 < sizeof(text) / sizeof(text[0])) {
            text[at] = (BYTE)lines[row][at];
            ++at;
        }
        text[at] = 0;
        RECT line = { area.left, area.top + row * unit, area.right, area.top + (row + 1) * unit };
        DrawTextW(dc, text, -1, &line, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    }
}
