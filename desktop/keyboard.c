/* A nonactivating window draws keys and injects real Win32 keyboard input. */
#define WM_LBUTTONUP 0x202
#define VK_CONTROL 0x11
#define VK_TAB 9
#define VK_ESCAPE 0x1b
#define VK_HOME 0x24
#define VK_END 0x23

static BOOL shifted, controlled;
static const WCHAR keyRows[4][13] = {
    L"1234567890-=", L"qwertyuiop[]", L"asdfghjkl;'\\", L"zxcvbnm,./:_"
};

static WCHAR key_character(int row, int column) {
    WCHAR key = keyRows[row][column];
    if (!shifted) return key;
    if (key >= L'a' && key <= L'z') return key - L'a' + L'A';
    LPCWSTR plain = L"1234567890-=[];'\\,./";
    LPCWSTR upper = L"!@#$%^&*()_+{}:\"|<>?";
    for (int index = 0; plain[index]; ++index) if (key == plain[index]) return upper[index];
    return key;
}

static void inject_key(WORD key, BOOL unicode) {
    INPUT inputs[4];
    UINT count = 0;
    memset(inputs, 0, sizeof(inputs));
    if (keyboardRecipient && IsWindow(keyboardRecipient)) SetForegroundWindow(keyboardRecipient);
    if (controlled) {
        inputs[count].type = INPUT_KEYBOARD;
        inputs[count++].u.key.vk = VK_CONTROL;
        unicode = FALSE;
        if (key >= L'a' && key <= L'z') key = key - L'a' + L'A';
    }
    inputs[count].type = INPUT_KEYBOARD;
    if (unicode) {
        inputs[count].u.key.scan = key;
        inputs[count].u.key.flags = KEYEVENTF_UNICODE;
    } else inputs[count].u.key.vk = key;
    ++count;
    inputs[count] = inputs[count - 1];
    inputs[count++].u.key.flags |= KEYEVENTF_KEYUP;
    if (controlled) {
        inputs[count].type = INPUT_KEYBOARD;
        inputs[count].u.key.vk = VK_CONTROL;
        inputs[count++].u.key.flags = KEYEVENTF_KEYUP;
    }
    UINT sent = SendInput(count, inputs, sizeof(INPUT));
    if (sent != count) log_event(L"KEYBOARD_SENDINPUT_ERROR", GetLastError());
    else log_event(L"KEYBOARD_INPUT_SENT", key);
    controlled = FALSE;
}

static void keyboard_paint(HWND window) {
    static LPCWSTR special[] = { L"Shift", L"Ctrl", L"Tab", L"Esc", L"Home", L"End", L"Left", L"Up", L"Down", L"Right", L"Back", L"Enter" };
    static LPCWSTR bottom[] = { L"Space", L"Backspace", L"Enter", L"Hide" };
    PAINTSTRUCT paint;
    HDC dc = BeginPaint(window, &paint);
    RECT area;
    GetClientRect(window, &area);
    FillRect(dc, &area, barBrush);
    SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    for (int row = 0; row < 6; ++row) {
        int columns = row == 5 ? 4 : 12;
        for (int column = 0; column < columns; ++column) {
            RECT cell = { column * area.right / columns + 2, row * unit + 2,
                          (column + 1) * area.right / columns - 2, (row + 1) * unit - 2 };
            BOOL active = row == 4 && ((column == 0 && shifted) || (column == 1 && controlled));
            FillRect(dc, &cell, active ? selectedBrush : buttonBrush);
            WCHAR letter[] = { 0, 0 };
            LPCWSTR text;
            if (row < 4) { letter[0] = key_character(row, column); text = letter; }
            else text = row == 4 ? special[column] : bottom[column];
            DrawTextW(dc, text, -1, &cell, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }
    EndPaint(window, &paint);
}

static LRESULT __stdcall keyboard_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_PAINT: keyboard_paint(window); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_LBUTTONUP: {
        RECT area;
        GetClientRect(window, &area);
        int x = (short)LOWORD(lparam), y = (short)HIWORD(lparam);
        if (x < 0 || x >= area.right || y < 0 || y >= 6 * unit) return 0;
        int row = y / unit, column = x * (row == 5 ? 4 : 12) / area.right;
        static const WORD specials[] = { 0, 0, VK_TAB, VK_ESCAPE, VK_HOME, VK_END, VK_LEFT, VK_UP, VK_DOWN, VK_RIGHT, VK_BACK, VK_RETURN };
        if (row < 4) inject_key(key_character(row, column), TRUE);
        else if (row == 4) {
            if (column == 0) shifted = !shifted;
            else if (column == 1) controlled = !controlled;
            else inject_key(specials[column], FALSE);
        } else {
            if (column == 3) ShowWindow(window, SW_HIDE);
            else if (column == 0) inject_key(L' ', TRUE);
            else inject_key(column == 1 ? VK_BACK : VK_RETURN, FALSE);
        }
        InvalidateRect(window, NULL, FALSE);
        return 0;
    }
    case WM_CLOSE: ShowWindow(window, SW_HIDE); return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static void toggle_keyboard(void) {
    BOOL show = !IsWindowVisible(keyboard);
    HWND current = GetForegroundWindow();
    if (show && current != desktop && current != taskbar && current != startMenu && current != keyboard)
        keyboardRecipient = current;
    ShowWindow(keyboard, show ? SW_SHOWNA : SW_HIDE);
    log_event(L"KEYBOARD_VISIBLE", show);
}
