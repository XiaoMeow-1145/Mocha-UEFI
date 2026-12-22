#include "win32.h"

#define ID_FILES 1001
#define ID_NOTEPAD 1002
#define ID_CMD 1003
#define ID_ABOUT 1004
#define ID_START 1101
#define ID_KEYBOARD 1102
#define ID_SWITCH 1103
#define ID_WINDOWS 1104
#define ID_TASK_BASE 1200
#define MAX_TASKS 32
#define BAR_TASKS 8
#define LB_GETITEMDATA 0x199

static HINSTANCE instance;
static HWND desktop, taskbar, startMenu, keyboard, windowList, clockLabel;
static HWND taskButtons[BAR_TASKS], tasks[MAX_TASKS], keyboardRecipient;
static int taskCount, width, height, unit, barHeight;
static HFONT font, headingFont;
static HBRUSH desktopBrush, barBrush, buttonBrush, selectedBrush, whiteBrush;
static HICON applicationIcon;

static HWND control(HWND parent, LPCWSTR className, LPCWSTR text, DWORD style, UINT id) {
    HWND result = CreateWindowExW(0, className, text, WS_CHILD | WS_VISIBLE | style,
                                  0, 0, 1, 1, parent, (HMENU)id, instance, NULL);
    if (result) SendMessageW(result, WM_SETFONT, (WPARAM)font, TRUE);
    return result;
}

static HWND button(HWND parent, LPCWSTR text, UINT id) {
    return control(parent, L"BUTTON", text, BS_OWNERDRAW | WS_TABSTOP, id);
}

static void error_message(HWND owner, LPCWSTR operation, DWORD error) {
    WCHAR message[220];
    const WCHAR digits[] = L"0123456789abcdef";
    wcopy(message, 220, operation);
    wappend(message, 220, L"\r\nWindows error 0x");
    UINT used = wlen(message);
    for (int shift = 28; shift >= 0; shift -= 4) message[used++] = digits[(error >> shift) & 15];
    message[used] = 0;
    MessageBoxW(owner, message, L"Mocha PE desktop", MB_OK | MB_ICONERROR);
}

static BOOL launch(LPCWSTR filename, LPCWSTR argument, BOOL console) {
    WCHAR executable[300], command[1300];
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    memset(&startup, 0, sizeof(startup));
    memset(&process, 0, sizeof(process));
    startup.cb = sizeof(startup);
    UINT length = GetSystemDirectoryW(executable, 300);
    if (!length || length >= 300 || !wappend(executable, 300, L"\\") ||
        !wappend(executable, 300, filename)) return FALSE;
    wcopy(command, 1300, L"\"");
    wappend(command, 1300, executable);
    wappend(command, 1300, L"\"");
    if (console) wappend(command, 1300, L" /k");
    if (argument && (!wappend(command, 1300, L" \"") || !wappend(command, 1300, argument) ||
                     !wappend(command, 1300, L"\""))) {
        error_message(desktop, L"The application path is too long.", 206);
        return FALSE;
    }
    if (!CreateProcessW(executable, command, NULL, NULL, FALSE,
                        console ? CREATE_NEW_CONSOLE : 0, NULL, NULL, &startup, &process)) {
        DWORD error = GetLastError();
        log_event(L"APP_CREATEPROCESS_FAILED", error);
        error_message(desktop, L"Windows could not start the application.", error);
        return FALSE;
    }
    log_event(console ? L"CMD_PROCESS_STARTED" : L"NOTEPAD_PROCESS_STARTED", process.processId);
    CloseHandle(process.thread);
    CloseHandle(process.process);
    return TRUE;
}

static void draw_button(const DRAWITEMSTRUCT *item) {
    WCHAR title[160];
    RECT text = item->rect;
    BOOL active = (item->state & ODS_SELECTED) != 0;
    if (item->id >= ID_TASK_BASE && item->id < ID_TASK_BASE + BAR_TASKS) {
        UINT index = item->id - ID_TASK_BASE;
        active = index < (UINT)taskCount && tasks[index] == GetForegroundWindow();
    }
    FillRect(item->dc, &item->rect, active ? selectedBrush : buttonBrush);
    SetBkMode(item->dc, TRANSPARENT);
    SetTextColor(item->dc, RGB(255, 255, 255));
    SelectObject(item->dc, font);
    GetWindowTextW(item->hwnd, title, 160);
    RECT window;
    GetWindowRect(item->hwnd, &window);
    if (item->id >= ID_FILES && item->id <= ID_ABOUT && window.bottom - window.top >= 3 * unit) {
        DrawIconEx(item->dc, (item->rect.right - unit) / 2, unit / 3,
                   applicationIcon, unit, unit, 0, NULL, 3);
        text.top += unit + unit / 2;
    }
    text.left += unit / 6;
    text.right -= unit / 6;
    DrawTextW(item->dc, title, -1, &text, DT_CENTER | DT_VCENTER | DT_WORDBREAK | DT_END_ELLIPSIS);
}

static BOOL task_window(HWND window) {
    WCHAR title[160];
    return window != desktop && window != taskbar && window != startMenu && window != keyboard &&
           IsWindow(window) && IsWindowVisible(window) && !GetWindow(window, GW_OWNER) &&
           !(GetWindowLongW(window, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) && GetWindowTextW(window, title, 160);
}

static BOOL __stdcall collect_window(HWND window, LPARAM unused) {
    (void)unused;
    if (taskCount >= MAX_TASKS || !task_window(window)) return TRUE;
    for (int index = 0; index < taskCount; ++index) if (tasks[index] == window) return TRUE;
    tasks[taskCount++] = window;
    return TRUE;
}

static void activate_window(HWND target) {
    if (!IsWindow(target)) return;
    if (IsIconic(target)) ShowWindow(target, SW_RESTORE);
    SetForegroundWindow(target);
    keyboardRecipient = target;
    log_event(L"WINDOW_SWITCHED", (DWORD)target);
}

static void update_tasks(void) {
    WCHAR title[160], previous[160], time[8];
    SYSTEMTIME now;
    HWND foreground = GetForegroundWindow();
    if (foreground && foreground != desktop && foreground != taskbar &&
        foreground != startMenu && foreground != keyboard) keyboardRecipient = foreground;
    int kept = 0;
    for (int index = 0; index < taskCount; ++index)
        if (task_window(tasks[index])) tasks[kept++] = tasks[index];
    taskCount = kept;
    EnumWindows(collect_window, 0);
    int visible = taskCount < BAR_TASKS ? taskCount : BAR_TASKS;
    int space = width - 9 * unit;
    int taskWidth = visible ? space / visible : space;
    for (int index = 0; index < BAR_TASKS; ++index) {
        if (index < visible) {
            GetWindowTextW(tasks[index], title, 160);
            GetWindowTextW(taskButtons[index], previous, 160);
            if (!wequal(title, previous)) SetWindowTextW(taskButtons[index], title);
            MoveWindow(taskButtons[index], 3 * unit + index * taskWidth, unit / 5,
                       taskWidth - unit / 8, barHeight - 2 * unit / 5, TRUE);
            ShowWindow(taskButtons[index], SW_SHOWNA);
            InvalidateRect(taskButtons[index], NULL, FALSE);
        } else ShowWindow(taskButtons[index], SW_HIDE);
    }
    GetLocalTime(&now);
    time[0] = L'0' + now.hour / 10;
    time[1] = L'0' + now.hour % 10;
    time[2] = L':';
    time[3] = L'0' + now.minute / 10;
    time[4] = L'0' + now.minute % 10;
    time[5] = 0;
    SetWindowTextW(clockLabel, time);
}

#include "files.c"
#include "keyboard.c"
#include "touch_status_ui.c"

static void app_action(UINT action) {
    ShowWindow(startMenu, SW_HIDE);
    log_event(L"DESKTOP_ACTION", action);
    switch (action) {
    case ID_FILES: open_files(); break;
    case ID_NOTEPAD: launch(L"notepad.exe", NULL, FALSE); break;
    case ID_CMD: launch(L"cmd.exe", NULL, TRUE); break;
    case ID_ABOUT:
        MessageBoxW(desktop, L"Mocha PE Desktop\r\nInterim native ARM32 WinPE shell\r\n\r\n"
            L"Files browses real mounted volumes. Notepad and Command Prompt are the genuine apps bundled in this WinPE.\r\n\r\n"
            L"Tap icons or Start to launch apps. Taskbar buttons switch windows. Keyboard opens touch input.\r\n\r\n"
            L"Runtime logs are in %TEMP%.", L"About Mocha PE Desktop", MB_OK | MB_ICONINFORMATION);
        break;
    }
}

static void fill_window_list(void) {
    WCHAR title[160];
    SendMessageW(windowList, LB_RESETCONTENT, 0, 0);
    for (int index = 0; index < taskCount; ++index) {
        GetWindowTextW(tasks[index], title, 160);
        LRESULT item = SendMessageW(windowList, LB_ADDSTRING, 0, (LPARAM)title);
        if (item >= 0) SendMessageW(windowList, LB_SETITEMDATA, item, (LPARAM)tasks[index]);
    }
}

static LRESULT __stdcall start_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_DRAWITEM: draw_button((const DRAWITEMSTRUCT *)lparam); return TRUE;
    case WM_COMMAND:
        if (LOWORD(wparam) >= ID_FILES && LOWORD(wparam) <= ID_ABOUT) app_action(LOWORD(wparam));
        else if (LOWORD(wparam) == ID_SWITCH || (LOWORD(wparam) == ID_WINDOWS && HIWORD(wparam) == LBN_DBLCLK)) {
            LRESULT selected = SendMessageW(windowList, LB_GETCURSEL, 0, 0);
            if (selected >= 0) {
                HWND target = (HWND)SendMessageW(windowList, LB_GETITEMDATA, selected, 0);
                ShowWindow(window, SW_HIDE);
                activate_window(target);
            }
        }
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(wparam) == 0) ShowWindow(window, SW_HIDE);
        return 0;
    case WM_CLOSE: ShowWindow(window, SW_HIDE); return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static LRESULT __stdcall bar_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_DRAWITEM: draw_button((const DRAWITEMSTRUCT *)lparam); return TRUE;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_COMMAND: {
        UINT action = LOWORD(wparam);
        if (action == ID_START) {
            BOOL show = !IsWindowVisible(startMenu);
            if (show) { update_tasks(); fill_window_list(); }
            ShowWindow(startMenu, show ? SW_SHOWNORMAL : SW_HIDE);
            if (show) SetForegroundWindow(startMenu);
        } else if (action == ID_KEYBOARD) toggle_keyboard();
        else if (action >= ID_TASK_BASE && action < ID_TASK_BASE + BAR_TASKS) {
            UINT index = action - ID_TASK_BASE;
            if (index < (UINT)taskCount) activate_window(tasks[index]);
        }
        return 0;
    }
    case WM_CLOSE: return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static LRESULT __stdcall desktop_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_PAINT: {
        PAINTSTRUCT paint;
        HDC dc = BeginPaint(window, &paint);
        RECT area;
        GetClientRect(window, &area);
        FillRect(dc, &area, desktopBrush);
        SelectObject(dc, headingFont);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT title = { unit, unit / 2, width - unit, 2 * unit };
        DrawTextW(dc, L"Mocha PE desktop", -1, &title, DT_SINGLELINE | DT_VCENTER);
        SelectObject(dc, font);
        paint_touch_status(dc);
        RECT footer = { unit, height - barHeight - 2 * unit, width - unit, height - barHeight - unit / 2 };
        DrawTextW(dc, L"Interim WinPE shell  |  ARM32  |  17763.1", -1, &footer, DT_SINGLELINE | DT_VCENTER);
        EndPaint(window, &paint);
        return 0;
    }
    case WM_DRAWITEM: draw_button((const DRAWITEMSTRUCT *)lparam); return TRUE;
    case WM_COMMAND: app_action(LOWORD(wparam)); return 0;
    case WM_TIMER: update_tasks(); update_touch_status(); return 0;
    case WM_CLOSE: return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static BOOL register_class(LPCWSTR name, WNDPROC procedure, HBRUSH background) {
    WNDCLASSW type;
    memset(&type, 0, sizeof(type));
    type.lpfnWndProc = procedure;
    type.hInstance = instance;
    type.hIcon = applicationIcon;
    type.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    type.hbrBackground = background;
    type.lpszClassName = name;
    return RegisterClassW(&type) != 0;
}

void mainCRTStartup(void) {
    RECT oldWorkArea;
    HWND launcherConsole = NULL;
    BOOL attachedConsole = FALSE;
    log_event(L"ARM32_DESKTOP_ENTERED", 0x1c4);
    instance = GetModuleHandleW(NULL);
    width = GetSystemMetrics(SM_CXSCREEN);
    height = GetSystemMetrics(SM_CYSCREEN);
    unit = width / 24;
    if (unit < 16) unit = 16;
    if (unit > 64) unit = 64;
    barHeight = 2 * unit;
    touch_status_reset(&touchStatus);
    log_event(L"DISPLAY_WIDTH", width);
    log_event(L"DISPLAY_HEIGHT", height);
    font = CreateFontW(-unit / 2, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, L"Segoe UI");
    headingFont = CreateFontW(-unit, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, L"Segoe UI");
    desktopBrush = CreateSolidBrush(RGB(19, 48, 66));
    barBrush = CreateSolidBrush(RGB(20, 25, 31));
    buttonBrush = CreateSolidBrush(RGB(42, 65, 82));
    selectedBrush = CreateSolidBrush(RGB(0, 105, 150));
    whiteBrush = CreateSolidBrush(RGB(255, 255, 255));
    applicationIcon = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    if (!register_class(L"MochaDesktop", desktop_proc, desktopBrush) ||
        !register_class(L"MochaTaskbar", bar_proc, barBrush) ||
        !register_class(L"MochaStart", start_proc, barBrush) ||
        !register_class(L"MochaKeyboard", keyboard_proc, barBrush) ||
        !register_class(L"MochaFiles", files_proc, whiteBrush)) {
        log_event(L"REGISTER_CLASS_ERROR", GetLastError()); ExitProcess(1);
    }
    desktop = CreateWindowExW(0, L"MochaDesktop", L"Mocha PE Desktop (interim ARM32 WinPE shell)",
                              WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, width, height,
                              NULL, NULL, instance, NULL);
    if (!desktop) { log_event(L"DESKTOP_CREATE_ERROR", GetLastError()); ExitProcess(2); }
    SetWindowPos(desktop, HWND_BOTTOM, 0, 0, width, height, SWP_NOACTIVATE);
    static LPCWSTR labels[] = { L"Files", L"Notepad", L"Command Prompt", L"About" };
    for (int index = 0; index < 4; ++index) {
        HWND icon = button(desktop, labels[index], ID_FILES + index);
        MoveWindow(icon, unit + index * 4 * unit, 3 * unit, 3 * unit, 3 * unit, TRUE);
    }
    taskbar = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                              L"MochaTaskbar", L"Mocha taskbar", WS_POPUP | WS_VISIBLE,
                              0, height - barHeight, width, barHeight, NULL, NULL, instance, NULL);
    HWND start = button(taskbar, L"Start", ID_START);
    MoveWindow(start, unit / 8, unit / 5, 3 * unit - unit / 4, barHeight - 2 * unit / 5, TRUE);
    for (int index = 0; index < BAR_TASKS; ++index) taskButtons[index] = button(taskbar, L"", ID_TASK_BASE + index);
    HWND keys = button(taskbar, L"Keyboard", ID_KEYBOARD);
    MoveWindow(keys, width - 6 * unit, unit / 5, 4 * unit, barHeight - 2 * unit / 5, TRUE);
    clockLabel = control(taskbar, L"STATIC", L"", 0, 0);
    MoveWindow(clockLabel, width - 2 * unit + unit / 8, barHeight / 3, 2 * unit, unit, TRUE);
    startMenu = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"MochaStart", L"Start",
                                WS_POPUP | WS_BORDER, 0, height - barHeight - 12 * unit,
                                9 * unit, 12 * unit, NULL, NULL, instance, NULL);
    for (int index = 0; index < 4; ++index) {
        HWND app = button(startMenu, labels[index], ID_FILES + index);
        MoveWindow(app, unit / 5, unit / 5 + index * (unit + unit / 5), 8 * unit + unit / 2, unit, TRUE);
    }
    windowList = control(startMenu, L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, ID_WINDOWS);
    SendMessageW(windowList, LB_SETITEMHEIGHT, 0, unit);
    MoveWindow(windowList, unit / 5, 5 * unit, 8 * unit + unit / 2, 5 * unit, TRUE);
    HWND switcher = button(startMenu, L"Switch to selected window", ID_SWITCH);
    MoveWindow(switcher, unit / 5, 10 * unit + unit / 2, 8 * unit + unit / 2, unit, TRUE);
    keyboard = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                               L"MochaKeyboard", L"Mocha onscreen keyboard", WS_POPUP,
                               0, height - barHeight - 6 * unit, width, 6 * unit, NULL, NULL, instance, NULL);
    if (!taskbar || !startMenu || !keyboard) { log_event(L"SHELL_CONTROL_CREATE_ERROR", GetLastError()); ExitProcess(3); }
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &oldWorkArea, 0);
    RECT work = { 0, 0, width, height - barHeight };
    SystemParametersInfoW(SPI_SETWORKAREA, 0, &work, 0);
    launcherConsole = GetConsoleWindow();
    if (!launcherConsole && AttachConsole((DWORD)-1)) {
        attachedConsole = TRUE;
        launcherConsole = GetConsoleWindow();
    }
    if (launcherConsole) {
        ShowWindow(launcherConsole, SW_HIDE);
        log_event(L"STARTUP_CONSOLE_HIDDEN", (DWORD)launcherConsole);
    }
    SetTimer(desktop, 1, 750, NULL);
    update_tasks();
    update_touch_status();
    UpdateWindow(desktop);
    log_event(L"DESKTOP_READY", (DWORD)desktop);
    MSG message;
    int result;
    while ((result = GetMessageW(&message, NULL, 0, 0)) > 0) {
        TranslateMessage(&message); DispatchMessageW(&message);
    }
    if (result < 0) log_event(L"MESSAGE_LOOP_ERROR", GetLastError());
    SystemParametersInfoW(SPI_SETWORKAREA, 0, &oldWorkArea, 0);
    if (launcherConsole) ShowWindow(launcherConsole, SW_RESTORE);
    if (attachedConsole) FreeConsole();
    ExitProcess(result < 0 ? 4 : 0);
}
