/* Included by desktop.c so the small shell shares its Win32 state directly. */
#define ID_DRIVES 2001
#define ID_PATH 2002
#define ID_GO 2003
#define ID_UP 2004
#define ID_OPEN 2005
#define ID_REFRESH 2006
#define ID_LIST 2007
#define CB_SETITEMHEIGHT 0x153

typedef struct {
    HWND pathEdit, drives, list, status, go, up, open, refresh;
    WCHAR path[1024];
} Files;

static void files_layout(HWND window, Files *files) {
    RECT area;
    GetClientRect(window, &area);
    int gap = unit / 5, top = gap;
    MoveWindow(files->drives, gap, top, 2 * unit, 8 * unit, TRUE);
    MoveWindow(files->pathEdit, 2 * unit + 2 * gap, top, area.right - 4 * unit - 4 * gap, unit, TRUE);
    MoveWindow(files->go, area.right - 2 * unit - gap, top, 2 * unit, unit, TRUE);
    top += unit + gap;
    MoveWindow(files->up, gap, top, 2 * unit, unit, TRUE);
    MoveWindow(files->open, 2 * unit + 2 * gap, top, 3 * unit, unit, TRUE);
    MoveWindow(files->refresh, 5 * unit + 3 * gap, top, 3 * unit, unit, TRUE);
    top += unit + gap;
    MoveWindow(files->list, gap, top, area.right - 2 * gap, area.bottom - top - unit - 2 * gap, TRUE);
    MoveWindow(files->status, gap, area.bottom - unit - gap, area.right - 2 * gap, unit, TRUE);
}

static void files_refresh(HWND window, Files *files) {
    WCHAR search[1030], title[1100], label[280];
    WIN32_FIND_DATAW entry;
    SendMessageW(files->list, LB_RESETCONTENT, 0, 0);
    SetWindowTextW(files->pathEdit, files->path);
    wcopy(title, 1100, L"Files - ");
    wappend(title, 1100, files->path);
    SetWindowTextW(window, title);
    wcopy(search, 1030, files->path);
    UINT length = wlen(search);
    if (length && search[length - 1] != L'\\') wappend(search, 1030, L"\\");
    wappend(search, 1030, L"*");
    HANDLE find = FindFirstFileW(search, &entry);
    if (find == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        if (error != 2 && error != 18) error_message(window, L"Windows could not read this folder.", error);
        SetWindowTextW(files->status, L"Folder is empty or unavailable");
        log_event(L"FILES_ENUMERATION_ERROR", error);
        return;
    }
    DWORD count = 0;
    do {
        if (wequal(entry.name, L".") || wequal(entry.name, L"..")) continue;
        wcopy(label, 280, (entry.attributes & FILE_ATTRIBUTE_DIRECTORY) ? L"[DIR]  " : L"[FILE] ");
        wappend(label, 280, entry.name);
        SendMessageW(files->list, LB_ADDSTRING, 0, (LPARAM)label);
        ++count;
    } while (FindNextFileW(find, &entry));
    FindClose(find);
    SetWindowTextW(files->status, L"Select an item, then tap Open. Double-tap also opens.");
    log_event(L"FILES_ENUMERATED_ITEMS", count);
}

static void files_navigate(HWND window, Files *files, LPCWSTR path) {
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        error_message(window, L"Choose an existing folder.", attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : 267);
        return;
    }
    if (!wcopy(files->path, 1024, path)) {
        error_message(window, L"The folder path is too long.", 206);
        return;
    }
    files_refresh(window, files);
}

static void files_open(HWND window, Files *files) {
    LRESULT selected = SendMessageW(files->list, LB_GETCURSEL, 0, 0);
    if (selected < 0) return;
    LRESULT length = SendMessageW(files->list, LB_GETTEXTLEN, selected, 0);
    if (length < 7 || length >= 280) return;
    WCHAR label[280], path[1024];
    SendMessageW(files->list, LB_GETTEXT, selected, (LPARAM)label);
    wcopy(path, 1024, files->path);
    UINT used = wlen(path);
    if (used && path[used - 1] != L'\\') wappend(path, 1024, L"\\");
    if (!wappend(path, 1024, label + 7)) {
        error_message(window, L"The selected path is too long.", 206);
        return;
    }
    DWORD attributes = GetFileAttributesW(path);
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY))
        files_navigate(window, files, path);
    else launch(L"notepad.exe", path, FALSE);
}

static LRESULT __stdcall files_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    Files *files = (Files *)GetWindowLongW(window, GWLP_USERDATA);
    switch (message) {
    case WM_CREATE: {
        files = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*files));
        if (!files) return -1;
        SetWindowLongW(window, GWLP_USERDATA, (LONG)files);
        files->drives = control(window, L"COMBOBOX", L"", CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP, ID_DRIVES);
        files->pathEdit = control(window, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, ID_PATH);
        SendMessageW(files->pathEdit, EM_LIMITTEXT, 1023, 0);
        files->go = button(window, L"Go", ID_GO);
        files->up = button(window, L"Up", ID_UP);
        files->open = button(window, L"Open", ID_OPEN);
        files->refresh = button(window, L"Refresh", ID_REFRESH);
        files->list = control(window, L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY | LBS_SORT | LBS_NOINTEGRALHEIGHT | WS_TABSTOP, ID_LIST);
        SendMessageW(files->list, LB_SETITEMHEIGHT, 0, unit);
        SendMessageW(files->drives, CB_SETITEMHEIGHT, (WPARAM)-1, unit);
        SendMessageW(files->drives, CB_SETITEMHEIGHT, 0, unit);
        files->status = control(window, L"STATIC", L"", 0, 0);
        WCHAR drives[256];
        DWORD size = GetLogicalDriveStringsW(256, drives);
        if (size && size < 256) {
            for (LPCWSTR drive = drives; *drive; drive += wlen(drive) + 1)
                SendMessageW(files->drives, CB_ADDSTRING, 0, (LPARAM)drive);
        }
        SendMessageW(files->drives, CB_SETCURSEL, 0, 0);
        GetSystemDirectoryW(files->path, 1024);
        files->path[3] = 0;
        files_layout(window, files);
        files_refresh(window, files);
        log_event(L"FILES_WINDOW_READY", (DWORD)window);
        return 0;
    }
    case WM_SIZE:
        if (files) files_layout(window, files);
        return 0;
    case WM_DRAWITEM: draw_button((const DRAWITEMSTRUCT *)lparam); return TRUE;
    case WM_COMMAND:
        if (!files) break;
        switch (LOWORD(wparam)) {
        case ID_DRIVES:
            if (HIWORD(wparam) == CBN_SELCHANGE) {
                WCHAR drives[256];
                DWORD size = GetLogicalDriveStringsW(256, drives);
                LRESULT selected = SendMessageW(files->drives, CB_GETCURSEL, 0, 0);
                if (size && size < 256 && selected >= 0) {
                    LPCWSTR drive = drives;
                    while (*drive && selected--) drive += wlen(drive) + 1;
                    if (*drive) files_navigate(window, files, drive);
                }
            }
            break;
        case ID_GO: {
            WCHAR path[1024];
            GetWindowTextW(files->pathEdit, path, 1024);
            files_navigate(window, files, path);
            break;
        }
        case ID_UP: {
            WCHAR path[1024];
            wcopy(path, 1024, files->path);
            UINT length = wlen(path);
            while (length > 3 && path[length - 1] == L'\\') path[--length] = 0;
            while (length > 3 && path[length - 1] != L'\\') path[--length] = 0;
            if (length > 3) path[length - 1] = 0;
            files_navigate(window, files, path);
            break;
        }
        case ID_OPEN: files_open(window, files); break;
        case ID_LIST:
            if (HIWORD(wparam) == LBN_DBLCLK) files_open(window, files);
            break;
        case ID_REFRESH: files_refresh(window, files); break;
        }
        return 0;
    case WM_DESTROY:
        if (files) HeapFree(GetProcessHeap(), 0, files);
        SetWindowLongW(window, GWLP_USERDATA, 0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static void open_files(void) {
    int inset = unit / 2;
    HWND window = CreateWindowExW(0, L"MochaFiles", L"Files", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  inset, 2 * unit, width - 2 * inset,
                                  height - barHeight - 3 * unit, NULL, NULL, instance, NULL);
    if (!window) error_message(desktop, L"Windows could not create the Files window.", GetLastError());
    else activate_window(window);
}
