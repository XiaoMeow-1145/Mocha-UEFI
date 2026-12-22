/* Shared by the native desktop and host regression test. No Win32 calls here. */
#define TOUCH_LOG_LIMIT 65536u

typedef struct {
    char source[96], backend[128], result[160];
    unsigned last_value;
    int error;
} TouchStatus;

static unsigned touch_text_length(const char *text) {
    unsigned length = 0;
    while (text[length]) ++length;
    return length;
}

static void touch_text_copy(char *to, unsigned capacity, const char *from) {
    unsigned i = 0;
    while (i + 1 < capacity && from[i]) { to[i] = from[i]; ++i; }
    to[i] = 0;
}

static void touch_text_append(char *to, unsigned capacity, const char *from) {
    unsigned used = touch_text_length(to);
    touch_text_copy(to + used, capacity - used, from);
}

static int touch_text_equal(const char *left, const char *right) {
    while (*left && *left == *right) { ++left; ++right; }
    return *left == *right;
}

static int touch_text_ends(const char *text, const char *suffix) {
    unsigned size = touch_text_length(text), tail = touch_text_length(suffix);
    return size >= tail && touch_text_equal(text + size - tail, suffix);
}

static void touch_text_hex(char *text, unsigned capacity, unsigned value) {
    const char digits[] = "0123456789abcdef";
    char number[11];
    number[0] = '0'; number[1] = 'x';
    for (unsigned i = 0; i < 8; ++i) number[i + 2] = digits[(value >> (28 - 4 * i)) & 15];
    number[10] = 0;
    touch_text_append(text, capacity, number);
}

static void touch_text_decimal(char *text, unsigned capacity, unsigned value) {
    char reverse[10], number[11];
    unsigned length = 0;
    do { reverse[length++] = '0' + value % 10; value /= 10; } while (value);
    for (unsigned i = 0; i < length; ++i) number[i] = reverse[length - i - 1];
    number[length] = 0;
    touch_text_append(text, capacity, number);
}

static void touch_status_reset(TouchStatus *status) {
    touch_text_copy(status->source, sizeof(status->source), "Touch source  waiting for controller");
    touch_text_copy(status->backend, sizeof(status->backend), "Delivery  waiting for bridge");
    touch_text_copy(status->result, sizeof(status->result), "Touch state  waiting for bridge events");
    status->last_value = 0;
    status->error = 0;
}

static void touch_status_error(TouchStatus *status, const char *event, unsigned value) {
    touch_text_copy(status->result, sizeof(status->result), "Touch error  ");
    touch_text_append(status->result, sizeof(status->result), event);
    touch_text_append(status->result, sizeof(status->result), " ");
    touch_text_hex(status->result, sizeof(status->result), value);
    status->last_value = value;
    status->error = 1;
}

static void touch_status_event(TouchStatus *status, const char *event, unsigned value) {
    if (touch_text_equal(event, "ARMNT_TOUCH_SESSION_START")) {
        touch_status_reset(status);
    } else if (touch_text_equal(event, "SOURCE_RMI4")) {
        touch_text_copy(status->source, sizeof(status->source), "Touch source  RMI4 controller");
    } else if (touch_text_equal(event, "SOURCE_MAXTOUCH")) {
        touch_text_copy(status->source, sizeof(status->source), "Touch source  maXTouch controller");
    } else if (touch_text_equal(event, "SOURCE_QEMU_FIXTURE")) {
        touch_text_copy(status->source, sizeof(status->source), "Touch source  QEMU virtual fixture");
    } else if (touch_text_equal(event, "BACKEND_TOUCH_INJECTION")) {
        touch_text_copy(status->backend, sizeof(status->backend), "Delivery  InjectTouchInput");
    } else if (touch_text_equal(event, "BACKEND_SENDINPUT_MOUSE_FALLBACK")) {
        touch_text_copy(status->backend, sizeof(status->backend), "Delivery  SendInput mouse   fallback ");
        touch_text_hex(status->backend, sizeof(status->backend), value);
    } else if (touch_text_equal(event, "TOUCH_DOWN") || touch_text_equal(event, "MOUSE_DOWN") ||
               touch_text_equal(event, "TOUCH_UP") || touch_text_equal(event, "MOUSE_UP") ||
               touch_text_equal(event, "TOUCH_CANCEL") || touch_text_equal(event, "MOUSE_CANCEL")) {
        const char *action = "cancelled";
        if (touch_text_ends(event, "_DOWN")) action = "press";
        else if (touch_text_ends(event, "_UP")) action = "release";
        touch_text_copy(status->result, sizeof(status->result), "Last input  ");
        touch_text_append(status->result, sizeof(status->result), action);
        touch_text_append(status->result, sizeof(status->result), "  x=");
        touch_text_decimal(status->result, sizeof(status->result), value >> 16);
        touch_text_append(status->result, sizeof(status->result), " y=");
        touch_text_decimal(status->result, sizeof(status->result), value & 65535);
        status->last_value = value;
        status->error = 0;
    } else if (touch_text_equal(event, "SESSION_EXIT")) {
        if (status->error) {
            touch_text_append(status->result, sizeof(status->result), " (bridge stopped)");
        } else {
            touch_text_copy(status->result, sizeof(status->result), "Bridge stopped  exit ");
            touch_text_hex(status->result, sizeof(status->result), value);
            status->last_value = value;
        }
    } else if (touch_text_ends(event, "_ERROR") || touch_text_ends(event, "_MISSING") ||
               touch_text_ends(event, "_UNAVAILABLE") || touch_text_ends(event, "_REJECTED") ||
               touch_text_ends(event, "_INVALID") || touch_text_equal(event, "UNKNOWN_OPTION") ||
               touch_text_equal(event, "SESSION_MUTEX_ERROR_OR_ALREADY_RUNNING")) {
        touch_status_error(status, event, value);
    }
}

static void touch_status_native(TouchStatus *status, const char *number, unsigned size) {
    unsigned at = 0, value = 0;
    int negative = size && number[0] == '-';
    if (negative) ++at;
    if (at == size || size > 11) return;
    unsigned limit = negative ? 2147483648u : 2147483647u;
    for (unsigned i = at; i < size; ++i) {
        if (number[i] < '0' || number[i] > '9') return;
        unsigned digit = number[i] - '0';
        if (value > (limit - digit) / 10) return;
        value = 10 * value + digit;
    }
    touch_text_copy(status->backend, sizeof(status->backend), "Delivery  native Windows HID profile");
    touch_text_copy(status->result, sizeof(status->result), "Native driver install  ");
    if (!value) {
        touch_text_append(status->result, sizeof(status->result), "OK");
    } else {
        touch_text_append(status->result, sizeof(status->result), "error ");
        if (negative) touch_text_append(status->result, sizeof(status->result), "-");
        touch_text_decimal(status->result, sizeof(status->result), value);
    }
    status->last_value = negative ? 0u - value : value;
    status->error = value != 0;
}

static void touch_status_line(TouchStatus *status, const char *line, unsigned size) {
    char event[80];
    unsigned split = 0, value = 0;
    if (size && line[size - 1] == '\r') --size;
    while (split < size && split + 1 < sizeof(event) && line[split] != ' ') {
        char c = line[split];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return;
        event[split++] = c;
    }
    if (!split || split >= size || line[split] != ' ') return;
    event[split] = 0;
    if (touch_text_equal(event, "NATIVE_DRVLOAD_RETURNED")) {
        touch_status_native(status, line + split + 1, size - split - 1);
        return;
    }
    /* Bridge lines contain exactly EVENT, one space, 0x and eight hex digits. */
    if (size != split + 11 || line[split + 1] != '0' || line[split + 2] != 'x') return;
    for (unsigned i = split + 3; i < size; ++i) {
        unsigned digit;
        char c = line[i];
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return;
        value = (value << 4) | digit;
    }
    touch_status_event(status, event, value);
}

static void touch_status_parse(TouchStatus *status, const char *bytes, unsigned length) {
    touch_status_reset(status);
    if (length > TOUCH_LOG_LIMIT) length = TOUCH_LOG_LIMIT;
    unsigned begin = 0;
    for (unsigned i = 0; i < length; ++i) {
        if (bytes[i] == '\n') {
            if (i - begin <= 94) touch_status_line(status, bytes + begin, i - begin);
            begin = i + 1;
        }
    }
    /* An in-progress final write has no newline and is deliberately ignored. */
}
