/* Compile on the host. This exercises the exact parser included in the ARM UI. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "touch_status.c"

static void parse_text(TouchStatus *status, const char *text) {
    touch_status_parse(status, text, (unsigned)strlen(text));
}

int main(int argc, char **argv) {
    TouchStatus status;
    parse_text(&status, "ALLOW_QEMU_FIXTURE 0x00000001\r\n");
    assert(strstr(status.source, "waiting for controller"));
    parse_text(&status, "SOURCE_RMI4 0x00000001\r\nBACKEND_TOUCH_INJECTION 0x00000001\r\n"
                        "TOUCH_DOWN 0x006400c8\r\nTOUCH_UP 0x006400c8\r\n");
    assert(strstr(status.source, "RMI4 controller"));
    assert(strstr(status.backend, "InjectTouchInput"));
    assert(strcmp(status.result, "Last input  release  x=100 y=200") == 0);
    assert(!status.error);

    parse_text(&status, "SOURCE_MAXTOUCH 0x00000003\nBACKEND_SENDINPUT_MOUSE_FALLBACK 0x00000057\n"
                        "MOUSE_DOWN 0x05ff07ff\nMOUSE_UP 0x05ff07ff\n");
    assert(strstr(status.source, "maXTouch controller"));
    assert(strstr(status.backend, "SendInput mouse   fallback 0x00000057"));
    assert(strcmp(status.result, "Last input  release  x=1535 y=2047") == 0);

    parse_text(&status, "SOURCE_RMI4 0x00000001\nSOURCE_QEMU_FIXTURE 0x00000002");
    assert(strstr(status.source, "RMI4 controller"));
    parse_text(&status, "SOURCE_RMI4 0x00000001\nSOURCE_QEMU_FIXTURE 0x0000000z\n"
                        "SOURCE_QEMU_FIXTURE 0x00000002 extra\n");
    assert(strstr(status.source, "RMI4 controller"));
    const char non_ascii[] = "SOURCE_RMI4 0x00000001\nSOURCE_\xffQEMU_FIXTURE 0x00000002\n";
    touch_status_parse(&status, non_ascii, sizeof(non_ascii) - 1);
    assert(strstr(status.source, "RMI4 controller"));
    const char embedded_nul[] = "SOURCE_RMI4 0x00000001\nSOURCE_QEMU_FIXTURE 0x00000002\0\n";
    touch_status_parse(&status, embedded_nul, sizeof(embedded_nul) - 1);
    assert(strstr(status.source, "RMI4 controller"));

    parse_text(&status, "SOURCE_RMI4 0x00000001\nARMNT_TOUCH_SESSION_START 0x00000001\n");
    assert(strstr(status.source, "waiting for controller"));
    parse_text(&status, "PRIVILEGE_UNAVAILABLE 0x00000522\nSESSION_EXIT 0x00000003\n");
    assert(strstr(status.result, "PRIVILEGE_UNAVAILABLE 0x00000522 (bridge stopped)"));
    assert(status.error);

    parse_text(&status, "NATIVE_DRVLOAD_RETURNED 0\r\n");
    assert(strcmp(status.result, "Native driver install  OK") == 0);
    assert(strstr(status.backend, "native Windows HID profile"));
    assert(!status.error);
    parse_text(&status, "NATIVE_DRVLOAD_RETURNED -2147024891\r\n");
    assert(strcmp(status.result, "Native driver install  error -2147024891") == 0);
    assert(status.error && status.last_value == 0x80070005u);
    parse_text(&status, "NATIVE_DRVLOAD_RETURNED -2147483648\n");
    assert(status.last_value == 0x80000000u);
    parse_text(&status, "NATIVE_DRVLOAD_RETURNED 2147483647\n");
    assert(status.last_value == 0x7fffffffu);
    parse_text(&status, "NATIVE_DRVLOAD_RETURNED 2147483648\n");
    assert(strstr(status.result, "waiting for bridge events"));

    static char bounded[TOUCH_LOG_LIMIT + 128];
    memset(bounded, ' ', sizeof(bounded));
    const char *begin = "SOURCE_RMI4 0x00000001\n";
    memcpy(bounded, begin, strlen(begin));
    memcpy(bounded + TOUCH_LOG_LIMIT, "\nSOURCE_QEMU_FIXTURE 0x00000001\n", 31);
    touch_status_parse(&status, bounded, sizeof(bounded));
    assert(strstr(status.source, "RMI4 controller"));
    parse_text(&status, "");
    assert(strstr(status.source, "waiting for controller"));

    assert(argc == 2);
    FILE *observed = fopen(argv[1], "rb");
    assert(observed);
    size_t bytes = fread(bounded, 1, TOUCH_LOG_LIMIT, observed);
    assert(!ferror(observed));
    fclose(observed);
    touch_status_parse(&status, bounded, (unsigned)bytes);
    assert(strstr(status.source, "QEMU virtual fixture"));
    assert(strstr(status.backend, "InjectTouchInput"));
    assert(strcmp(status.result, "Touch error  INPUT_DELIVERY_ERROR 0x00000057") == 0);
    assert(status.error && status.last_value == 0x57);
    puts("PASS complete lines, malformed ASCII, restart/truncation, 64KiB bound, both controllers, fixture, backends, input, native drvload");
    printf("Observed guest regression\n%s\n%s\n%s\n", status.source, status.backend, status.result);
    return 0;
}
