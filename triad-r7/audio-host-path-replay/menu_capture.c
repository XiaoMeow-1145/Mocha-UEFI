/* Exercise the released menu code through the same Win32 mocks as its own tests. */
#include "../audio-host-path-field/test_capture.c"

struct visit { unsigned created, launched, opened, committed; };

const char *capture_twice(unsigned code, const char *text, struct visit visits[2]) {
    assert(strlen(text) < sizeof(body));
    reset(0, code, text);
    char first[sizeof(stored)];
    for (unsigned i = 0; i < 2; ++i) {
        hp_field_run();
        visits[i] = (struct visit){creates, ran, shown, hp_committed};
        if (i == 0) strcpy(first, stored);
        else assert(strcmp(first, stored) == 0);
    }
    return hp_committed ? stored : NULL;
}
