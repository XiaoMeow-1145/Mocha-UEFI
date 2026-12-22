#ifndef MOCHA_CHECK_EVENTS_H
#define MOCHA_CHECK_EVENTS_H

enum { MOCHA_POINTER_HARDWARE, MOCHA_POINTER_INJECTED, MOCHA_POINTER_UNKNOWN, MOCHA_POINTER_OTHER };
/* PT_TOUCH=2, IMDT_TOUCH=4, IMO_HARDWARE=1. UIAccess producers and
 * controller models may use the hardware path. Also check the source HID. */
static int pointer_origin(int got_pointer, unsigned int type, int got_source,
                          unsigned int device, unsigned int origin, int matched)
{
    if (!got_pointer || !got_source) return MOCHA_POINTER_UNKNOWN;
    if (origin == 2) return MOCHA_POINTER_INJECTED;
    if (type != 2) return MOCHA_POINTER_OTHER;
    if (origin != 1 || device != 4) return MOCHA_POINTER_UNKNOWN;
    return matched ? MOCHA_POINTER_HARDWARE : MOCHA_POINTER_OTHER;
}
#endif
