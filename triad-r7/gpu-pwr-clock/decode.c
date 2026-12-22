#include "decode.h"

_Static_assert(sizeof(unsigned) == 4 && sizeof(MOCHA_PWR_CONFIG) == 24, "snapshot ABI");

int MochaPwrDecode(unsigned carOffset, const unsigned char *captured,
                   unsigned bytes, MOCHA_PWR_CONFIG *result)
{
    MOCHA_PWR_CONFIG v = {0};
    int valid = captured && bytes == 4 && carOffset == MochaPwrOutCarOffset;
    if (!result) return 0;
    if (valid) {
        unsigned control = captured[2];
        v.ClockEnable = (control >> 1) & 1u;
        v.DividerResetReleased = control & 1u;
        v.LocalOn = v.ClockEnable && v.DividerResetReleased;
        v.Override = (control >> 2) & 1u;
        v.Multiplier = 2;
        v.Divisor = (unsigned)captured[3] + 2u;
    }
    *result = v;
    return valid;
}
