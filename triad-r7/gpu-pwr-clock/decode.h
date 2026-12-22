#ifndef MOCHA_GPU_PWR_DECODE_H
#define MOCHA_GPU_PWR_DECODE_H

/* Ordinary captured bytes, not an address or a register access interface. */
enum { MochaPwrOutCarOffset = 0x67c };
typedef struct {
    unsigned ClockEnable, DividerResetReleased, LocalOn, Override;
    unsigned Multiplier, Divisor;
} MOCHA_PWR_CONFIG;

int MochaPwrDecode(unsigned carOffset, const unsigned char *captured,
                   unsigned bytes, MOCHA_PWR_CONFIG *result);
#endif
