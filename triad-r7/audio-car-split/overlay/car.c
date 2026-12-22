#include "mocha_speaker.h"

/* Directions come from the pinned board.c and tegra.c, not the whole CAR
 * register file. In particular, never read back write-one command words. */
#define CAR_READ  1u
#define CAR_WRITE 2u
static ULONG CarRights(ULONG offset)
{
    switch (offset) {
    case 0x004: case 0x008: case 0x010: case 0x014: case 0x050:
    case 0x358: case 0x360: case 0x55c:
        return CAR_READ;
    case 0x300: case 0x304: case 0x30c: case 0x320: case 0x324: case 0x328:
    case 0x430: case 0x434: case 0x440: case 0x444:
        return CAR_WRITE;
    case 0x124: case 0x1d8: case 0x3d0: case 0x3ec: case 0x49c: case 0x4a0:
        return CAR_READ | CAR_WRITE;
    default:
        return 0;
    }
}

static PULONG CarWord(MOCHA_BOARD *b, ULONG offset, ULONG access)
{
    PUCHAR base;
    ULONG bytes, within;
    if (!b || (offset & 3u) || (CarRights(offset) & access) != access ||
        !b->regs[Car] || !b->carHigh ||
        (b->carBytes != CAR_END && b->carBytes != CAR_SPARE_END) ||
        b->carHighBytes != b->carBytes - CAR_HIGH_START) return NULL;
    if (offset < CAR_LOW_BYTES) {
        base = b->regs[Car]; bytes = CAR_LOW_BYTES; within = offset;
    } else {
        if (offset < CAR_HIGH_START) return NULL;
        base = b->carHigh; bytes = b->carHighBytes; within = offset - CAR_HIGH_START;
    }
    /* Check the entire word before adding to the selected VA. No pointer is
     * ever formed relative to a synthetic contiguous CAR or to the hole. */
    if (within > bytes - sizeof(ULONG) || ((ULONG_PTR)base & 3u) ||
        (ULONG_PTR)base > MAXULONG_PTR - (within + sizeof(ULONG) - 1)) return NULL;
    return (PULONG)(base + within);
}

ULONG MochaCarRead(MOCHA_BOARD *b, ULONG offset)
{
    PULONG p = CarWord(b, offset, CAR_READ);
    return p ? READ_REGISTER_ULONG(p) : 0;
}

VOID MochaCarWrite(MOCHA_BOARD *b, ULONG offset, ULONG value)
{
    PULONG p = CarWord(b, offset, CAR_WRITE);
    if (p) WRITE_REGISTER_ULONG(p, value);
}

VOID MochaCarBits(MOCHA_BOARD *b, ULONG offset, ULONG mask, ULONG value)
{
    PULONG p = CarWord(b, offset, CAR_READ | CAR_WRITE);
    if (p) {
        ULONG before = READ_REGISTER_ULONG(p);
        WRITE_REGISTER_ULONG(p, (before & ~mask) | (value & mask));
    }
}
