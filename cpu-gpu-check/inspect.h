#ifndef MOCHA_INSPECT_H
#define MOCHA_INSPECT_H
#include <stdint.h>
struct gicc { uint32_t uid, flags, parking, addr_lo, addr_hi; };
struct madt { unsigned count, enabled; struct gicc cpu[32]; };
int madt_parse(const uint8_t *data, unsigned bytes, struct madt *out);
int local_nvidia(uint32_t vendor, uint32_t flags);
int pixels_match(const uint8_t *data, uint32_t pitch);
#endif
