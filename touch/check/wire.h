#ifndef MOCHA_CHECK_WIRE_H
#define MOCHA_CHECK_WIRE_H
#include "../../touch-win32/contact.h"

typedef struct {
    uint32_t status, stage, flags, registered, mapped, source, address, probes, mode;
    uint32_t polls, samples, errors, evidence_rmi, evidence_mxt;
    int32_t boot_rc, last_poll, runtime_rc, rmi, mxt;
} FwHealth;

static uint32_t fw_u32(const uint8_t *b)
{
    return b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

/* Reject truncated, newer, or unknown records before using any field. */
static int fw_decode(const uint8_t *b, uint32_t length, int snapshot, FwHealth *out)
{
    uint32_t size = snapshot ? 64u : 16u;
    FwHealth s = {0};
    if (!b || length != size || b[0] != 'M' || b[1] != 'T' || b[2] != (snapshot ? 'S' : 'D') ||
        b[3] != (snapshot ? 'N' : 'G') || b[4] != 1 || b[5] != size || b[6] > 4) return 0;
    s.status = b[6]; s.stage = b[7]; s.boot_rc = (int32_t)fw_u32(b + 8);
    if (snapshot) {
        s.flags = b[12]; s.registered = b[13]; s.mapped = b[14]; s.source = b[15];
        s.address = b[16]; s.probes = b[17]; s.mode = b[18];
        s.polls = fw_u32(b + 20); s.samples = fw_u32(b + 24); s.errors = fw_u32(b + 28);
        s.last_poll = (int32_t)fw_u32(b + 32); s.runtime_rc = (int32_t)fw_u32(b + 36);
        s.rmi = (int32_t)fw_u32(b + 40); s.mxt = (int32_t)fw_u32(b + 44);
        s.evidence_rmi = fw_u32(b + 48); s.evidence_mxt = fw_u32(b + 52);
    }
    *out = s;
    return 1;
}

typedef struct { uint32_t packet, fifo, lines, irq; } FwI2cSample;
typedef struct {
    uint32_t status, stage, flags, address;
    int32_t boot_rc, result;
    FwI2cSample before, after;
} FwI2cBoot;

static FwI2cSample fw_i2c_sample(const uint8_t *p)
{
    FwI2cSample s = {fw_u32(p), fw_u32(p + 4), fw_u32(p + 8), fw_u32(p + 12)};
    return s;
}

static int fw_decode_i2c(const uint8_t *p, uint32_t length, FwI2cBoot *out)
{
    if (!p || length != 56 || p[0] != 'M' || p[1] != 'T' || p[2] != 'I' || p[3] != 'B' ||
        p[4] != 1 || p[5] != 56 || p[6] > 4 || fw_u32(p + 16) > 127) return 0;
    out->status = p[6]; out->stage = p[7]; out->boot_rc = (int32_t)fw_u32(p + 8);
    out->flags = fw_u32(p + 12); out->address = fw_u32(p + 16); out->result = (int32_t)fw_u32(p + 20);
    out->before = fw_i2c_sample(p + 24);
    out->after = fw_i2c_sample(p + 40);
    return 1;
}
#endif
