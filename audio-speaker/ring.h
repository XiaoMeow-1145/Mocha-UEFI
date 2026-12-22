#pragma once
/* Pure fixed-format arithmetic, shared with the host regression. All sizes
 * are bytes. The APBDMA WCOUNT field is 16 bits and encodes length minus 4. */
#define MOCHA_RING_MAX (1024u * 1024u)
#define MOCHA_BURST_BYTES 16u
#define MOCHA_PERIOD_MIN 192u
static __inline int MochaRingSize(unsigned request, unsigned periods, unsigned *bytes,
                                  unsigned *period, unsigned *stride)
{
    unsigned groups = periods ? periods : 1, units, parts;
    if (!request || request > MOCHA_RING_MAX || groups > request / MOCHA_PERIOD_MIN) return 0;
    units = request / groups / MOCHA_BURST_BYTES;
    parts = (units + 4095) / 4096;
    *period = (units / parts) * MOCHA_BURST_BYTES;
    *stride = parts;
    *bytes = groups * parts * *period;
    return 1;
}
static __inline unsigned MochaNextPeriod(unsigned off, unsigned period, unsigned bytes)
{
    off += period;
    return off == bytes ? 0 : off;
}
static __inline void MochaRingPosition(unsigned base, unsigned count, unsigned period,
        unsigned bytes, int wrapped, unsigned fifoWords, unsigned *play, unsigned *write)
{
    unsigned residue = count & 0xfffc, consumed, queued = fifoWords * 4;
    if (residue >= period) residue = period - 4;
    consumed = base + period - residue - 4;
    if (!wrapped && queued > consumed) queued = consumed;
    *play = (consumed + bytes - queued % bytes) % bytes;
    *write = (consumed + MOCHA_BURST_BYTES) % bytes;
}
