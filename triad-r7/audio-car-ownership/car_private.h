#ifndef MOCHA_AUDIO_CAR_PRIVATE_H
#define MOCHA_AUDIO_CAR_PRIVATE_H
#include "apbdma.h"

/* Only the common board owner sees offsets or full register words. */
enum { DmaAssignedCar=1, DmaD0Pinned=2, DmaFirmwareHandoff=4,
       DmaSharedApbPolicy=8, DmaRequired=15 };
struct MOCHA_DMA_PORT {
    const void *Client, *CarOwner;
    void *Cookie;
    /* Validate the two identities and both epoch halves atomically with a
     * reservation. Exactly 1 transfers one pin; others transfer none. Keep
     * the aperture, power and APBDMA policy valid through Release. This is
     * rundown/ownership, not a spin lock held across the audio body. */
    int (*Pin)(void *, const void *, const void *, unsigned, unsigned, unsigned *);
    void (*Release)(void *);
    /* Like READ/WRITE_REGISTER_ULONG on a live translated mapping. An alias
     * request is not evidence of hardware acceptance or completion. */
    unsigned (*Read32)(void *, unsigned);
    void (*WriteOne)(void *, unsigned, unsigned);
};
#endif
