#ifndef MOCHA_AUDIO_APBDMA_H
#define MOCHA_AUDIO_APBDMA_H

/* Private kernel-to-kernel interface, not an IOCTL. The PnP interface
 * reference keeps Port valid across a call, including when D0 has ended. */
typedef struct MOCHA_DMA_PORT MOCHA_DMA_PORT;
typedef struct MOCHA_DMA_HELD MOCHA_DMA_HELD;
typedef struct {
    const MOCHA_DMA_PORT *Port;
    const void *CarOwner;
    unsigned EpochLow, EpochHigh;
} MOCHA_DMA_ROUTE;

typedef int (*MOCHA_DMA_BODY)(void *client, const MOCHA_DMA_HELD *held);
/* PASSIVE_LEVEL; client is the bound audio board, not a caller-selected ID.
 * A body runs synchronously. Never cache held or use it outside the body. */
int MochaWithAudioDma(const MOCHA_DMA_ROUTE *route, void *client, MOCHA_DMA_BODY body);
int MochaAudioDmaOutOfReset(const MOCHA_DMA_HELD *held);
void MochaAudioDmaClockOn(const MOCHA_DMA_HELD *held);
void MochaAudioDmaResetOut(const MOCHA_DMA_HELD *held);
#endif
