#include "car_private.h"

struct MOCHA_DMA_HELD { const MOCHA_DMA_PORT *p; };

int MochaWithAudioDma(const MOCHA_DMA_ROUTE *route, void *client, MOCHA_DMA_BODY body)
{
    const MOCHA_DMA_PORT *p;
    MOCHA_DMA_HELD held;
    unsigned facts=0;
    int result=(int)0xc00000a3u; /* STATUS_DEVICE_NOT_READY */
    if (!route || !client || !body || !(p=route->Port) || !route->CarOwner ||
        !(route->EpochHigh | route->EpochLow) || p->Client!=client || p->CarOwner!=route->CarOwner ||
        !p->Cookie || !p->Pin || !p->Release || !p->Read32 || !p->WriteOne) return result;
    if (p->Pin(p->Cookie,client,route->CarOwner,route->EpochLow,route->EpochHigh,&facts)!=1) return result;
    if ((facts & DmaRequired)==DmaRequired) {
        held.p=p;
        result=body(client,&held);
    }
    p->Release(p->Cookie);
    return result;
}

int MochaAudioDmaOutOfReset(const MOCHA_DMA_HELD *held)
{
    const MOCHA_DMA_PORT *p=held->p;
    unsigned clock=p->Read32(p->Cookie,0x14);
    unsigned reset=p->Read32(p->Cookie,0x08);
    return (clock & ~reset & 4u)!=0;
}

void MochaAudioDmaClockOn(const MOCHA_DMA_HELD *held)
{
    held->p->WriteOne(held->p->Cookie,0x328,4u);
}

void MochaAudioDmaResetOut(const MOCHA_DMA_HELD *held)
{
    held->p->WriteOne(held->p->Cookie,0x30c,4u);
}
