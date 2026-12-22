#ifndef MOCHA_AUDIO_MODEL_H
#define MOCHA_AUDIO_MODEL_H
#include "apbdma.h"
typedef unsigned ULONG;
typedef int NTSTATUS;
typedef void VOID;
#define TRUE 1
#define FALSE 0
#define STATUS_SUCCESS 0
#define STATUS_DEVICE_BUSY ((int)0x80000011u)
#define STATUS_DEVICE_CONFIGURATION_ERROR ((int)0xc0000182u)
#define STATUS_DEVICE_NOT_READY ((int)0xc00000a3u)
#define TRY_IO(e) do { NTSTATUS s_=(e); if(s_<0) return s_; } while (0)
enum MOCHA_REGION {Car,PmcOut,PinDap,PinBus,GpioN,GpioW,GpioC,Bus,DmaGlobal,DmaChannel,Apbif,I2sRoute,I2s,RegionCount};
typedef struct {
    unsigned carBytes, mclk, savedAudio[11], enabledL, enabledV, resetL, resetV, socOn, routeSaved;
    unsigned route,i2sControl,i2sOffset,i2sChannel,i2sCif,apbControl,apbCif;
    MOCHA_DMA_ROUTE DmaRoute;
} MOCHA_BOARD;
unsigned Reg(MOCHA_BOARD *,enum MOCHA_REGION,unsigned);
void Put(MOCHA_BOARD *,enum MOCHA_REGION,unsigned,unsigned);
static inline void Bits(MOCHA_BOARD *b,enum MOCHA_REGION r,unsigned o,unsigned m,unsigned v)
{ Put(b,r,o,(Reg(b,r,o)&~m)|(v&m)); }
void KeStallExecutionProcessor(unsigned);
#endif
