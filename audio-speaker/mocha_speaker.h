#pragma once
#include "../audio-windows/board.h"

/* Private backend definitions. The six public entry points are in board.h. */
enum MOCHA_REGION {
    Car, PmcOut, PinDap, PinBus, GpioN, GpioW, GpioC, Bus, DmaGlobal,
    DmaChannel, Apbif, I2sRoute, I2s, RegionCount
};
typedef struct {
    PUCHAR regs[RegionCount];
    PKEVENT busLock;
    HANDLE busHandle;
    PKINTERRUPT irq;
    KDPC periodDpc;
    KMUTEX controls;
    PMDL mdl;
    PVOID buffer;
    PDMA_ADAPTER adapter;
    PHYSICAL_ADDRESS logical;
    ULONG allocation, bytes, period, current, pending, emptyFifo;
    ULONG notifyStride, subperiod, completed;
    ULONG state, mclk, savedPlay, savedWrite;
    MOCHA_PERIOD_ELAPSED callback;
    PVOID cookie;
    BOOLEAN started, running, wrapped, codecOn, socOn, routeSaved, maskWasSet, fault;
    UCHAR touchedAmps, validAmps, packet;
    ULONG carBytes;
    BOOLEAN closing;
    KEVENT monitorWake;
    HANDLE monitorThread;
    ULONG savedAudio[11], enabledL, enabledV, resetL, resetV;
    ULONG route, i2sControl, i2sOffset, i2sChannel, i2sCif, apbControl, apbCif;
    /* Protected by controls; seeded anew on every successful RUN check. */
    ULONGLONG progressTime;
    ULONG progressBytes;
} MOCHA_BOARD;

static __inline ULONG Reg(MOCHA_BOARD *b, enum MOCHA_REGION r, ULONG offset)
{
    return READ_REGISTER_ULONG((PULONG)(b->regs[r] + offset));
}
static __inline VOID Put(MOCHA_BOARD *b, enum MOCHA_REGION r, ULONG offset, ULONG value)
{
    WRITE_REGISTER_ULONG((PULONG)(b->regs[r] + offset), value);
}
static __inline VOID Bits(MOCHA_BOARD *b, enum MOCHA_REGION r, ULONG offset, ULONG mask, ULONG value)
{
    Put(b, r, offset, (Reg(b, r, offset) & ~mask) | (value & mask));
}
static __inline VOID DelayMs(ULONG ms)
{
    LARGE_INTEGER delay;
    delay.QuadPart = -(LONGLONG)ms * 10000;
    KeDelayExecutionThread(KernelMode, FALSE, &delay);
}
#define TRY_IO(expression) do { NTSTATUS ioStatus = (expression); if (!NT_SUCCESS(ioStatus)) return ioStatus; } while (0)
NTSTATUS MochaSocAvailable(MOCHA_BOARD *b);
NTSTATUS MochaParkPair(MOCHA_BOARD *b);
NTSTATUS MochaSocOn(MOCHA_BOARD *b);
VOID MochaSocOff(MOCHA_BOARD *b);
NTSTATUS MochaBusEnter(MOCHA_BOARD *b);
VOID MochaBusLeave(MOCHA_BOARD *b);
NTSTATUS MochaBusGet(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, PUCHAR out, ULONG len);
NTSTATUS MochaBusPut(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, const UCHAR *data, ULONG len);
NTSTATUS MochaCodecOn(MOCHA_BOARD *b);
NTSTATUS MochaAmpsMute(MOCHA_BOARD *b, BOOLEAN mute);
NTSTATUS MochaAmpsCheck(MOCHA_BOARD *b);
NTSTATUS MochaAmpsOff(MOCHA_BOARD *b);
NTSTATUS MochaCodecOff(MOCHA_BOARD *b);
