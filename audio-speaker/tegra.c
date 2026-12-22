#include "mocha_speaker.h"

#define I2S_BIT (1u << 30)
#define VAUDIO ((1u << 10) | (1u << 11) | (1u << 17) | (1u << 24))

static ULONG ClockM(MOCHA_BOARD *b)
{
    ULONG osc=Reg(b,Car,0x50), ref=0, spare=0, hz;
    switch (osc >> 28) {
    case 0: hz=13000000; break;
    case 1: hz=16800000; break;
    case 4: hz=19200000; break;
    case 5: hz=19200000; ref=1; spare=1; break; /* 38.4 / 2 */
    case 8: hz=12000000; break;
    case 9: hz=12000000; ref=2; spare=3; break; /* 48 / 4 */
    case 12: hz=26000000; break;
    default: return 0;
    }
    if (((osc>>26)&3)!=ref) return 0;
    /* Never reach through the original 0x500 aperture to SPARE_REG.
     * With or without that optional read, require paced DMA before unmute. */
    if (b->carBytes>=0x560 && ((Reg(b,Car,0x55c)>>2)&3)!=spare) return 0;
    return hz;
}

/* Inspect only domains whose gate is open and reset is clear. Do this before
 * any codec write: firmware/another device may already own this path. */
NTSTATUS MochaSocAvailable(MOCHA_BOARD *b)
{
    if (!ClockM(b)) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (((Reg(b,Car,0x14) & ~Reg(b,Car,0x08) & 4) && (Reg(b,DmaChannel,0) & (1u<<31))) ||
        ((Reg(b,Car,0x360) & ~Reg(b,Car,0x358) & (1u<<11)) && (Reg(b,Apbif,0) & 0xc0000000u)) ||
        ((Reg(b,Car,0x10) & ~Reg(b,Car,4) & I2S_BIT) && (Reg(b,I2s,0) & 0xc0000000u)))
        return STATUS_DEVICE_BUSY;
    return STATUS_SUCCESS;
}

NTSTATUS MochaSocOn(MOCHA_BOARD *b)
{
    ULONG hz = ClockM(b), i;
    TRY_IO(MochaSocAvailable(b));
    if (!hz) return STATUS_DEVICE_CONFIGURATION_ERROR;
    b->mclk = hz == 26000000 ? hz / 2 : hz;
    b->savedAudio[0] = Reg(b, PmcOut, 0);
    b->savedAudio[1] = Reg(b, Car, 0x3ec);
    b->savedAudio[2] = Reg(b, Car, 0x3d0);
    b->savedAudio[3] = Reg(b, Car, 0x1d8);
    b->savedAudio[4] = Reg(b, Car, 0x49c);
    b->savedAudio[5] = Reg(b, Car, 0x4a0);
    for (i = 0; i < 4; i++) b->savedAudio[6+i] = Reg(b, PinDap, i*4);
    b->savedAudio[10] = Reg(b, PinDap, 0x14);
    b->enabledL = Reg(b, Car, 0x10) & I2S_BIT;
    b->enabledV = Reg(b, Car, 0x360) & VAUDIO;
    b->resetL = Reg(b, Car, 0x004) & I2S_BIT;
    b->resetV = Reg(b, Car, 0x358) & (VAUDIO & ~(1u << 17));
    /* Masked GPIO CNF selects SFIO without changing adjacent GPIOs. */
    Put(b, GpioN, 0, 0x0f00);
    Put(b, GpioW, 0, 0x1000);
    for (i = 0; i < 4; i++) Bits(b, PinDap, i*4, 0x3f, i == 2 ? 0 : 0x20);
    Bits(b, PinDap, 0x14, 0x3f, 0);
    Bits(b, Car, 0x3ec, 0xe00000ff, (3u << 29) | (hz == 26000000 ? 2 : 0));
    Bits(b, PmcOut, 0, 0xc4, 0xc4);     /* extern1 -> CLK_OUT1, enable */
    Bits(b, Car, 0x3d0, 0xe01f00ff, 0xc0000000u | (hz > 13000000 ? 2 : 0));
    Bits(b, Car, 0x1d8, 0xe00000ff, 6u << 29); /* live CLK_M until RT drives BCLK */
    Put(b, Car, 0x320, I2S_BIT);
    Put(b, Car, 0x328, 1u << 2);         /* shared APBDMA, gate 34 */
    Put(b, Car, 0x440, VAUDIO);
    KeStallExecutionProcessor(5);
    Put(b, Car, 0x304, I2S_BIT);
    Put(b, Car, 0x30c, 1u << 2);
    Put(b, Car, 0x434, VAUDIO & ~(1u << 17)); /* AUDIO0_2X has no reset */
    KeStallExecutionProcessor(5);
    b->socOn = TRUE;
    if ((Reg(b, DmaChannel, 0) & 0x80000000u) ||
        (Reg(b, Apbif, 0) & 0xc0000000u) || (Reg(b, I2s, 0) & 0xc0000000u))
        return STATUS_DEVICE_BUSY;
    b->route = Reg(b,I2sRoute,0);
    b->i2sControl = Reg(b,I2s,0);
    b->i2sOffset = Reg(b,I2s,8);
    b->i2sChannel = Reg(b,I2s,0x0c);
    b->i2sCif = Reg(b,I2s,0x14);
    b->apbControl = Reg(b,Apbif,0);
    b->apbCif = Reg(b,Apbif,0x14);
    b->routeSaved = TRUE;
    return STATUS_SUCCESS;
}

VOID MochaSocOff(MOCHA_BOARD *b)
{
    ULONG i;
    if (!b->socOn) return;
    if (b->routeSaved) {
        /* The codec may already have stopped generating its serial clock. */
        Bits(b,Car,0x1d8,0xe00000ff,6u<<29);
        KeStallExecutionProcessor(2);
        Put(b,I2sRoute,0,b->route);
        Put(b,I2s,0x14,b->i2sCif);
        Put(b,I2s,8,b->i2sOffset);
        Put(b,I2s,0x0c,b->i2sChannel);
        Put(b,I2s,0,b->i2sControl);
        Put(b,Apbif,0x14,b->apbCif);
        Bits(b,Apbif,0,0x00ff0070,b->apbControl);
        b->routeSaved=FALSE;
    }
    Put(b,Car,0x300,b->resetL);
    Put(b,Car,0x430,b->resetV);
    Bits(b, Car, 0x1d8, 0xe00000ff, b->savedAudio[3]);
    Bits(b, Car, 0x49c, 1u << 24, b->savedAudio[4]);
    Bits(b, Car, 0x4a0, 0x1f, b->savedAudio[5]);
    Bits(b, Car, 0x3d0, 0xe01f00ff, b->savedAudio[2]);
    Bits(b, Car, 0x3ec, 0xe00000ff, b->savedAudio[1]);
    Bits(b, PmcOut, 0, 0xc4, b->savedAudio[0]);
    for (i = 0; i < 4; i++) Bits(b, PinDap, i*4, 0x3f, b->savedAudio[6+i]);
    Bits(b, PinDap, 0x14, 0x3f, b->savedAudio[10]);
    Put(b, Car, 0x324, I2S_BIT & ~b->enabledL);
    Put(b, Car, 0x444, VAUDIO & ~b->enabledV);
    b->socOn = FALSE;
}

/* I2C1 is also wired to the backlight. Acquire the shared Windows bus event
 * before touching the controller, its pinmux or its clock. Use packet mode
 * for the long TFA ROM blocks and one combined write/repeated-start/read. */
#define IRQ_ERRORS 0x3cu
#define IRQ_DONE 0x80u
#define PACKET_IE (1u << 17)
#define RESTART (1u << 16)
#define I2C_READ (1u << 19)

static NTSTATUS BusSetup(MOCHA_BOARD *b)
{
    ULONG i;
    Bits(b, PinBus, 0, 0x7f, 0x20);
    Bits(b, PinBus, 4, 0x7f, 0x20);
    Put(b, GpioC, 0, 0x3000);
    Put(b, Car, 0x320, 1u << 12);
    KeStallExecutionProcessor(2);
    Put(b, Car, 0x304, 1u << 12);
    KeStallExecutionProcessor(2);
    if (Reg(b, Bus, 0x1c) & (1u << 8)) return STATUS_DEVICE_BUSY;
    /* PLLP is 408 MHz on T124. Divide by 5, then 26*8 for ~392 kHz. */
    Bits(b, Car, 0x124, 0xe000ffff, 4);
    Put(b, Bus, 0x64, 0);
    Put(b, Bus, 0x6c, 0x00190001);
    Put(b, Bus, 0, 0xc00);
    Bits(b, Bus, 0x20, 4, 4);
    Put(b, Bus, 0x8c, 1);
    for (i = 0; i < 1000 && (Reg(b, Bus, 0x8c) & 1); i++) KeStallExecutionProcessor(2);
    if (i == 1000) return STATUS_IO_TIMEOUT;
    Bits(b, Bus, 0x5c, 3, 3);
    for (i = 0; i < 1000 && (Reg(b, Bus, 0x5c) & 3); i++) KeStallExecutionProcessor(2);
    if (i == 1000) return STATUS_IO_TIMEOUT;
    return STATUS_SUCCESS;
}

NTSTATUS MochaBusEnter(MOCHA_BOARD *b)
{
    LARGE_INTEGER timeout;
    NTSTATUS status;
    timeout.QuadPart = -20000000;
    status = KeWaitForSingleObject(b->busLock, Executive, KernelMode, FALSE, &timeout);
    if (status != STATUS_SUCCESS) return STATUS_DEVICE_BUSY;
    status = BusSetup(b);
    if (!NT_SUCCESS(status)) MochaBusLeave(b);
    return status;
}
VOID MochaBusLeave(MOCHA_BOARD *b)
{
    KeSetEvent(b->busLock, IO_NO_INCREMENT, FALSE);
}
static VOID Header(MOCHA_BOARD *b, ULONG n, ULONG flags)
{
    Put(b, Bus, 0x50, ((ULONG)++b->packet << 16) | 0x10);
    Put(b, Bus, 0x50, n - 1);
    Put(b, Bus, 0x50, flags);
}
static NTSTATUS Transfer(MOCHA_BOARD *b, UCHAR addr, UCHAR reg,
                         const UCHAR *write, PUCHAR read, ULONG len)
{
    ULONG done = 0, total = len + (read ? 0 : 1), i, fifo, irq, words, j, v;
    ULONG wire = (ULONG)addr << 1;
    NTSTATUS status = STATUS_IO_TIMEOUT;
    if (!len || len > 1023) return STATUS_INVALID_BUFFER_SIZE;
    if (Reg(b, Bus, 0x1c) & (1u << 8)) return STATUS_DEVICE_BUSY;
    if ((Reg(b, Bus, 0x60) & 0xff) != 0x80) return STATUS_DEVICE_NOT_READY;
    Put(b, Bus, 0x68, 0xff);
    if (read) {
        Header(b, 1, wire | RESTART);
        Put(b, Bus, 0x50, reg);
        Header(b, len, wire | I2C_READ | PACKET_IE);
    } else Header(b, total, wire | PACKET_IE);
    for (i = 0; i < 24000; i++) {
        irq = Reg(b, Bus, 0x68);
        if (irq & IRQ_ERRORS) { status = (irq & 8) ? STATUS_NO_SUCH_DEVICE : STATUS_IO_DEVICE_ERROR; break; }
        fifo = Reg(b, Bus, 0x60);
        words = read ? fifo & 15 : (fifo >> 4) & 15;
        if (words > 8 || (read && words > (total - done + 3)/4)) { status = STATUS_DATA_ERROR; break; }
        while (words-- && done < total) {
            v = read ? Reg(b, Bus, 0x54) : 0;
            for (j = 0; j < 4 && done < total; j++, done++) {
                if (read) read[done] = (UCHAR)(v >> (8*j));
                else v |= (ULONG)(done ? write[done-1] : reg) << (8*j);
            }
            if (!read) Put(b, Bus, 0x50, v);
        }
        if (done == total && (irq & IRQ_DONE) && !(Reg(b, Bus, 0x1c) & 0x100) &&
            (Reg(b, Bus, 0x60) & 0xff) == 0x80) { status = STATUS_SUCCESS; break; }
        KeStallExecutionProcessor(2);
    }
    Put(b, Bus, 0x68, 0xff);
    if (!NT_SUCCESS(status)) {
        /* Abandon a partially transmitted message while the shared lock is held. */
        Put(b, Car, 0x300, 1u << 12);
        KeStallExecutionProcessor(2);
        (void)BusSetup(b);
    }
    return status;
}
NTSTATUS MochaBusGet(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, PUCHAR out, ULONG len)
{
    return Transfer(b, addr, reg, NULL, out, len);
}
NTSTATUS MochaBusPut(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, const UCHAR *data, ULONG len)
{
    return Transfer(b, addr, reg, data, NULL, len);
}
