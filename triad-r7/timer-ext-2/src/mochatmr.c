/*
 * The clock of Windows on the Mi Pad 1: a HAL extension for the timers of the Tegra K1.
 *
 * The firmware of this project publishes no GTDT, because the generic timers of the processors 1 to 3 have no frequency set. It names
 * this extension in the table CSRT instead (group NVDA, device 000A). Windows for ARM32 brings no driver for these timers, and
 * without one it stands still at its logo.
 *
 * Written after two public sources: nthalext.h of the Windows driver kit (the interface), and the timers as Linux describes them
 * (drivers/clocksource/timer-tegra.c, drivers/rtc/rtc-tegra.c: names and meaning of the registers).
 *
 * An extension has no import table. The HAL calls the entry point with a version, a place for the address of our table of functions,
 * and the address of its own table.
 */
#include <nthalext.h>

#define TIMERS          0x60005000u
#define TIMERS_SIZE     0x1000u
#define CNTR_1US        0x10                    /* counts microseconds, 32 bits, never stops */
#define CNTR_FREEZE     0x4c                    /* 0: goes on also while a debugger holds a processor */
#define PTV             0x0                     /* of a timer: what it counts down from */
#define PTV_EN          (1u << 31)
#define PTV_PER         (1u << 30)
#define PTV_COUNT       29                      /* bits */
#define PCR             0x4
#define PCR_INTR_CLR    (1u << 30)

#define RTC             0x7000e000u
#define RTC_SIZE        0x100u
#define RTC_BUSY        0x04                    /* bit 0: a write is still on its way to the slow side */
#define RTC_SECONDS     0x08
#define RTC_MILLI       0x10
#define RTC_DOWN_SEC    0x20                    /* alarms that count down, in seconds and in milliseconds */
#define RTC_DOWN_MILLI  0x24
#define RTC_DOWN_EN     (1u << 31)
#define RTC_DOWN_REPEAT (1u << 30)
#define RTC_INTR_MASK   0x28                    /* which of the five alarms may interrupt */
#define RTC_INTR_STATUS 0x2c
#define RTC_INTR_SEC    (1u << 3)
#define RTC_INTR_MILLI  (1u << 4)
#define RTC_INTR_ALL    0x1f
#define RTC_GSI         34

#define RTC_ID          0x1000                  /* the clock; its alarm is the next number */

/* What the HAL gives to an extension. Only the three that are used have a name. */
typedef struct _HAL_TABLE {
    NTSTATUS (*Register)(ULONG Handle, PCSRT_RESOURCE_GROUP_HEADER Group, PCSRT_RESOURCE_DESCRIPTOR_HEADER Descriptor, PVOID Info);
    PVOID NotUsed1[2];
    PVOID (*Map)(PHYSICAL_ADDRESS Address, SIZE_T Bytes, MEMORY_CACHING_TYPE Cache);
    PVOID NotUsed4;
    NTSTATUS (*Claim)(PHYSICAL_ADDRESS Address, ULONG Bytes);
} HAL_TABLE;
_Static_assert(__builtin_offsetof(HAL_TABLE, Map) == 0x0c && __builtin_offsetof(HAL_TABLE, Claim) == 0x14, "place in the table");
_Static_assert(sizeof(TIMER_INITIALIZATION_BLOCK) == 104, "size of the block");

typedef struct _TIMER { ULONG At; } TIMER;       /* where its two registers are; the HAL keeps a copy for each */

static const HAL_TABLE *Hal;
static volatile UCHAR *Timers, *Rtc;
static const struct { USHORT At, Gsi; } Channel[4] = { { 0x00, 32 }, { 0x08, 33 }, { 0x50, 73 }, { 0x58, 74 } };

static ULONG Get(volatile UCHAR *Base, ULONG At)
{
    ULONG Value = *(volatile ULONG *)(Base + At);
    __dmb(_ARM_BARRIER_SY);
    return Value;
}

static void Set(volatile UCHAR *Base, ULONG At, ULONG Value)
{
    __dsb(_ARM_BARRIER_SY);
    *(volatile ULONG *)(Base + At) = Value;
}

static PVOID Map(ULONG Address, ULONG Bytes)
{
    PHYSICAL_ADDRESS Where;

    Where.QuadPart = Address;
    return Hal->Map(Where, Bytes, MmNonCached);
}

static NTSTATUS Prepare(void)
{
    if (!Timers) {
        Timers = Map(TIMERS, TIMERS_SIZE);
        if (!Timers)
            return STATUS_INSUFFICIENT_RESOURCES;
    }
    Set(Timers, CNTR_FREEZE, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS CounterInitialize(PVOID Data)
{
    UNREFERENCED_PARAMETER(Data);
    return Prepare();
}

static ULONGLONG CounterQuery(PVOID Data)
{
    UNREFERENCED_PARAMETER(Data);
    return Get(Timers, CNTR_1US);
}

static void TimerStop(PVOID Data)
{
    Set(Timers, ((TIMER *)Data)->At + PTV, 0);
    Get(Timers, ((TIMER *)Data)->At + PTV);     /* it has arrived before the next step */
}

static void TimerAcknowledge(PVOID Data)
{
    Set(Timers, ((TIMER *)Data)->At + PCR, PCR_INTR_CLR);
}

static NTSTATUS TimerInitialize(PVOID Data)
{
    NTSTATUS Status = Prepare();

    if (NT_SUCCESS(Status)) {
        TimerStop(Data);
        TimerAcknowledge(Data);
    }
    return Status;
}

static NTSTATUS TimerArm(PVOID Data, TIMER_MODE Mode, ULONGLONG Ticks)
{
    /* The interrupt comes one microsecond after the count has reached 0. */
    if ((Mode != TimerModePeriodic && Mode != TimerModeOneShot) || !Ticks || Ticks > 1u << PTV_COUNT)
        return STATUS_INVALID_PARAMETER;
    Set(Timers, ((TIMER *)Data)->At + PTV, ((ULONG)Ticks - 1) | PTV_EN | (Mode == TimerModePeriodic ? PTV_PER : 0));
    return STATUS_SUCCESS;
}

static NTSTATUS RtcInitialize(PVOID Data)
{
    UNREFERENCED_PARAMETER(Data);
    if (!Rtc)
        Rtc = Map(RTC, RTC_SIZE);
    return Rtc ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

/* Milliseconds. Reading them latches the seconds in a shadow register, but that one is for one reader only: another processor may ask
   at the same time. So the seconds are read before and after. */
static ULONGLONG RtcQuery(PVOID Data)
{
    ULONG Seconds = Get(Rtc, RTC_SECONDS), Before, Milli;

    UNREFERENCED_PARAMETER(Data);
    do {
        Before = Seconds;
        Milli = Get(Rtc, RTC_MILLI);
        Seconds = Get(Rtc, RTC_SECONDS);
    } while (Seconds != Before);
    return (ULONGLONG)Seconds * 1000 + Milli;
}

/* The clock runs on its own slow supply: a write takes up to some hundred microseconds. The limit is far beyond that. */
static BOOLEAN RtcReady(void)
{
    ULONG i;

    for (i = 0; i < 200000; i++)
        if (!(Get(Rtc, RTC_BUSY) & 1))
            return TRUE;
    return FALSE;
}

static BOOLEAN RtcSet(ULONG At, ULONG Value)
{
    if (!RtcReady())
        return FALSE;
    Set(Rtc, At, Value);
    return RtcReady();
}

static void AlarmStop(PVOID Data)
{
    UNREFERENCED_PARAMETER(Data);
    RtcSet(RTC_INTR_MASK, 0);
    RtcSet(RTC_DOWN_SEC, 0);
    RtcSet(RTC_DOWN_MILLI, 0);
}

static void AlarmAcknowledge(PVOID Data)
{
    UNREFERENCED_PARAMETER(Data);
    RtcSet(RTC_INTR_STATUS, RTC_INTR_ALL);
}

static NTSTATUS AlarmInitialize(PVOID Data)
{
    NTSTATUS Status = RtcInitialize(Data);

    if (NT_SUCCESS(Status) && !RtcSet(RTC_INTR_MASK, 0))
        Status = STATUS_IO_TIMEOUT;
    return Status;
}

static NTSTATUS AlarmArm(PVOID Data, TIMER_MODE Mode, ULONGLONG Ticks)
{
    ULONG Value, How = RTC_DOWN_EN | (Mode == TimerModePeriodic ? RTC_DOWN_REPEAT : 0);
    BOOLEAN Long = Ticks > 60000;

    UNREFERENCED_PARAMETER(Data);
    /* more than 2^32 milliseconds: 49 days, longer than anything asks for, and no 64-bit division is needed */
    if ((Mode != TimerModePeriodic && Mode != TimerModeOneShot) || !Ticks || Ticks >> 32)
        return STATUS_INVALID_PARAMETER;
    Value = Long ? (ULONG)Ticks / 1000 : (ULONG)Ticks;
    if (!RtcSet(RTC_INTR_MASK, 0) || !RtcSet(Long ? RTC_DOWN_MILLI : RTC_DOWN_SEC, 0) || !RtcSet(Long ? RTC_DOWN_SEC : RTC_DOWN_MILLI, Value | How) ||
        !RtcSet(RTC_INTR_MASK, Long ? RTC_INTR_SEC : RTC_INTR_MILLI))
        return STATUS_IO_TIMEOUT;
    return STATUS_SUCCESS;
}

static NTSTATUS Claim(ULONG Address, ULONG Bytes)
{
    PHYSICAL_ADDRESS Where;

    Where.QuadPart = Address;
    return Hal->Claim(Where, Bytes);
}

static NTSTATUS Register(ULONG Handle, PCSRT_RESOURCE_GROUP_HEADER Group, ULONG Id, TIMER_INITIALIZATION_BLOCK *Block)
{
    CSRT_RESOURCE_DESCRIPTOR_HEADER Descriptor;

    Descriptor.Length = sizeof(Descriptor);
    Descriptor.Type = CSRT_RD_TYPE_TIMER;
    Descriptor.Subtype = CSRT_RD_SUBTYPE_TIMER;
    Descriptor.Uid = Id;
    INITIALIZE_TIMER_HEADER(Block);
    Block->MaxDivisor = 1;
    Block->KnownType = TimerUnknown;
    Block->Identifier = 0;                      /* as it has always run on the tablet; the header asks for the Uid */
    return Hal->Register(Handle, Group, &Descriptor, Block);
}

static NTSTATUS AddGroup(ULONG Handle, PCSRT_RESOURCE_GROUP_HEADER Group)
{
    TIMER_INITIALIZATION_BLOCK Block;
    TIMER Timer;
    NTSTATUS Status;
    ULONG i;

    Status = Claim(TIMERS, TIMERS_SIZE);
    if (NT_SUCCESS(Status))
        Status = Claim(RTC, RTC_SIZE);
    if (!NT_SUCCESS(Status))
        return Status;

    RtlZeroMemory(&Block, sizeof(Block));
    Block.FunctionTable.Initialize = CounterInitialize;
    Block.FunctionTable.QueryCounter = CounterQuery;
    Block.CounterBitWidth = 32;
    Block.CounterFrequency = 1000000;
    Block.Capabilities = TIMER_COUNTER_READABLE;
    Status = Register(Handle, Group, 0, &Block);

    for (i = 0; NT_SUCCESS(Status) && i < ARRAYSIZE(Channel); i++) {
        RtlZeroMemory(&Block, sizeof(Block));
        Timer.At = Channel[i].At;
        Block.FunctionTable.Initialize = TimerInitialize;
        Block.FunctionTable.AcknowledgeInterrupt = TimerAcknowledge;
        Block.FunctionTable.ArmTimer = TimerArm;
        Block.FunctionTable.Stop = TimerStop;
        Block.InternalData = &Timer;
        Block.InternalDataSize = sizeof(Timer);
        Block.CounterBitWidth = PTV_COUNT;
        Block.CounterFrequency = 1000000;
        Block.Capabilities = TIMER_GENERATES_LINE_BASED_INTERRUPTS | TIMER_PERIODIC_CAPABLE | TIMER_ONE_SHOT_CAPABLE;
        Block.Interrupt.Gsi = Channel[i].Gsi;
        Block.Interrupt.Polarity = InterruptActiveHigh;
        Block.Interrupt.Mode = LevelSensitive;
        Status = Register(Handle, Group, i + 1, &Block);
    }
    if (!NT_SUCCESS(Status))
        return Status;

    RtlZeroMemory(&Block, sizeof(Block));
    Block.FunctionTable.Initialize = RtcInitialize;
    Block.FunctionTable.QueryCounter = RtcQuery;
    Block.CounterBitWidth = 42;                 /* 2^32 seconds in milliseconds */
    Block.CounterFrequency = 1000;
    Block.Capabilities = TIMER_COUNTER_READABLE | TIMER_ALWAYS_ON;
    Status = Register(Handle, Group, RTC_ID, &Block);
    if (!NT_SUCCESS(Status))
        return Status;

    Block.FunctionTable.Initialize = AlarmInitialize;
    Block.FunctionTable.AcknowledgeInterrupt = AlarmAcknowledge;
    Block.FunctionTable.ArmTimer = AlarmArm;
    Block.FunctionTable.Stop = AlarmStop;
    Block.Capabilities = TIMER_GENERATES_LINE_BASED_INTERRUPTS | TIMER_PERIODIC_CAPABLE | TIMER_ONE_SHOT_CAPABLE | TIMER_ALWAYS_ON;
    Block.Interrupt.Gsi = RTC_GSI;
    Block.Interrupt.Polarity = InterruptActiveHigh;
    Block.Interrupt.Mode = LevelSensitive;
    return Register(Handle, Group, RTC_ID + 1, &Block);
}

static struct { NTSTATUS (*AddGroup)(ULONG, PCSRT_RESOURCE_GROUP_HEADER); } Ours = { AddGroup };

NTSTATUS MochaTimerEntry(ULONG Version, PVOID *Table, const HAL_TABLE *From)
{
    if (Version)
        return STATUS_NOINTERFACE;
    Hal = From;
    *Table = &Ours;
    return STATUS_SUCCESS;
}
