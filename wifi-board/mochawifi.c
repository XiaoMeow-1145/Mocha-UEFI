/* Mocha SDMMC1 fixed SDIO host. Transfer state derives from the project's SDMMC3 PIO host. */
#include <ntifs.h>
#include <sdport.h>
#include "sdhc.h"

#define MOCHA_MAX_KHZ 25000UL
#define MOCHA_MAX_BLOCKS 128U
#define MOCHA_PIO_EVENTS (SDHC_IS_BUFFER_READ_READY | SDHC_IS_BUFFER_WRITE_READY)
#define MOCHA_IRQS (SDHC_IS_CMD_COMPLETE | SDHC_IS_TRANSFER_COMPLETE | MOCHA_PIO_EVENTS | SDHC_IS_CARD_INTERRUPT | SDHC_IS_ERROR_INTERRUPT)
#define MOCHA_ERROR_BITS 0x23ffU

C_ASSERT(sizeof(SDPORT_INITIALIZATION_DATA) == 0x4c);
C_ASSERT(FIELD_OFFSET(SDPORT_INITIALIZATION_DATA, GetWriteProtectState) == 0x38);
C_ASSERT(FIELD_OFFSET(SDPORT_INITIALIZATION_DATA, PrivateExtensionSize) == 0x44);
C_ASSERT(FIELD_OFFSET(SDPORT_SLOT_EXTENSION, PrivateExtension) == 8);
C_ASSERT(FIELD_OFFSET(SDPORT_REQUEST, Command) == 8);
C_ASSERT(FIELD_OFFSET(SDPORT_REQUEST, RequiredEvents) == 0x50);
C_ASSERT(FIELD_OFFSET(SDPORT_REQUEST, Status) == 0x54);
C_ASSERT(FIELD_OFFSET(SDPORT_CAPABILITIES, PioTransferMaxThreshold) == 0x18);
C_ASSERT(FIELD_OFFSET(SDPORT_CAPABILITIES, Flags) == 0x24);

typedef struct {
    SDHC_EXTENSION Host; /* The original sample's capability and response helpers consume this prefix. */
    PSD_MINIPORT Miniport;
    KSPIN_LOCK RequestLock;
    PSDPORT_REQUEST TransferRequest; /* Same request across the command and all its PIO phases. */
    NTSTATUS TransferStatus;
    ULONG ParentHz;
    ULONG EarlyEvents;
    USHORT Remaining;
    USHORT BlockSize;
    BOOLEAN Reading;
    BOOLEAN Resetting;
    volatile LONG Ready;
} MOCHA_SLOT;

/* Read in a kernel debugger using the RVA in build.json. Resident single-board counters. */
struct {
    volatile LONG Cmd5, Cmd52, Cmd53, Dat1Interrupts;
    volatile ULONG LastR4, LastR5, LastCmd52Argument, LastCmd53Argument;
} MochaWifiCounters;

NTSTATUS MochaBoardInteger(PSD_MINIPORT miniport, const CHAR method[4], PULONG value);
NTSTATUS MochaGetSlotCount(PSD_MINIPORT miniport, PUCHAR count)
{
    *count = 0;
    if (miniport->ConfigurationInfo.BusType != SdBusTypeAcpi) return STATUS_NOT_SUPPORTED;
    *count = 1;
    return STATUS_SUCCESS;
}

static VOID MochaHostSettings(SDHC_EXTENSION *h)
{
    ULONG vendor = SdhcReadRegisterUlong(h, 0x100);
    USHORT control = SdhcReadRegisterUshort(h, SDHC_HOST_CONTROL2);
    SdhcWriteRegisterUlong(h, 0x100, (vendor & ~0x1fff000fUL) | (2UL << 24) | 9);
    SdhcWriteRegisterUshort(h, SDHC_HOST_CONTROL2, (control & ~0x1007) | SDHC_HC2_1_8V_SIGNALING);
    SdhcWriteRegisterUchar(h, SDHC_TIMEOUT_CONTROL, 14);
}

NTSTATUS MochaSetClock(MOCHA_SLOT *s, ULONG khz);

static NTSTATUS MochaIdentifyVoltage(MOCHA_SLOT *s)
{
    SDHC_EXTENSION *h = &s->Host;
    PSDPORT_CAPABILITIES caps = &h->Capabilities;
    ULONG poll, state = 0, r4;
    NTSTATUS status;
    /* SDIO R4 describes the independently powered module's VDD window. The
     * board never changes the 1.8 V I/O rail when the port selects a window. */
    SdhcWriteRegisterUchar(h, SDHC_POWER_CONTROL, SDHC_PC_1_8V | SDHC_PC_BUS_POWER);
    status = MochaSetClock(s, 400);
    if (!NT_SUCCESS(status)) return status;
    SdhcWriteRegisterUlong(h, SDHC_INTERRUPT_SIGNAL_ENABLE, 0);
    SdhcWriteRegisterUlong(h, SDHC_INTERRUPT_STATUS_ENABLE, ((ULONG)MOCHA_ERROR_BITS << 16) | 0x8001);
    SdhcWriteRegisterUlong(h, SDHC_INTERRUPT_STATUS, MAXULONG);
    if (SdhcReadRegisterUlong(h, SDHC_PRESENT_STATE) & SDHC_PS_CMD_INHIBIT) {
        status = STATUS_DEVICE_BUSY;
    } else {
        SdhcWriteRegisterUlong(h, SDHC_ARGUMENT, 0);
        SdhcWriteRegisterUlong(h, SDHC_TRANSFER_MODE, 0x05020000); /* CMD5(0), R4, no CRC/index. */
        for (poll = 0; poll < 1000; ++poll) {
            state = SdhcReadRegisterUlong(h, SDHC_INTERRUPT_STATUS);
            if (state & 0xffff8001) break;
            SdPortWait(100);
        }
        if (state & 0xffff8000) status = STATUS_IO_DEVICE_ERROR;
        else if (!(state & 1)) status = STATUS_IO_TIMEOUT;
        else {
            r4 = SdhcReadRegisterUlong(h, SDHC_RESPONSE);
            MochaWifiCounters.LastR4 = r4;
            InterlockedIncrement(&MochaWifiCounters.Cmd5);
            caps->Supported.Voltage18V = !!(r4 & (1UL << 7));
            caps->Supported.Voltage30V = !!(r4 & (3UL << 17));
            caps->Supported.Voltage33V = !!(r4 & (3UL << 20));
            if (!(r4 & (7UL << 28)) || !(caps->Supported.Voltage18V || caps->Supported.Voltage30V || caps->Supported.Voltage33V))
                status = STATUS_DEVICE_CONFIGURATION_ERROR;
        }
    }
    SdhcWriteRegisterUlong(h, SDHC_INTERRUPT_STATUS_ENABLE, 0);
    SdhcWriteRegisterUlong(h, SDHC_INTERRUPT_STATUS, MAXULONG);
    MochaSetClock(s, 0);
    return status;
}

NTSTATUS MochaInitialize(PVOID storage, PHYSICAL_ADDRESS pa, PVOID va, ULONG length, BOOLEAN dump)
{
    MOCHA_SLOT *s = storage;
    PSDPORT_SLOT_EXTENSION port = CONTAINING_RECORD(storage, SDPORT_SLOT_EXTENSION, PrivateExtension);
    PSDPORT_CAPABILITIES caps = &s->Host.Capabilities;
    USHORT version;
    ULONG hw, hz;
    NTSTATUS status;
    RtlZeroMemory(s, sizeof(*s));
    if (dump || !va || pa.QuadPart != 0x700b0000 || length != 0x200 || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    s->Miniport = port->Miniport;
    status = MochaBoardInteger(s->Miniport, "MCKH", &hz);
    if (!NT_SUCCESS(status)) return status;
    if (hz != 48000000) return STATUS_DEVICE_CONFIGURATION_ERROR;
    version = SdPortReadRegisterUshort(va, SDHC_VERSION);
    hw = SdPortReadRegisterUlong(va, SDHC_CAPABILITIES);
    if (!hw || hw == MAXULONG || ((version & 0xff) > SDHC_SPEC_VERSION_3 && version != 0x0303))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    KeInitializeSpinLock(&s->RequestLock);
    s->Host.BaseAddress = va;
    s->Host.PhysicalBaseAddress = pa;
    s->Host.BaseAddressSpaceSize = length;
    s->Host.Removable = FALSE;
    s->Host.SpecVersion = caps->SpecVersion = version == 0x0303 ? SDHC_SPEC_VERSION_3 : (UCHAR)version;
    s->ParentHz = hz;
    caps->MaximumOutstandingRequests = 1;
    caps->MaximumBlockSize = 512;
    caps->MaximumBlockCount = MOCHA_MAX_BLOCKS;
    caps->BaseClockFrequencyKhz = hz / 1000;
    caps->PioTransferMaxThreshold = 512 * MOCHA_MAX_BLOCKS;
    caps->Flags.UsePioForRead = caps->Flags.UsePioForWrite = 1;
    caps->Supported.DriverTypeB = caps->Supported.SignalingVoltage18V = 1;
    MochaHostSettings(&s->Host);
    status = MochaIdentifyVoltage(s);
    if (!NT_SUCCESS(status)) return status;
    WriteRelease(&s->Ready, TRUE);
    return STATUS_SUCCESS;
}

VOID MochaGetSlotCapabilities(PVOID storage, PSDPORT_CAPABILITIES capabilities)
{
    MOCHA_SLOT *slot = storage;
    if (ReadAcquire(&slot->Ready)) {
        SdhcGetSlotCapabilities(storage, capabilities);
    } else {
        RtlZeroMemory(capabilities, sizeof(*capabilities));
        /* SDPORT initializes a request pool even for an unavailable slot. */
        capabilities->MaximumOutstandingRequests = 1;
        capabilities->MaximumBlockSize = 512;
        capabilities->MaximumBlockCount = 1;
        capabilities->PioTransferMaxThreshold = 512;
        capabilities->Flags.UsePioForRead = capabilities->Flags.UsePioForWrite = 1;
    }
}

VOID MochaGetResponse(PVOID storage, PSDPORT_COMMAND command, PVOID response)
{
    MOCHA_SLOT *slot = storage;
    UCHAR length;
    if (ReadAcquire(&slot->Ready)) {
        SdhcSlotGetResponse(storage, command, response);
    } else {
        length = SdhcGetResponseLength(command);
        if (length && length <= 16) RtlZeroMemory(response, length);
    }
}

BOOLEAN MochaGetWriteProtectState(PVOID storage)
{
    UNREFERENCED_PARAMETER(storage);
    return FALSE; /* Fixed SDIO functions have no write-protect contact. */
}

BOOLEAN MochaGetCardDetectState(PVOID storage)
{
    return (BOOLEAN)ReadAcquire(&((MOCHA_SLOT *)storage)->Ready);
}

NTSTATUS MochaSetClock(MOCHA_SLOT *s, ULONG khz)
{
    SDHC_EXTENSION *h = &s->Host;
    ULONG target, divisor = 1, code, poll;
    USHORT clk;
    if (khz > MOCHA_MAX_KHZ) return STATUS_NOT_SUPPORTED;
    if (khz && !s->ParentHz) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (khz) {
        target = khz * 1000;
        if (h->SpecVersion >= SDHC_SPEC_VERSION_3) {
            divisor = (s->ParentHz + target - 1) / target;
            if (divisor > 1) divisor = (divisor + 1) & ~1U;
            if (divisor > 2046) return STATUS_NOT_SUPPORTED;
        } else {
            while (divisor < 256 && divisor * (ULONGLONG)target < s->ParentHz) divisor *= 2;
            if (divisor * (ULONGLONG)target < s->ParentHz) return STATUS_NOT_SUPPORTED;
        }
    }
    SdhcWriteRegisterUshort(h, SDHC_CLOCK_CONTROL, 0);
    if (!khz) return STATUS_SUCCESS;
    code = divisor / 2;
    clk = (USHORT)(((code & 0xff) << 8) | ((code & 0x300) >> 2) | SDHC_CC_INTERNAL_CLOCK_ENABLE);
    SdhcWriteRegisterUshort(h, SDHC_CLOCK_CONTROL, clk);
    for (poll = 0; poll < 100; ++poll) {
        if (SdhcReadRegisterUshort(h, SDHC_CLOCK_CONTROL) & SDHC_CC_CLOCK_STABLE) {
            SdhcWriteRegisterUshort(h, SDHC_CLOCK_CONTROL, clk | SDHC_CC_CLOCK_ENABLE);
            SdPortWait(10000);
            return STATUS_SUCCESS;
        }
        SdPortWait(100);
    }
    SdhcWriteRegisterUshort(h, SDHC_CLOCK_CONTROL, 0);
    return STATUS_IO_TIMEOUT;
}

/* The caller holds RequestLock and owns r. Publish the phase result before letting
 * the port re-enter on another processor. 15035 queues one completion DPC per slot. */
static VOID MochaCompleteLocked(MOCHA_SLOT *s, PSDPORT_REQUEST r, NTSTATUS status, KIRQL oldIrql)
{
    if (s->TransferRequest == r && (!s->Remaining ||
        (!NT_SUCCESS(status) && status != STATUS_MORE_PROCESSING_REQUIRED))) {
        s->TransferRequest = NULL;
        s->Remaining = 0;
        s->EarlyEvents = 0;
    }
    r->RequiredEvents = 0;
    r->Status = status;
    s->Host.OutstandingRequests[0] = NULL;
    KeReleaseSpinLock(&s->RequestLock, oldIrql);
    SdPortCompleteRequest(r, status);
}

static NTSTATUS MochaReset(MOCHA_SLOT *s, SDPORT_RESET_TYPE type)
{
    SDHC_EXTENSION *h = &s->Host;
    UCHAR mask, ctrl;
    ULONG i;
    KIRQL oldIrql;
    NTSTATUS interrupted;
    PSDPORT_REQUEST active;
    switch (type) {
    case SdResetTypeAll: mask = SDHC_RESET_ALL; break;
    case SdResetTypeCmd: mask = SDHC_RESET_CMD; break;
    case SdResetTypeDat: mask = SDHC_RESET_DAT; break;
    default: return STATUS_INVALID_PARAMETER;
    }
    KeAcquireSpinLock(&s->RequestLock, &oldIrql);
    if (s->Resetting) {
        KeReleaseSpinLock(&s->RequestLock, oldIrql);
        return STATUS_DEVICE_BUSY;
    }
    s->Resetting = TRUE;
    KeReleaseSpinLock(&s->RequestLock, oldIrql);
    SdhcWriteRegisterUchar(h, SDHC_RESET, mask);
    for (i = 0; i < 100; ++i) {
        if (!(SdhcReadRegisterUchar(h, SDHC_RESET) & mask)) break;
        SdPortWait(1000);
    }
    if (i != 100 && type == SdResetTypeAll) {
        /* Normal speed and PIO. Preserve the board pad setup and vendor tuning. */
        ctrl = SdhcReadRegisterUchar(h, SDHC_HOST_CONTROL);
        ctrl &= ~(SDHC_HC_ENABLE_HIGH_SPEED | SDHC_HC_DMA_SELECT_MASK | SDHC_HC_DATA_WIDTH_8BIT | SDHC_HC_DATA_WIDTH_4BIT);
        SdhcWriteRegisterUchar(h, SDHC_HOST_CONTROL, ctrl);
        MochaHostSettings(h);
    }
    interrupted = i == 100 ? STATUS_IO_TIMEOUT : STATUS_CANCELLED;
    KeAcquireSpinLock(&s->RequestLock, &oldIrql);
    s->Resetting = FALSE;
    active = h->OutstandingRequests[0];
    s->Remaining = 0;
    s->EarlyEvents = 0;
    s->TransferStatus = interrupted; /* A queued StartTransfer still owns its completion. */
    if (active) MochaCompleteLocked(s, active, interrupted, oldIrql);
    else KeReleaseSpinLock(&s->RequestLock, oldIrql);
    return i == 100 ? STATUS_IO_TIMEOUT : STATUS_SUCCESS;
}

NTSTATUS MochaBusOperation(PVOID storage, PSDPORT_BUS_OPERATION op)
{
    MOCHA_SLOT *s = storage;
    SDHC_EXTENSION *h = &s->Host;
    UCHAR ctrl, power;
    if (!ReadAcquire(&s->Ready)) return STATUS_DEVICE_NOT_READY;
    switch (op->Type) {
    case SdResetHost: return MochaReset(s, op->Parameters.ResetType);
    case SdSetClock: return MochaSetClock(s, op->Parameters.FrequencyKhz);
    case SdSetVoltage:
        switch (op->Parameters.Voltage) {
        case SdBusVoltageOff: power = 0; break;
        case SdBusVoltage18: if (!h->Capabilities.Supported.Voltage18V) return STATUS_NOT_SUPPORTED; goto supported_window;
        case SdBusVoltage30: if (!h->Capabilities.Supported.Voltage30V) return STATUS_NOT_SUPPORTED; goto supported_window;
        case SdBusVoltage33: if (!h->Capabilities.Supported.Voltage33V) return STATUS_NOT_SUPPORTED;
        supported_window: power = SDHC_PC_1_8V | SDHC_PC_BUS_POWER; break;
        default: return STATUS_NOT_SUPPORTED;
        }
        break;
    case SdSetPower:
        power = op->Parameters.PowerEnabled ? SDHC_PC_1_8V | SDHC_PC_BUS_POWER : 0;
        break;
    case SdSetBusWidth:
        if (op->Parameters.BusWidth != SdBusWidth1Bit && op->Parameters.BusWidth != SdBusWidth4Bit)
            return STATUS_NOT_SUPPORTED;
        ctrl = SdhcReadRegisterUchar(h, SDHC_HOST_CONTROL) & ~(SDHC_HC_DATA_WIDTH_8BIT | SDHC_HC_DATA_WIDTH_4BIT);
        if (op->Parameters.BusWidth == SdBusWidth4Bit) ctrl |= SDHC_HC_DATA_WIDTH_4BIT;
        SdhcWriteRegisterUchar(h, SDHC_HOST_CONTROL, ctrl);
        return STATUS_SUCCESS;
    case SdSetBusSpeed: return op->Parameters.BusSpeed == SdBusSpeedNormal ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
    case SdSetSignalingVoltage:
        /* Enumeration can request the legacy signaling mode on a fixed 1.8 V slot.
         * Both protocol states use the same physical pads. No regulator transition/CMD11. */
        if (op->Parameters.SignalingVoltage != SdSignalingVoltage18 && op->Parameters.SignalingVoltage != SdSignalingVoltage33)
            return STATUS_INVALID_PARAMETER;
        return (SdhcReadRegisterUshort(h, SDHC_HOST_CONTROL2) & SDHC_HC2_1_8V_SIGNALING) ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
    case SdSetBlockGapInterrupt:
        ctrl = SdhcReadRegisterUchar(h, SDHC_BLOCKGAP_CONTROL) & ~SDHC_BGC_INTERRUPT_ENABLE;
        if (op->Parameters.BlockGapIntEnabled) ctrl |= SDHC_BGC_INTERRUPT_ENABLE;
        SdhcWriteRegisterUchar(h, SDHC_BLOCKGAP_CONTROL, ctrl);
        return STATUS_SUCCESS;
    case SdSetDriverType: return op->Parameters.DriverType == SdDriverTypeB ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
    case SdSetPresetValue: return op->Parameters.PresetValueEnabled ? STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
    default: return STATUS_NOT_SUPPORTED;
    }
    /* T124 SINGLE_POWER_WRITE. External GPIO/rails must be supplied by firmware. */
    SdhcWriteRegisterUchar(h, SDHC_POWER_CONTROL, power);
    SdPortWait(10000);
    return (SdhcReadRegisterUchar(h, SDHC_POWER_CONTROL) & 0x0f) == power ? STATUS_SUCCESS : STATUS_DEVICE_POWER_FAILURE;
}

VOID MochaToggleEvents(PVOID storage, ULONG events, BOOLEAN enable)
{
    MOCHA_SLOT *s = storage;
    USHORT mask = (USHORT)(events & MOCHA_IRQS);
    ULONG value;
    if (!ReadAcquire(&s->Ready)) return;
    value = SdhcReadRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS_ENABLE);
    value = enable ? value | mask : value & ~((ULONG)mask);
    value &= MOCHA_IRQS;
    if (value & SDHC_IS_ERROR_INTERRUPT) value |= (ULONG)MOCHA_ERROR_BITS << 16;
    SdhcWriteRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS_ENABLE, value);
    /* Signal latched errors too. An unverified port watchdog cannot replace error notification. */
    SdhcWriteRegisterUlong(&s->Host, SDHC_INTERRUPT_SIGNAL_ENABLE, value);
}

VOID MochaClearEvents(PVOID storage, ULONG events)
{
    MOCHA_SLOT *s = storage;
    ULONG snapshot;
    ULONG bits = events & MOCHA_IRQS;
    if (!ReadAcquire(&s->Ready)) return;
    snapshot = SdhcReadRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS);
    if (bits & SDHC_IS_ERROR_INTERRUPT) bits |= (ULONG)MOCHA_ERROR_BITS << 16;
    if (snapshot != MAXULONG) SdhcWriteRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS, snapshot & bits);
}

BOOLEAN MochaInterrupt(PVOID storage, PULONG events, PULONG errors, PBOOLEAN changed, PBOOLEAN sdio, PBOOLEAN tuning)
{
    MOCHA_SLOT *s = storage;
    ULONG snapshot;
    *events = *errors = 0;
    *changed = *sdio = *tuning = FALSE;
    if (!ReadAcquire(&s->Ready)) return FALSE;
    snapshot = SdhcReadRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS);
    if (!snapshot || snapshot == MAXULONG) return FALSE;
    *events = snapshot & MOCHA_IRQS;
    *errors = (snapshot >> 16) & MOCHA_ERROR_BITS;
    if ((*events & SDHC_IS_ERROR_INTERRUPT) && !*errors) *errors = SDPORT_GENERIC_IO_ERROR;
    if (*events & SDHC_IS_CARD_INTERRUPT) {
        *sdio = TRUE;
        *events &= ~SDHC_IS_CARD_INTERRUPT;
        InterlockedIncrement(&MochaWifiCounters.Dat1Interrupts);
    }
    SdhcWriteRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS, snapshot);
    return (*events || *errors || *sdio) ? TRUE : FALSE;
}

static NTSTATUS MochaSend(MOCHA_SLOT *s, PSDPORT_REQUEST r)
{
    PSDPORT_COMMAND c = &r->Command;
    SDHC_EXTENSION *h = &s->Host;
    BOOLEAN data = r->Type == SdRequestTypeCommandWithTransfer;
    USHORT flags, mode = 0;
    ULONG inhibit = SDHC_PS_CMD_INHIBIT, state;
    if (c->Index > 63) return STATUS_INVALID_PARAMETER;
    switch (c->ResponseType) {
    case SdResponseTypeNone: flags = 0; break;
    case SdResponseTypeR1: case SdResponseTypeR5: case SdResponseTypeR6: flags = 0x1a; break;
    case SdResponseTypeR1B: case SdResponseTypeR5B: flags = 0x1b; break;
    case SdResponseTypeR2: flags = 0x09; break;
    case SdResponseTypeR3: case SdResponseTypeR4: flags = 0x02; break;
    default: return STATUS_INVALID_PARAMETER;
    }
    switch (c->Type) {
    case SdCommandTypeUndefined: break; /* Normal command */
    case SdCommandTypeSuspend: flags |= 0x40; break;
    case SdCommandTypeResume: flags |= 0x80; break;
    case SdCommandTypeAbort: flags |= 0xc0; break;
    default: return STATUS_INVALID_PARAMETER;
    }
    if ((data || (flags & 3) == 3) && c->Index != 12 && c->Type != SdCommandTypeAbort) inhibit |= SDHC_PS_DAT_INHIBIT;
    if (data) {
        if (c->TransferMethod != SdTransferMethodPio || c->UseAutoCmd23) return STATUS_NOT_SUPPORTED;
        if (c->TransferType < SdTransferTypeSingleBlock || c->TransferType > SdTransferTypeMultiBlockNoStop ||
            (c->TransferType == SdTransferTypeSingleBlock && c->BlockCount != 1) ||
            !c->DataBuffer || !c->BlockSize || c->BlockSize > 512 || !c->BlockCount || c->BlockCount > MOCHA_MAX_BLOCKS ||
            (c->Length && c->Length != (ULONG)c->BlockSize * c->BlockCount) ||
            (c->TransferDirection != SdTransferDirectionRead && c->TransferDirection != SdTransferDirectionWrite))
            return STATUS_INVALID_PARAMETER;
        flags |= SDHC_CMD_DATA_PRESENT;
        if (c->TransferDirection == SdTransferDirectionRead) mode |= SDHC_TM_TRANSFER_READ;
        if (c->TransferType != SdTransferTypeSingleBlock) {
            mode |= SDHC_TM_MULTIBLOCK | SDHC_TM_BLKCNT_ENABLE;
            /* An SDIO block count terminates CMD53; the host must never insert CMD12. */
        }
    } else if (c->TransferType != SdTransferTypeNone && c->TransferType != SdTransferTypeUndefined) {
        return STATUS_INVALID_PARAMETER;
    }
    state = SdhcReadRegisterUlong(h, SDHC_PRESENT_STATE);
    if (state == MAXULONG) return STATUS_DEVICE_NOT_CONNECTED;
    if (state & inhibit) return STATUS_DEVICE_BUSY;
    s->EarlyEvents = 0;
    r->Status = STATUS_SUCCESS;
    r->RequiredEvents = SDHC_IS_CMD_COMPLETE;
    if ((flags & 3) == 3) r->RequiredEvents |= SDHC_IS_TRANSFER_COMPLETE;
    if (data) {
        s->TransferRequest = r;
        s->TransferStatus = STATUS_SUCCESS;
        s->Remaining = c->BlockCount;
        s->BlockSize = c->BlockSize;
        s->Reading = c->TransferDirection == SdTransferDirectionRead;
        r->RequiredEvents |= s->Reading ? SDHC_IS_BUFFER_READ_READY : SDHC_IS_BUFFER_WRITE_READY;
        SdhcWriteRegisterUlong(h, SDHC_BLOCK_SIZE, ((ULONG)c->BlockCount << 16) | c->BlockSize);
    }
    SdhcWriteRegisterUlong(h, SDHC_ARGUMENT, c->Argument);
    /* T124 latches both halves on the 32-bit store. Non-data commands carry zero mode. */
    SdhcWriteRegisterUlong(h, SDHC_TRANSFER_MODE, ((ULONG)((c->Index << 8) | flags) << 16) | mode);
    return STATUS_PENDING;
}

static NTSTATUS MochaPio(MOCHA_SLOT *s, PSDPORT_REQUEST r)
{
    PSDPORT_COMMAND c = &r->Command;
    ULONG pos, i, count, word;
    BOOLEAN read = c->TransferDirection == SdTransferDirectionRead;
    if (!NT_SUCCESS(s->TransferStatus)) return s->TransferStatus;
    if (!s->Remaining || !c->DataBuffer || c->TransferMethod != SdTransferMethodPio ||
        (c->TransferDirection != SdTransferDirectionRead && c->TransferDirection != SdTransferDirectionWrite) ||
        c->BlockSize != s->BlockSize || c->BlockCount != s->Remaining || read != s->Reading)
        return STATUS_INVALID_PARAMETER;
    for (pos = 0; pos < c->BlockSize; pos += 4) {
        count = c->BlockSize - pos;
        if (count > 4) count = 4;
        if (read) {
            word = SdhcReadRegisterUlong(&s->Host, SDHC_DATA_PORT);
            for (i = 0; i < count; ++i) c->DataBuffer[pos + i] = (UCHAR)(word >> (i * 8));
        } else {
            word = 0;
            for (i = 0; i < count; ++i) word |= (ULONG)c->DataBuffer[pos + i] << (i * 8);
            SdhcWriteRegisterUlong(&s->Host, SDHC_DATA_PORT, word);
        }
    }
    s->Remaining = --c->BlockCount;
    if (s->Remaining) {
        c->DataBuffer += c->BlockSize;
        r->Status = STATUS_MORE_PROCESSING_REQUIRED;
        r->RequiredEvents = read ? SDHC_IS_BUFFER_READ_READY : SDHC_IS_BUFFER_WRITE_READY;
    } else {
        r->Status = STATUS_SUCCESS;
        r->RequiredEvents = SDHC_IS_TRANSFER_COMPLETE;
    }
    {
        ULONG consumed = r->RequiredEvents & s->EarlyEvents;
        r->RequiredEvents &= ~consumed;
        s->EarlyEvents &= ~consumed;
    }
    return r->RequiredEvents ? STATUS_PENDING : r->Status;
}

NTSTATUS MochaIssueRequest(PVOID storage, PSDPORT_REQUEST r)
{
    MOCHA_SLOT *s = storage;
    NTSTATUS status;
    KIRQL oldIrql;
    if (!ReadAcquire(&s->Ready)) {
        r->RequiredEvents = 0;
        r->Status = STATUS_DEVICE_NOT_READY;
        SdPortCompleteRequest(r, r->Status);
        return STATUS_PENDING;
    }
    KeAcquireSpinLock(&s->RequestLock, &oldIrql);
    /* One port request can own several phases. A foreign or duplicate submission
     * must leave both the active owner's state and its queued completion alone. */
    if (s->Host.OutstandingRequests[0] ||
        (r->Type == SdRequestTypeStartTransfer && r != s->TransferRequest) ||
        (r->Type != SdRequestTypeStartTransfer && s->TransferRequest)) {
        KeReleaseSpinLock(&s->RequestLock, oldIrql);
        return STATUS_DEVICE_BUSY;
    }
    s->Host.OutstandingRequests[0] = r;
    if (s->Resetting) {
        MochaCompleteLocked(s, r, STATUS_DEVICE_NOT_READY, oldIrql);
        return STATUS_PENDING;
    }
    switch (r->Type) {
    case SdRequestTypeCommandNoTransfer: case SdRequestTypeCommandWithTransfer: status = MochaSend(s, r); break;
    case SdRequestTypeStartTransfer: status = MochaPio(s, r); break;
    default: status = STATUS_NOT_SUPPORTED; break;
    }
    if (status == STATUS_PENDING) KeReleaseSpinLock(&s->RequestLock, oldIrql);
    else MochaCompleteLocked(s, r, status, oldIrql);
    /* 15035 can ignore IssueRequest's return value or wait on the request event. */
    return STATUS_PENDING;
}

VOID MochaRequestDpc(PVOID storage, PSDPORT_REQUEST r, ULONG events, ULONG errors)
{
    MOCHA_SLOT *s = storage;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG cardStatus;
    KIRQL oldIrql;
    if (!ReadAcquire(&s->Ready)) return;
    KeAcquireSpinLock(&s->RequestLock, &oldIrql);
    if (s->Resetting) {
        KeReleaseSpinLock(&s->RequestLock, oldIrql);
        return; /* The reset completes the active phase after the hardware settles. */
    }
    if (errors) {
        status = SdhcConvertErrorToStatus((USHORT)errors);
        if (NT_SUCCESS(status)) status = STATUS_IO_DEVICE_ERROR;
    }
    if (s->Host.OutstandingRequests[0] != r) {
        /* A phase was completed and SDPORT has yet to issue its continuation.
         * Keep errors and early TC for that transfer, without completing it twice. */
        if (!s->Host.OutstandingRequests[0] && s->TransferRequest == r) {
            if (!NT_SUCCESS(status) && NT_SUCCESS(s->TransferStatus)) s->TransferStatus = status;
            s->EarlyEvents |= events & SDHC_IS_TRANSFER_COMPLETE;
        }
        KeReleaseSpinLock(&s->RequestLock, oldIrql);
        return;
    }
    if (NT_SUCCESS(status) && (events & SDHC_IS_CMD_COMPLETE)) {
        if (r->Command.Index == 5) {
            MochaWifiCounters.LastR4 = SdhcReadRegisterUlong(&s->Host, SDHC_RESPONSE);
            InterlockedIncrement(&MochaWifiCounters.Cmd5);
        } else if (r->Command.Index == 52 || r->Command.Index == 53) {
            ULONG r5 = SdhcReadRegisterUlong(&s->Host, SDHC_RESPONSE);
            MochaWifiCounters.LastR5 = r5;
            if (r->Command.Index == 52) {
                MochaWifiCounters.LastCmd52Argument = r->Command.Argument;
                InterlockedIncrement(&MochaWifiCounters.Cmd52);
            } else {
                MochaWifiCounters.LastCmd53Argument = r->Command.Argument;
                InterlockedIncrement(&MochaWifiCounters.Cmd53);
            }
            if (r5 & 0xcb00) status = STATUS_IO_DEVICE_ERROR;
        }
    }
    if (NT_SUCCESS(status) && (events & SDHC_IS_CMD_COMPLETE) && r->Type == SdRequestTypeCommandWithTransfer &&
        (r->Command.ResponseType == SdResponseTypeR1 || r->Command.ResponseType == SdResponseTypeR1B)) {
        cardStatus = SdhcReadRegisterUlong(&s->Host, SDHC_RESPONSE);
        if (cardStatus & ((1UL << 26) | (1UL << 15))) status = STATUS_MEDIA_WRITE_PROTECTED;
        else if (cardStatus & (1UL << 25)) status = STATUS_ACCESS_DENIED;
        /* Address, erase, lock/unlock, CRC, illegal command, ECC, CC, general,
         * CSD overwrite and AKE sequence errors, as defined by SD R1. */
        else if (cardStatus & 0xf9f90008UL) status = STATUS_IO_DEVICE_ERROR;
    }
    if (NT_SUCCESS(status)) {
        s->EarlyEvents |= events & ~r->RequiredEvents & SDHC_IS_TRANSFER_COMPLETE;
        r->RequiredEvents &= ~events;
        if (r->RequiredEvents) {
            KeReleaseSpinLock(&s->RequestLock, oldIrql);
            return;
        }
        status = r->Status;
    }
    MochaCompleteLocked(s, r, status, oldIrql);
}

NTSTATUS DriverEntry(PVOID driver, PVOID registry)
{
    SDPORT_INITIALIZATION_DATA init = {0};
    init.StructureSize = sizeof(init);
    init.PrivateExtensionSize = sizeof(MOCHA_SLOT);
    init.GetSlotCount = MochaGetSlotCount;
    init.GetSlotCapabilities = MochaGetSlotCapabilities;
    init.Initialize = MochaInitialize;
    init.IssueBusOperation = MochaBusOperation;
    init.GetCardDetectState = MochaGetCardDetectState;
    init.GetWriteProtectState = MochaGetWriteProtectState;
    init.Interrupt = MochaInterrupt;
    init.IssueRequest = MochaIssueRequest;
    init.GetResponse = MochaGetResponse;
    init.ToggleEvents = MochaToggleEvents;
    init.ClearEvents = MochaClearEvents;
    init.RequestDpc = MochaRequestDpc;
    init.SaveContext = SdhcSaveContext;
    init.RestoreContext = SdhcRestoreContext;
    init.PowerControlCallback = SdhcPoFxPowerControlCallback;
    init.Cleanup = SdhcCleanup;
    return SdPortInitialize(driver, registry, &init);
}
