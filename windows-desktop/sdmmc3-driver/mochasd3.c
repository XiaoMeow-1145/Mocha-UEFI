/* Mocha Tegra124 external SDMMC3. SDPORT owns PnP, command scheduling and card policy. */
#include <ntifs.h>
#include <sdport.h>
#include "sdhc.h"

#define MOCHA_SD3_BASE 0x700b0400UL
#define MOCHA_SD3_LENGTH 0x200
#define MOCHA_MAX_KHZ 25000UL
#define MOCHA_MAX_BLOCKS 128U
#define MOCHA_PIO_EVENTS (SDHC_IS_BUFFER_READ_READY | SDHC_IS_BUFFER_WRITE_READY)
#define MOCHA_IRQS (SDHC_IS_CMD_COMPLETE | SDHC_IS_TRANSFER_COMPLETE | MOCHA_PIO_EVENTS | SDHC_IS_CARD_DETECT | SDHC_IS_ERROR_INTERRUPT)
#define MOCHA_ERROR_BITS 0x23ffU
#define MOCHA_T124_HOST_VERSION 0x0303U
#define MOCHA_HC2_V4_MODE 0x1000U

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
    volatile LONG CardPresent;
    volatile LONG MediaGeneration;
    KSPIN_LOCK RequestLock;
    PSDPORT_REQUEST TransferRequest; /* Same request across the command and all its PIO phases. */
    NTSTATUS TransferStatus;
    LONG TransferGeneration;
    ULONG ParentHz;
    ULONG EarlyEvents;
    USHORT Remaining;
    USHORT BlockSize;
    BOOLEAN Reading;
    BOOLEAN Resetting;
    volatile LONG Ready;
} MOCHA_SLOT;

/* Report the last initialization on this device using a volatile PnP property. */
typedef enum {
    MochaCheckResources = 1, MochaCheckClock, MochaCheckCardDetect,
    MochaCheckController, MochaSlotReady
} MOCHA_INIT_STEP;

typedef struct {
    ULONG Version;
    ULONG Step;
    NTSTATUS Status;
    ULONG ParentHz;
    ULONG CardPresent;
    ULONG Capabilities;
    ULONG HostVersion;
    ULONG HostControl2;
    ULONG EffectiveSpecVersion;
} MOCHA_INIT_REPORT;
C_ASSERT(sizeof(MOCHA_INIT_REPORT) == 36);

static const DEVPROPKEY MochaInitProperty = {
    {0x1bff2c85, 0xcd75, 0x4e48, {0x88, 0x9e, 0x61, 0xdc, 0x23, 0xbd, 0x34, 0xc2}}, 2
};

NTSTATUS MochaBoardInteger(PSD_MINIPORT miniport, const CHAR method[4], PULONG value);

NTSTATUS MochaGetSlotCount(PSD_MINIPORT miniport, PUCHAR count)
{
    *count = 0;
    if (miniport->ConfigurationInfo.BusType != SdBusTypeAcpi) return STATUS_NOT_SUPPORTED;
    *count = 1;
    return STATUS_SUCCESS;
}

static NTSTATUS MochaPrepareSlot(MOCHA_SLOT *slot, PHYSICAL_ADDRESS pa, PVOID va,
                                  ULONG length, MOCHA_INIT_REPORT *report)
{
    PSDPORT_CAPABILITIES caps = &slot->Host.Capabilities;
    ULONG value;
    USHORT incompatibleModes = SDHC_HC2_1_8V_SIGNALING;
    UCHAR version;
    NTSTATUS status;
    if (!va || pa.QuadPart != MOCHA_SD3_BASE || length != MOCHA_SD3_LENGTH)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    report->Step = MochaCheckClock;
    status = MochaBoardInteger(slot->Miniport, "MCKH", &value);
    if (!NT_SUCCESS(status)) return status;
    report->ParentHz = value;
    if (!value || value > 408000000UL) return STATUS_DEVICE_CONFIGURATION_ERROR;
    report->Step = MochaCheckCardDetect;
    status = MochaBoardInteger(slot->Miniport, "MCDS", &value);
    if (!NT_SUCCESS(status)) return status;
    report->CardPresent = value;
    if (value > 1) return STATUS_DEVICE_CONFIGURATION_ERROR;
    report->Step = MochaCheckController;
    report->Capabilities = SdPortReadRegisterUlong(va, SDHC_CAPABILITIES);
    report->HostVersion = SdPortReadRegisterUshort(va, SDHC_VERSION);
    if (report->Capabilities == MAXULONG || !(report->Capabilities & (1UL << 24)))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    version = (UCHAR)report->HostVersion;
    if (report->HostVersion == MOCHA_T124_HOST_VERSION) {
        /* Mocha's SDHCI 4.00 host uses the v3 register interface with V4 mode clear. */
        incompatibleModes |= MOCHA_HC2_V4_MODE;
        version = SDHC_SPEC_VERSION_3;
    } else if (version > SDHC_SPEC_VERSION_3) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    report->HostControl2 = SdPortReadRegisterUshort(va, SDHC_HOST_CONTROL2);
    if (report->HostControl2 & incompatibleModes) return STATUS_DEVICE_CONFIGURATION_ERROR;
    report->EffectiveSpecVersion = version;

    slot->ParentHz = report->ParentHz;
    slot->CardPresent = report->CardPresent;
    slot->Host.BaseAddress = va;
    slot->Host.BaseAddressSpaceSize = length;
    slot->Host.PhysicalBaseAddress = pa;
    slot->Host.Removable = TRUE;
    slot->Host.SpecVersion = caps->SpecVersion = version;
    caps->MaximumOutstandingRequests = 1;
    caps->MaximumBlockSize = 512;
    caps->MaximumBlockCount = MOCHA_MAX_BLOCKS;
    caps->BaseClockFrequencyKhz = (slot->ParentHz + 999) / 1000;
    caps->PioTransferMaxThreshold = 512 * MOCHA_MAX_BLOCKS;
    caps->Flags.UsePioForRead = caps->Flags.UsePioForWrite = 1;
    caps->Supported.Voltage33V = caps->Supported.DriverTypeB = caps->Supported.AutoCmd12 = 1;
    report->Step = MochaSlotReady;
    WriteRelease(&slot->Ready, TRUE);
    return STATUS_SUCCESS;
}

NTSTATUS MochaInitialize(PVOID storage, PHYSICAL_ADDRESS pa, PVOID va, ULONG length, BOOLEAN dump)
{
    MOCHA_SLOT *slot = storage;
    PSDPORT_SLOT_EXTENSION portSlot = CONTAINING_RECORD(storage, SDPORT_SLOT_EXTENSION, PrivateExtension);
    MOCHA_INIT_REPORT report = { 2, MochaCheckResources, STATUS_DEVICE_CONFIGURATION_ERROR,
                                MAXULONG, MAXULONG, MAXULONG, MAXULONG, MAXULONG, MAXULONG };
    PDEVICE_OBJECT pdo;
    RtlZeroMemory(slot, sizeof(*slot));
    if (dump || KeGetCurrentIrql() != PASSIVE_LEVEL) return report.Status;
    KeInitializeSpinLock(&slot->RequestLock);
    slot->Miniport = portSlot->Miniport;
    if (!slot->Miniport || slot->Miniport->ConfigurationInfo.BusType != SdBusTypeAcpi ||
        !slot->Miniport->ConfigurationInfo.DeviceObject) return report.Status;
    report.Status = MochaPrepareSlot(slot, pa, va, length, &report);
    /* IoSetDevicePropertyData requires a system thread. The report is optional. */
    if (!PsIsSystemThread(PsGetCurrentThread())) return report.Status;
    pdo = IoGetDeviceAttachmentBaseRef(slot->Miniport->ConfigurationInfo.DeviceObject);
    if (pdo) {
        /* Optional diagnostic for WinPE. Its availability cannot determine controller readiness. */
        (VOID)IoSetDevicePropertyData(pdo, &MochaInitProperty, 0, 0, DEVPROP_TYPE_BINARY,
                                     sizeof(report), &report);
        ObDereferenceObject(pdo);
    }
    return report.Status;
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
    return FALSE; /* This slot has no mechanical WP contact. Card status comes from the card. */
}

static VOID MochaRecordPresence(MOCHA_SLOT *s, BOOLEAN present)
{
    if (InterlockedExchange(&s->CardPresent, present) && !present)
        InterlockedIncrement(&s->MediaGeneration);
}

BOOLEAN MochaGetCardDetectState(PVOID storage)
{
    MOCHA_SLOT *s = storage;
    ULONG card;
    NTSTATUS status;
    /* The 15035 port calls from a worker. Never issue ACPI I/O from elevated IRQL. */
    if (!ReadAcquire(&s->Ready) || KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    status = MochaBoardInteger(s->Miniport, "MCDS", &card);
    MochaRecordPresence(s, NT_SUCCESS(status) && card == 1);
    return (BOOLEAN)s->CardPresent;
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
        SdhcWriteRegisterUchar(h, SDHC_TIMEOUT_CONTROL, 0x0e);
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
        if (op->Parameters.Voltage != SdBusVoltage33 && op->Parameters.Voltage != SdBusVoltageOff)
            return STATUS_NOT_SUPPORTED;
        power = op->Parameters.Voltage == SdBusVoltage33 ? SDHC_PC_3_3V | SDHC_PC_BUS_POWER : 0;
        break;
    case SdSetPower:
        power = op->Parameters.PowerEnabled ? SDHC_PC_3_3V | SDHC_PC_BUS_POWER : 0;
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
        if (op->Parameters.SignalingVoltage != SdSignalingVoltage33) return STATUS_NOT_SUPPORTED;
        return (SdhcReadRegisterUshort(h, SDHC_HOST_CONTROL2) & SDHC_HC2_1_8V_SIGNALING) ? STATUS_DEVICE_CONFIGURATION_ERROR : STATUS_SUCCESS;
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
    *errors = snapshot >> 16;
    if ((*events & SDHC_IS_ERROR_INTERRUPT) && !*errors) *errors = SDPORT_GENERIC_IO_ERROR;
    *changed = !!(*events & SDHC_IS_CARD_DETECT);
    *events &= ~SDHC_IS_CARD_DETECT;
    if (snapshot & SDHC_IS_CARD_REMOVAL) MochaRecordPresence(s, FALSE);
    if ((snapshot & SDHC_IS_CARD_REMOVAL) && s->Host.OutstandingRequests[0]) {
        *events |= SDHC_IS_ERROR_INTERRUPT;
        *errors |= SDPORT_GENERIC_IO_ERROR;
    }
    SdhcWriteRegisterUlong(&s->Host, SDHC_INTERRUPT_STATUS, snapshot);
    return TRUE;
}

static NTSTATUS MochaSend(MOCHA_SLOT *s, PSDPORT_REQUEST r)
{
    PSDPORT_COMMAND c = &r->Command;
    SDHC_EXTENSION *h = &s->Host;
    BOOLEAN data = r->Type == SdRequestTypeCommandWithTransfer;
    USHORT flags, mode = 0;
    ULONG inhibit = SDHC_PS_CMD_INHIBIT, state;
    LONG generation = s->MediaGeneration;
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
            if (c->UseAutoCmd12 && c->TransferType != SdTransferTypeMultiBlockNoStop) mode |= SDHC_TM_AUTO_CMD12_ENABLE;
        }
    } else if (c->TransferType != SdTransferTypeNone && c->TransferType != SdTransferTypeUndefined) {
        return STATUS_INVALID_PARAMETER;
    }
    state = SdhcReadRegisterUlong(h, SDHC_PRESENT_STATE);
    if (!s->CardPresent || generation != s->MediaGeneration) return STATUS_NO_MEDIA_IN_DEVICE;
    if (state == MAXULONG) return STATUS_DEVICE_NOT_CONNECTED;
    if (state & inhibit) return STATUS_DEVICE_BUSY;
    s->TransferGeneration = generation;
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
    if (!s->CardPresent || generation != s->MediaGeneration) return STATUS_NO_MEDIA_IN_DEVICE;
    /* T124 latches both halves on the 32-bit store. Non-data commands carry zero mode. */
    SdhcWriteRegisterUlong(h, SDHC_TRANSFER_MODE, ((ULONG)((c->Index << 8) | flags) << 16) | mode);
    return STATUS_PENDING;
}

static NTSTATUS MochaPio(MOCHA_SLOT *s, PSDPORT_REQUEST r)
{
    PSDPORT_COMMAND c = &r->Command;
    ULONG pos, i, count, word;
    BOOLEAN read = c->TransferDirection == SdTransferDirectionRead;
    if (!s->CardPresent || s->TransferGeneration != s->MediaGeneration) return STATUS_NO_MEDIA_IN_DEVICE;
    if (!NT_SUCCESS(s->TransferStatus)) return s->TransferStatus;
    if (!s->Remaining || !c->DataBuffer || c->TransferMethod != SdTransferMethodPio ||
        (c->TransferDirection != SdTransferDirectionRead && c->TransferDirection != SdTransferDirectionWrite) ||
        c->BlockSize != s->BlockSize || c->BlockCount != s->Remaining || read != s->Reading)
        return STATUS_INVALID_PARAMETER;
    for (pos = 0; pos < c->BlockSize; pos += 4) {
        if (!s->CardPresent || s->TransferGeneration != s->MediaGeneration) return STATUS_NO_MEDIA_IN_DEVICE;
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
    if (!s->CardPresent || s->TransferGeneration != s->MediaGeneration) return STATUS_NO_MEDIA_IN_DEVICE;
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
    /* A queued hardware completion may arrive after passive removal and reinsertion. */
    if (NT_SUCCESS(status) && (!s->CardPresent || s->TransferGeneration != s->MediaGeneration))
        status = STATUS_NO_MEDIA_IN_DEVICE;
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
