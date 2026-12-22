/* Test-only definitions normally supplied by the KMDF client binding. The
 * emulator points these at a read-only table with just one callable slot. */
#include <ntddk.h>
#include <wdf.h>
#include <spb.h>

const WDFFUNC *WdfFunctions;
PWDF_DRIVER_GLOBALS WdfDriverGlobals;

/* Independent layout witness from the installed ARM-target WDK headers. */
const ULONG MochaSpbTestAbi[] = {
    WdfIoTargetSendIoctlSynchronouslyTableIndex, WdfFunctionTableNumEntries,
    IOCTL_SPB_EXECUTE_SEQUENCE, SpbTransferDirectionToDevice,
    SpbTransferDirectionFromDevice, SpbTransferBufferFormatSimple,
    sizeof(SPB_TRANSFER_LIST), sizeof(SPB_TRANSFER_LIST_ENTRY),
    sizeof(SPB_TRANSFER_LIST_AND_ENTRIES(2)), sizeof(WDF_MEMORY_DESCRIPTOR),
    WdfMemoryDescriptorTypeBuffer, sizeof(WDF_REQUEST_SEND_OPTIONS),
    WDF_REQUEST_SEND_OPTION_TIMEOUT
};
