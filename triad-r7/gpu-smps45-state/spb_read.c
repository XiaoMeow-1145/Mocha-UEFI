#include <ntddk.h>
#include <wdf.h>
#include <spb.h>
#include "spb_read.h"

int MochaSmps45ReadByte(void *target, unsigned reg, unsigned char *out)
{
    SPB_TRANSFER_LIST_AND_ENTRIES(2) sequence;
    WDF_MEMORY_DESCRIPTOR input;
    WDF_REQUEST_SEND_OPTIONS options;
    UCHAR pointer, received = 0;
    ULONG_PTR transferred = 0;
    NTSTATUS status;

    /* Check the full argument before narrowing to the on-wire pointer. */
    if (!target || !out || (reg != 0x44 && reg != 0x28 && reg != 0x2b))
        return 0;
    pointer = (UCHAR)reg;
    SPB_TRANSFER_LIST_INIT(&sequence.List, 2);
    sequence.List.Transfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(
        SpbTransferDirectionToDevice, 0, &pointer, sizeof(pointer));
    sequence.ExtraTransfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(
        SpbTransferDirectionFromDevice, 0, &received, sizeof(received));
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&input, &sequence, sizeof(sequence));
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, 0);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_MS(100));
    status = WdfIoTargetSendIoctlSynchronously((WDFIOTARGET)target, NULL,
        IOCTL_SPB_EXECUTE_SEQUENCE, &input, NULL, &options, &transferred);
    if (status != STATUS_SUCCESS || transferred != 2)
        return 0;
    *out = received;
    return 1;
}
