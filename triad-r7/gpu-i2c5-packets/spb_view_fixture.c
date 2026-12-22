/* Replay-only binding and independent ARMNT ABI witness. Never link into
 * a controller driver. Only the three getter slots will be populated. */
#include <ntddk.h>
#include <wdf.h>
#include <spbcx.h>
#include "spb_view.h"

SPBFUNC SpbFunctions[SpbFunctionTableNumEntries];
PSPB_DRIVER_GLOBALS SpbDriverGlobals;

const ULONG MochaI2c5ViewTestAbi[] = {
    SpbFunctionTableNumEntries, SpbRequestGetTargetTableIndex,
    SpbRequestGetParametersTableIndex, SpbRequestGetTransferParametersTableIndex,
    SpbRequestTypeSequence, SpbTransferDirectionToDevice, SpbTransferDirectionFromDevice,
    sizeof(SPB_REQUEST_PARAMETERS), FIELD_OFFSET(SPB_REQUEST_PARAMETERS, Type),
    FIELD_OFFSET(SPB_REQUEST_PARAMETERS, Position), FIELD_OFFSET(SPB_REQUEST_PARAMETERS, PreviousTransferDirection),
    FIELD_OFFSET(SPB_REQUEST_PARAMETERS, Length), FIELD_OFFSET(SPB_REQUEST_PARAMETERS, SequenceTransferCount),
    sizeof(SPB_TRANSFER_DESCRIPTOR), FIELD_OFFSET(SPB_TRANSFER_DESCRIPTOR, Direction),
    FIELD_OFFSET(SPB_TRANSFER_DESCRIPTOR, TransferLength), FIELD_OFFSET(SPB_TRANSFER_DESCRIPTOR, DelayInUs),
    sizeof(MOCHA_I2C5_SPB_VIEW), FIELD_OFFSET(MOCHA_I2C5_SPB_VIEW, PointerMdl),
    FIELD_OFFSET(MOCHA_I2C5_SPB_VIEW, ReceiveMdl)
};
