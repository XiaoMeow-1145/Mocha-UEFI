#include <ntddk.h>
#include <wdf.h>
#include <spbcx.h>
#include "spb_view.h"

/* Use the descriptor length for this indexed transfer, not the length of
 * the enclosing request. The class extension supplies the borrowed MDL. */
static int InspectByte(SPBREQUEST request, ULONG index,
                       SPB_TRANSFER_DIRECTION direction, PMDL *mdl)
{
    SPB_TRANSFER_DESCRIPTOR transfer;
    SPB_TRANSFER_DESCRIPTOR_INIT(&transfer);
    SpbRequestGetTransferParameters(request, index, &transfer, mdl);
    return transfer.Direction == direction && transfer.TransferLength == 1 &&
           transfer.DelayInUs == 0 && *mdl != NULL;
}

int MochaI2c5InspectSequence(void *expected_target, void *request,
                             unsigned callback_count, MOCHA_I2C5_SPB_VIEW *out)
{
    SPBREQUEST req = (SPBREQUEST)request;
    SPB_REQUEST_PARAMETERS params;
    PMDL pointer_mdl = NULL, receive_mdl = NULL;

    if (!expected_target || !req || !out || callback_count != 2)
        return 0;
    if (SpbRequestGetTarget(req) != (SPBTARGET)expected_target)
        return 0;
    SPB_REQUEST_PARAMETERS_INIT(&params);
    SpbRequestGetParameters(req, &params);
    /* Position describes a request, not the position of either transfer.
     * The two indexed descriptors supply the byte lengths we need. */
    if (params.Type != SpbRequestTypeSequence || params.SequenceTransferCount != 2)
        return 0;
    if (!InspectByte(req, 0, SpbTransferDirectionToDevice, &pointer_mdl) ||
        !InspectByte(req, 1, SpbTransferDirectionFromDevice, &receive_mdl) ||
        pointer_mdl == receive_mdl)
        return 0;
    out->PointerMdl = pointer_mdl;
    out->ReceiveMdl = receive_mdl;
    return 1;
}
