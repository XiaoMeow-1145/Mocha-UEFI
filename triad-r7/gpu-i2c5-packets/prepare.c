#include <ntddk.h>
#include "packets.h"
#include "spb_view.h"

/* This private subset accepts only a single MDL for each one-byte transfer.
 * The class extension owns the locked buffers until the request completes. */
static int single_byte(PMDL mdl)
{
    return mdl && !mdl->Next && MmGetMdlByteCount(mdl) == 1 &&
           MmGetMdlByteOffset(mdl) < PAGE_SIZE;
}

int MochaI2c5PrepareSequence(const MOCHA_I2C5_ROUTE *route, void *request,
                             unsigned count, MOCHA_I2C5_PACKET_PAIR *out)
{
    MOCHA_I2C5_SPB_VIEW view;
    const UCHAR *reg;
    if (!out || !MochaI2c5RouteMatches(route) ||
        !MochaI2c5InspectSequence(route->Target, request, count, &view)) return 0;
    if (!single_byte((PMDL)view.PointerMdl) || !single_byte((PMDL)view.ReceiveMdl)) return 0;
    reg = MmGetSystemAddressForMdlSafe((PMDL)view.PointerMdl, NormalPagePriority | MdlMappingNoExecute);
    if (!reg) return 0;
    return MochaI2c5PlanRegRead(route, *reg, out);
}
