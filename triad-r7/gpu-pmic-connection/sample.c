#include "sample.h"
#include "open.h"
#include "../gpu-smps45-state/spb_read.h"

/* Pinned candidate _CRS contract, not the returned bytes of a Resource Hub
 * property query. The literal is cross-checked against independent iASL output. */
static const unsigned char expected_descriptor[] = {
    0x8e,0x19,0,2,0,1,2,0,0,1,6,0, 0x80,0x1a,6,0,0x58,0,
    0x5c,'_','S','B','.','I','2','C','5',0
};

static int admitted(const MOCHA_PMIC_BINDING *b)
{
    if (!b->Translated || !(b->IdLow | b->IdHigh) ||
        b->ControllerBase != SmpsBusBase || b->ControllerLength != 0x100 ||
        b->RegisterBytes != SmpsRegisterBytes || !b->Descriptor ||
        b->DescriptorBytes != sizeof(expected_descriptor)) return 0;
    for (unsigned i = 0; i < sizeof(expected_descriptor); ++i)
        if (b->Descriptor[i] != expected_descriptor[i]) return 0;
    return 1;
}

/* Outer scope already owns the single exclusive grant and open target; R54
 * borrows both. Never call back into the board lock while that lock is held. */
static int borrow(void *target, MOCHA_SMPS45_TARGET *id)
{
    if (!target) return 0;
    id->Base = SmpsBusBase; id->Address = SmpsAddress;
    id->AddressBits = SmpsAddressBits; id->RegisterBytes = SmpsRegisterBytes;
    return 1;
}
static void end_borrow(void *target) { (void)target; }

int MochaPmicSampleAssigned(const MOCHA_PMIC_OWNER *owner, void *cookie,
                            const MOCHA_PMIC_REQUEST *request, MOCHA_SMPS45_VIEW *out)
{
    static const MOCHA_SMPS45_OPS ops = { borrow, MochaSmps45ReadByte, end_borrow };
    MOCHA_PMIC_BINDING b = {0};
    void *target = 0;
    int result;
    if (!out) return PmicSampleInvalid;
    out->ActiveMode = out->StatusField = out->SleepMode = out->RoofFloor = 0;
    out->Selector = out->DoubleRange = out->NominalUv = 0;
    if (!owner || !owner->Pin || !owner->Unpin || !request || !request->Client ||
        !request->Controller || request->Client == request->Controller ||
        !(request->EpochLow | request->EpochHigh)) return PmicSampleInvalid;
    if (owner->Pin(cookie, &b) != 1) return PmicSampleUnavailable;
    if (b.Current.Client != request->Client || b.Current.Controller != request->Controller ||
        b.Current.EpochLow != request->EpochLow || b.Current.EpochHigh != request->EpochHigh)
        result = PmicSampleStale;
    else if (!admitted(&b)) result = PmicSampleWrongBinding;
    else if (MochaPmicOpenAssigned(b.Current.Client, b.Translated, b.IdLow, b.IdHigh, &target) != 1)
        result = PmicSampleOpenFailed;
    else {
        result = MochaSmps45Observe(&ops, target, out);
        MochaPmicCloseAssigned(target);
    }
    owner->Unpin(cookie);
    return result;
}
