#include "state.h"

static int observe_reserved(const MOCHA_SMPS45_OPS *ops, void *cookie, MOCHA_SMPS45_VIEW *out)
{
    unsigned char first_top, ctrl, vsel, last_vsel, last_ctrl, last_top;
    unsigned selector, x2, uv;
    if (ops->ReadByte(cookie, SmpsTopologyReg, &first_top) != 1) return SmpsReadFailed;
    if (first_top & Smps457Mask) return SmpsOtherTopology;
    /* Bookend this observation with topology reads: 45 and 457 share the
     * same CTRL and VOLTAGE addresses. No automatic retry on drift. */
    if (ops->ReadByte(cookie, SmpsCtrlReg, &ctrl) != 1 ||
        ops->ReadByte(cookie, SmpsVoltageReg, &vsel) != 1 ||
        ops->ReadByte(cookie, SmpsVoltageReg, &last_vsel) != 1 ||
        ops->ReadByte(cookie, SmpsCtrlReg, &last_ctrl) != 1 ||
        ops->ReadByte(cookie, SmpsTopologyReg, &last_top) != 1) return SmpsReadFailed;
    if (((first_top ^ last_top) & Smps457Mask) || ctrl != last_ctrl || vsel != last_vsel)
        return SmpsChanged;
    selector = vsel & SmpsSelectorMask;
    if (!selector) return SmpsNoSetpoint;
    if (selector >= SmpsSelectorCount) return SmpsReservedSelector;
    x2 = (vsel & SmpsRangeMask) != 0;
    uv = selector < 6 ? 500000u : 490000u + (selector - 5u) * 10000u;
    if (x2) uv *= 2u;
    if (uv < SmpsBoardMinUv || uv > SmpsBoardMaxUv) return SmpsOutsideBoardRange;
    out->ActiveMode = ctrl & SmpsActiveMask;
    out->StatusField = (ctrl & SmpsStatusMask) >> SmpsStatusShift;
    out->SleepMode = (ctrl & SmpsSleepMask) >> SmpsSleepShift;
    out->RoofFloor = (ctrl & SmpsRoofMask) != 0;
    out->Selector = selector;
    out->DoubleRange = x2;
    out->NominalUv = uv;
    return SmpsObserved;
}

int MochaSmps45Observe(const MOCHA_SMPS45_OPS *ops, void *cookie, MOCHA_SMPS45_VIEW *out)
{
    MOCHA_SMPS45_TARGET t = {0, 0, 0, 0};
    int result;
    if (!out) return SmpsInvalid;
    out->ActiveMode = out->StatusField = out->SleepMode = out->RoofFloor = 0;
    out->Selector = out->DoubleRange = out->NominalUv = 0;
    if (!ops || !ops->Reserve || !ops->ReadByte || !ops->Release) return SmpsInvalid;
    if (ops->Reserve(cookie, &t) != 1) return SmpsUnavailable;
    if (t.Base != SmpsBusBase || t.Address != SmpsAddress || t.AddressBits != SmpsAddressBits ||
        t.RegisterBytes != SmpsRegisterBytes) result = SmpsWrongTarget;
    else result = observe_reserved(ops, cookie, out);
    ops->Release(cookie);
    return result;
}
