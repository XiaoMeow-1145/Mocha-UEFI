#ifndef MOCHA_SMPS45_STATE_H
#define MOCHA_SMPS45_STATE_H

/* Private board service: Base identifies the controller, never an MMIO grant. */
typedef struct MOCHA_SMPS45_TARGET {
    unsigned Base, Address, AddressBits, RegisterBytes;
} MOCHA_SMPS45_TARGET;

typedef struct MOCHA_SMPS45_OPS {
    /* Exactly 1 transfers a reservation for an already bound TPS65913 in D0.
     * Pin the same connection and power epoch; serialize the entire sample.
     * Any other result transfers nothing. A caller-provided tuple is not proof. */
    int (*Reserve)(void *cookie, MOCHA_SMPS45_TARGET *id);
    /* Exactly 1 means a completed one-byte read from the reserved target. */
    int (*ReadByte)(void *cookie, unsigned reg, unsigned char *out);
    void (*Release)(void *cookie);
} MOCHA_SMPS45_OPS;

typedef struct MOCHA_SMPS45_VIEW {
    unsigned ActiveMode, StatusField, SleepMode, RoofFloor, Selector, DoubleRange, NominalUv;
} MOCHA_SMPS45_VIEW;

enum { SmpsObserved, SmpsInvalid, SmpsUnavailable, SmpsWrongTarget, SmpsReadFailed,
       SmpsOtherTopology, SmpsChanged, SmpsNoSetpoint, SmpsReservedSelector, SmpsOutsideBoardRange };
enum { SmpsBusBase = 0x7000d000u, SmpsAddress = 0x58, SmpsAddressBits = 7, SmpsRegisterBytes = 1,
       SmpsTopologyReg = 0x44, SmpsCtrlReg = 0x28, SmpsVoltageReg = 0x2b,
       Smps457Mask = 0x20, SmpsActiveMask = 3, SmpsStatusMask = 0x30, SmpsStatusShift = 4,
       SmpsSleepMask = 0x0c, SmpsSleepShift = 2, SmpsRoofMask = 0x40,
       SmpsSelectorMask = 0x7f, SmpsRangeMask = 0x80, SmpsSelectorCount = 122,
       SmpsBoardMinUv = 700000, SmpsBoardMaxUv = 1400000 };

/* Non-aliasing arguments. On failure clear every output field. A returned view
 * is two matching samples, not an electrical measurement or power ownership. */
int MochaSmps45Observe(const MOCHA_SMPS45_OPS *ops, void *cookie, MOCHA_SMPS45_VIEW *out);
#endif
