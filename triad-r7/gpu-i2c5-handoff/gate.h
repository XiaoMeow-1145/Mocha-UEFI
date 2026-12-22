#ifndef MOCHA_I2C5_GATE_H
#define MOCHA_I2C5_GATE_H
#include "../gpu-i2c5-completion/rx.h"

typedef struct MOCHA_GATE_BINDING {
    void *Controller;
    MOCHA_I2C5_ROUTE Route;
    unsigned EpochLow, EpochHigh;
    unsigned TxDepth; /* Independently known in words, not inferred from FIFO_STATUS. */
} MOCHA_GATE_BINDING;

typedef struct MOCHA_GATE {
    MOCHA_RX_STATE Rx;
    MOCHA_GATE_BINDING Expected;
    MOCHA_I2C5_PACKET_PAIR Pair;
    unsigned Sealed; /* Sticky on any incomplete handoff after producer closure. */
} MOCHA_GATE;

enum MOCHA_GATE_REGISTER { GateBusStatus=0x1c, GateFifoControl=0x5c,
    GateFifoStatus=0x60, GateIntMask=0x64, GateIntStatus=0x68 };
enum MOCHA_GATE_RESULT { GateIssued=1, GateNoGrant, GateNotReady, GateMismatch,
    GateJoinFailed, GateIoFailed, GateDirty, GateDeadline, GateSealFailed };

typedef struct MOCHA_GATE_OPS {
    /* PASSIVE_LEVEL. Exactly 1 acquires an exclusive, rundown-protected D0/target
     * grant. Fail without touching registers unless firmware/DFLL relinquished
     * the bus and clock and all older transport bytes have been accounted for.
     * Serialize gate runners, but do NOT hold any mutex needed by a callback. */
    int (*Pin)(void *, MOCHA_GATE_BINDING *);
    void (*Unpin)(void *);
    /* Same synchronization domain as ISR, cancel/stop and RxBegin/Released. */
    void (*Lock)(void *);
    void (*Unlock)(void *);
    /* Close old enqueue/rearm paths, not the cancel or stop path. Do not wait. */
    int (*SealLocked)(void *, unsigned ticket);
    /* Outside lock: join the actual DPC, timer, work and old transport users.
     * Fail if any old producer can still access the bus after this returns. */
    int (*Join)(void *, unsigned ticket);
    int (*Read)(void *, unsigned offset, unsigned *value);
    int (*Write)(void *, unsigned offset, unsigned value);
    unsigned long long (*NowMs)(void *); /* Nonblocking; also usable under lock. */
    int (*Pause)(void *); /* Bounded, cancellable, PASSIVE only. */
    /* Under lock, consume the private packet, arm only this ticket and issue.
     * Post-commit transport errors use normal Rx retirement: never resubmit.
     * The live request owns a DIFFERENT lifetime pin beyond this short gate. */
    void (*IssueLocked)(void *, unsigned ticket, const MOCHA_I2C5_PACKET_PAIR *);
} MOCHA_GATE_OPS;

/* Controller-owned, zero-initialized, non-aliasing storage. Begin under lock;
 * a success copies the immutable target/epoch, tag and all seven packet words. */
unsigned MochaI2c5GateBegin(MOCHA_GATE *g, unsigned ticket, const MOCHA_GATE_BINDING *expected,
                            const MOCHA_I2C5_PACKET_PAIR *prepared);
/* PASSIVE, no interrupt/queue lock on entry. Only this path may call RxCommit.
 * Use normal Rx cancel/unmark/stop on refusal; this routine never completes or
 * guesses byte count. After a sealed failure only full board requalification
 * with old users joined can establish a fresh instance; no same-gate retry. */
unsigned MochaI2c5GateRun(MOCHA_GATE *g, unsigned ticket, const MOCHA_GATE_OPS *op,
                          void *cookie, unsigned budget_ms);
#endif
