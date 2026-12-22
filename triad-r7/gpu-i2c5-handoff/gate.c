#include "gate.h"

enum { FlushBoth=3, BusBusy=1u<<8, MaxBudgetMs=1000, MaxPolls=1001 };

static int valid(const MOCHA_GATE_BINDING *b)
{
    return b && b->Controller && (b->EpochLow || b->EpochHigh) &&
        b->TxDepth >= 7 && b->TxDepth <= 15 && MochaI2c5RouteMatches(&b->Route);
}

static int same(const MOCHA_GATE_BINDING *a, const MOCHA_GATE_BINDING *b)
{
    /* Both routes must independently pass the pinned Tegra/PMIC constants. */
    return valid(a) && valid(b) && a->Controller == b->Controller &&
        a->Route.Target == b->Route.Target && a->Route.PacketTag == b->Route.PacketTag &&
        a->EpochLow == b->EpochLow && a->EpochHigh == b->EpochHigh && a->TxDepth == b->TxDepth;
}

unsigned MochaI2c5GateBegin(MOCHA_GATE *g, unsigned t, const MOCHA_GATE_BINDING *e,
                            const MOCHA_I2C5_PACKET_PAIR *p)
{
    if (!g || g->Sealed || !valid(e) || MochaI2c5RxBegin(&g->Rx,t,&e->Route,p)!=RxMark) return RxNone;
    g->Expected = *e; g->Pair = *p;
    return RxMark;
}

static int ready(const MOCHA_GATE *g, unsigned t)
{
    return t && g->Rx.Ticket == t && g->Rx.Phase == RxReady && !g->Rx.Submitted;
}

static int expired(const MOCHA_GATE_OPS *op, void *c, unsigned long long start,
                   unsigned long long *previous, unsigned budget)
{
    unsigned long long n = op->NowMs(c);
    if (n < *previous || n - start >= budget) return 1;
    *previous = n; return 0;
}

/* Do not acknowledge unknown interrupts or pop a possible last data byte. */
static unsigned idle(const MOCHA_GATE_OPS *op, void *c)
{
    unsigned mask,status,bus;
    if (op->Read(c,GateIntMask,&mask)!=1 || op->Read(c,GateIntStatus,&status)!=1 ||
        op->Read(c,GateBusStatus,&bus)!=1) return GateIoFailed;
    return !mask && !status && !(bus & BusBusy) ? 0u : GateDirty;
}

unsigned MochaI2c5GateRun(MOCHA_GATE *g, unsigned t, const MOCHA_GATE_OPS *op,
                          void *c, unsigned budget)
{
    MOCHA_GATE_BINDING binding;
    unsigned r=GateNotReady, value, ctrl, i;
    unsigned long long start, last;
    if (!g || !t || !budget || budget>MaxBudgetMs || !op || !op->Pin || !op->Unpin ||
        !op->Lock || !op->Unlock || !op->SealLocked || !op->Join || !op->Read || !op->Write ||
        !op->NowMs || !op->Pause || !op->IssueLocked) return GateNoGrant;
    if (op->Pin(c,&binding)!=1) return GateNoGrant;
    start=last=op->NowMs(c);
    op->Lock(c);
    if (g->Sealed || !ready(g,t)) goto leave;
    if (!same(&g->Expected,&binding)) { r=GateMismatch; goto leave; }
    g->Sealed=1;
    if (op->SealLocked(c,t)!=1) { r=GateSealFailed; goto leave; }
    if (op->Write(c,GateIntMask,0)!=1 || op->Read(c,GateIntMask,&value)!=1) { r=GateIoFailed; goto leave; }
    if (value) { r=GateDirty; goto leave; }
    op->Unlock(c);
    if (op->Join(c,t)!=1) { r=GateJoinFailed; goto drop; }
    op->Lock(c);
    if (!ready(g,t)) goto leave;
    if (expired(op,c,start,&last,budget)) { r=GateDeadline; goto leave; }
    r=idle(op,c); if (r) goto leave;
    if (op->Read(c,GateFifoControl,&ctrl)!=1) { r=GateIoFailed; goto leave; }
    if (ctrl & FlushBoth) { r=GateDirty; goto leave; }
    if (op->Write(c,GateFifoControl,ctrl|FlushBoth)!=1 || op->Read(c,GateFifoControl,&value)!=1) {
        r=GateIoFailed; goto leave;
    }
    /* The posted write readback above is not the flush convergence poll. */
    op->Unlock(c);
    for (i=0; i<MaxPolls; ++i) {
        op->Lock(c);
        if (!ready(g,t)) { r=GateNotReady; goto leave; }
        if (expired(op,c,start,&last,budget)) { r=GateDeadline; goto leave; }
        if (op->Read(c,GateFifoControl,&value)!=1) { r=GateIoFailed; goto leave; }
        if (!(value & FlushBoth)) break;
        op->Unlock(c);
        if (op->Pause(c)!=1) { r=GateDeadline; goto drop; }
    }
    if (i==MaxPolls) { r=GateDeadline; goto drop; } /* clock never advanced */
    if ((value & ~FlushBoth)!=ctrl) { r=GateDirty; goto leave; }
    r=idle(op,c); if (r) goto leave;
    if (op->Read(c,GateFifoStatus,&value)!=1) { r=GateIoFailed; goto leave; }
    if ((value & 0xffu)!=(binding.TxDepth<<4)) { r=GateDirty; goto leave; }
    if (expired(op,c,start,&last,budget)) { r=GateDeadline; goto leave; }
    if (MochaI2c5RxSignal(&g->Rx,t,RxCommit)!=RxLaunch) { r=GateNotReady; goto leave; }
    op->IssueLocked(c,t,&g->Pair); g->Sealed=0; r=GateIssued;
leave:
    op->Unlock(c);
drop:
    op->Unpin(c); return r;
}
