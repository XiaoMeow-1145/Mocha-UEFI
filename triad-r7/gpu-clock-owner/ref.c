#include "ref.h"

typedef char MochaRefWordIs32[sizeof(unsigned) == 4 ? 1 : -1];

/* Sample the GPU bits, never replay a full status word. The provider pins
 * these two bits against outside changes; unrelated bits need not be stable. */
static int sample(const MOCHA_REF_BINDING *b, int *clock)
{
    unsigned word;
    if (b->Ops.Read(b->Cookie, RefResetStatus, &word) != 1) return RefObservationFailed;
    if (!(word & RefGpuMask)) return RefResetReleased;
    if (b->Ops.Read(b->Cookie, RefClockStatus, &word) != 1) return RefObservationFailed;
    *clock = (word & RefGpuMask) != 0;
    return RefOk;
}

static void retire(MOCHA_REF_OWNER *o, unsigned state)
{
    o->Held = (MOCHA_REF_BINDING){0};
    o->State = state;
}

static int finish(MOCHA_REF_OWNER *o, int result)
{
    int fenced = result == RefQuarantined;
    o->Held.Ops.Finish(o->Held.Cookie, fenced);
    retire(o, fenced ? RefFenced : RefIdle);
    return result;
}

int MochaGpuRefBegin(MOCHA_REF_OWNER *o, MOCHA_REF_LEASE *out)
{
    int clk = 0, borrowed, r;
    unsigned facts = 0;
    const MOCHA_REF_OPS *ops;
    if (!o || !out || out->Owner || out->Generation) return RefInvalid;
    if (o->State == RefFenced) return RefQuarantined;
    if (o->State != RefIdle) return RefBusy;
    ops = o->Ops;
    if (!ops || !ops->Reserve || !ops->Read || !ops->Alias || !ops->Finish)
        return RefUnavailable;
    if (o->Generation == ~0u) return RefExhausted;
    o->State = RefWorking;
    /* Reserve itself may configure the next binding. Capture both halves first. */
    o->Held.Ops = *ops;
    o->Held.Cookie = o->Cookie;
    if (o->Held.Ops.Reserve(o->Held.Cookie, &facts) != 1) {
        retire(o, RefIdle);
        return RefUnavailable;
    }
    if ((facts & RefRequired) != RefRequired) return finish(o, RefUnavailable);
    r = sample(&o->Held, &clk);
    if (r != RefOk) return finish(o, r); /* no alias requested yet */
    borrowed = clk;
    if (!borrowed) {
        r = o->Held.Ops.Alias(o->Held.Cookie, RefClockSet, RefGpuMask);
        if (r == RefNotIssued) return finish(o, RefDeclined);
        if (r != RefAppliedAndSettled || sample(&o->Held, &clk) != RefOk || !clk)
            return finish(o, RefQuarantined);
    }
    o->State = borrowed ? RefBorrowed : RefAcquired;
    out->Owner = o;
    out->Generation = ++o->Generation;
    return RefOk;
}

int MochaGpuRefRollback(MOCHA_REF_OWNER *o, const MOCHA_REF_LEASE *lease)
{
    int clk = 0, acquired;
    if (!o || !lease || lease->Owner != o || !lease->Generation ||
        lease->Generation != o->Generation) return RefInvalid;
    if (o->State == RefFenced) return RefQuarantined;
    if (o->State != RefBorrowed && o->State != RefAcquired) return RefInvalid;
    acquired = o->State == RefAcquired;
    o->State = RefWorking;
    if (sample(&o->Held, &clk) != RefOk || !clk) return finish(o, RefQuarantined);
    if (acquired) {
        if (o->Held.Ops.Alias(o->Held.Cookie, RefClockClear, RefGpuMask) != RefAppliedAndSettled ||
            sample(&o->Held, &clk) != RefOk || clk) return finish(o, RefQuarantined);
    }
    return finish(o, RefOk);
}
