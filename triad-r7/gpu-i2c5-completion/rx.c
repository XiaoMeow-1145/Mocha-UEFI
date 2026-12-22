#include "rx.h"

static unsigned retire(MOCHA_RX_STATE *s, unsigned owner, unsigned reason)
{
    s->Phase = RxRetiring; s->Owner = owner; s->Reason = reason;
    return s->Submitted ? RxDrain : RxFinish;
}

static unsigned unmark(MOCHA_RX_STATE *s, unsigned reason)
{
    s->Phase = RxUnmarking; s->Reason = reason;
    return RxUnmark;
}

static unsigned fence(MOCHA_RX_STATE *s)
{
    s->Phase = RxFenced; s->Owner = RxNoOwner;
    return RxFence;
}

unsigned MochaI2c5RxBegin(MOCHA_RX_STATE *s, unsigned ticket, const MOCHA_I2C5_ROUTE *route,
                          const MOCHA_I2C5_PACKET_PAIR *prepared)
{
    MOCHA_I2C5_PACKET_PAIR match;
    unsigned i;
    if (!s || s->Phase != RxIdle || ticket <= s->Ticket || !prepared ||
        !MochaI2c5PlanRegRead(route, prepared->Pointer[3], &match)) return RxNone;
    for (i=0; i<4; ++i) if (prepared->Pointer[i] != match.Pointer[i]) return RxNone;
    for (i=0; i<3; ++i) if (prepared->Read[i] != match.Read[i]) return RxNone;
    s->Ticket = ticket; s->Phase = RxMarking; s->Reason = RxPending; s->Owner = RxNoOwner;
    s->Submitted = s->CancelSeen = s->HaveByte = s->Byte = 0;
    return RxMark;
}

unsigned MochaI2c5RxSignal(MOCHA_RX_STATE *s, unsigned ticket, unsigned event)
{
    if (!s || !ticket || ticket != s->Ticket) return RxNone;
    if (event == RxStop && s->Phase == RxRetiring && s->Owner == RxNormalOwner) {
        s->Reason = RxStopped; return RxNone;
    }
    switch (s->Phase) {
    case RxMarking:
        if (event == RxCancelCallback) s->CancelSeen = 1;
        else if (event == RxStop) s->Reason = RxStopped;
        else if (event == RxTimeout && s->Reason == RxPending) s->Reason = RxTimedOut;
        else if (event == RxMarkCancelled) {
            if (s->CancelSeen) return fence(s);
            return retire(s, RxOriginator, RxCancelled);
        } else if (event == RxMarkOther) return fence(s);
        else if (event == RxMarkOk) {
            if (s->CancelSeen) return retire(s, RxCancelOwner, RxCancelled);
            if (s->Reason != RxPending) return unmark(s, s->Reason);
            s->Phase = RxReady; return RxCheckStart;
        }
        break;
    case RxReady:
    case RxActive:
        if (s->Phase == RxReady && event == RxCommit) {
            s->Phase = RxActive; s->Submitted = 1; return RxLaunch;
        }
        if (event == RxCancelCallback) return retire(s, RxCancelOwner, RxCancelled);
        if (event == RxTimeout || event == RxStop) return unmark(s, event == RxStop ? RxStopped : RxTimedOut);
        break;
    case RxUnmarking:
        if (event == RxCancelCallback) s->CancelSeen = 1;
        else if (event == RxStop) s->Reason = RxStopped;
        else if (event == RxUnmarkOk) {
            if (s->CancelSeen) return fence(s);
            return retire(s, RxNormalOwner, s->Reason);
        } else if (event == RxUnmarkCancelled) {
            if (s->CancelSeen) return retire(s, RxCancelOwner, RxCancelled);
            s->Phase = RxWaitCancel;
        } else if (event == RxUnmarkOther) return fence(s);
        break;
    case RxWaitCancel:
        if (event == RxCancelCallback) return retire(s, RxCancelOwner, RxCancelled);
        break;
    }
    return RxNone;
}

unsigned MochaI2c5RxIrq(MOCHA_RX_STATE *s, unsigned ticket, unsigned status,
                        unsigned rx_words, unsigned word)
{
    if (!s || !ticket || ticket != s->Ticket || s->Phase != RxActive) return RxNone;
    /* Hardware error wins over data/completion bits from the same snapshot. */
    if (status & (RxNoAck | RxArbLost | RxOverflow | RxUnderflow)) return unmark(s, RxBusError);
    if (!status || (status & ~(unsigned)(RxData | RxAll | RxPacket)) ||
        (!(status & RxData) && rx_words)) return unmark(s, RxMalformed);
    if (status & RxData) {
        if (s->HaveByte || rx_words > 1) return unmark(s, RxMalformed);
        if (rx_words) { s->Byte = word & 255u; s->HaveByte = 1; }
    }
    if (status & RxAll) return unmark(s, s->HaveByte ? RxSuccess : RxMalformed);
    return RxNone;
}

int MochaI2c5RxTake(MOCHA_RX_STATE *s, unsigned ticket, unsigned owner,
                    const MOCHA_RX_FINAL *final, MOCHA_RX_RESULT_VIEW *out)
{
    unsigned count, have, reason;
    if (!s || !final || !out || !ticket || ticket != s->Ticket || s->Phase != RxRetiring ||
        owner != s->Owner || final->Quiesced != 1 || final->TailValid > 1 ||
        (final->Transport != RxTransportOk && final->Transport != RxTransportFailed)) return 0;
    count = final->Information; have = s->HaveByte | final->TailValid;
    if (count > 2 || (!s->Submitted && count) || (s->HaveByte && final->TailValid) ||
        ((count == 2) != (have != 0)) || (s->Reason == RxSuccess && count != 2)) return 0;
    reason = s->Reason;
    if (reason == RxSuccess && final->Transport == RxTransportFailed) reason = RxBusError;
    out->Reason = reason; out->Owner = owner; out->Information = count;
    out->HasByte = have; out->Byte = final->TailValid ? final->TailWord & 255u : s->Byte;
    s->Phase = RxTaken; s->Reason = RxPending;
    s->Submitted = s->CancelSeen = s->HaveByte = s->Byte = 0;
    return 1;
}

int MochaI2c5RxReleased(MOCHA_RX_STATE *s, unsigned ticket, unsigned owner)
{
    if (!s || !ticket || ticket != s->Ticket || s->Phase != RxTaken || owner != s->Owner) return 0;
    s->Phase = RxIdle; s->Owner = RxNoOwner;
    return 1;
}
