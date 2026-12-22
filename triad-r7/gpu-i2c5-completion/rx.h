#ifndef MOCHA_I2C5_RX_H
#define MOCHA_I2C5_RX_H
#include "../gpu-i2c5-packets/packets.h"

/* Serialized private reducer. Zero once per controller instance. The caller pins
 * the request and D0 generation, drains old interrupts before reuse, and never
 * wraps a ticket. Actions are obligations, not hardware operations. */
enum MOCHA_RX_PHASE { RxIdle, RxMarking, RxReady, RxActive, RxUnmarking, RxWaitCancel, RxRetiring, RxTaken, RxFenced };
enum MOCHA_RX_ACTION { RxNone, RxMark, RxCheckStart, RxLaunch, RxUnmark, RxDrain, RxFinish, RxFence };
enum MOCHA_RX_EVENT { RxMarkOk=1, RxMarkCancelled, RxMarkOther, RxCancelCallback,
    RxUnmarkOk, RxUnmarkCancelled, RxUnmarkOther, RxTimeout, RxStop, RxCommit };
enum MOCHA_RX_RESULT { RxPending, RxSuccess, RxBusError, RxMalformed, RxTimedOut, RxStopped, RxCancelled };
enum MOCHA_RX_OWNER { RxNoOwner, RxOriginator, RxNormalOwner, RxCancelOwner };
enum MOCHA_RX_IRQ { RxData=1, RxArbLost=4, RxNoAck=8, RxUnderflow=16, RxOverflow=32, RxAll=64, RxPacket=128 };

typedef struct MOCHA_RX_STATE {
    unsigned Ticket, Phase, Reason, Owner, Submitted, CancelSeen, HaveByte, Byte;
} MOCHA_RX_STATE;
enum MOCHA_RX_TRANSPORT { RxTransportUnknown, RxTransportOk, RxTransportFailed };
typedef struct MOCHA_RX_FINAL {
    unsigned Quiesced, Transport, Information, TailValid, TailWord;
} MOCHA_RX_FINAL;
typedef struct MOCHA_RX_RESULT_VIEW {
    unsigned Reason, Owner, Information, HasByte, Byte;
} MOCHA_RX_RESULT_VIEW;

unsigned MochaI2c5RxBegin(MOCHA_RX_STATE *s, unsigned ticket, const MOCHA_I2C5_ROUTE *route,
                          const MOCHA_I2C5_PACKET_PAIR *prepared);
unsigned MochaI2c5RxSignal(MOCHA_RX_STATE *s, unsigned ticket, unsigned event);
/* Snapshot of this IRQ, not a polling interface. rx_words is the RX word count
 * only if RX_REQ is asserted; word is meaningful only for one valid word.
 * Never pop the FIFO to obtain this argument when the IRQ is an error. */
unsigned MochaI2c5RxIrq(MOCHA_RX_STATE *s, unsigned ticket, unsigned status,
                        unsigned rx_words, unsigned word);
/* Mark/unmark outside the interrupt lock, then supply their actual results.
 * RxCheckStart is not authorization to write a FIFO. Recheck via RxCommit
 * and act on RxLaunch inside the same serialized scope as the first submission.
 * RxCancelOwner can be a pinned, deferred continuation of the cancel callback.
 * Its wakeup must survive a callback preceding return from mark or unmark.
 * Only the identified owner takes the result; never hold the lock across WDF.
 * After transport/IRQs/timer/users have drained, supply exact sequence progress
 * (0..2), not FIFO writes. A byte collected during drain is admissible only
 * for this ticket, not in addition to one already consumed. Unknown facts do
 * not retire the request. The state, snapshot and output must not alias.
 * Deliver any confirmed RX byte before setting Information and completing. */
int MochaI2c5RxTake(MOCHA_RX_STATE *s, unsigned ticket, unsigned owner,
                    const MOCHA_RX_FINAL *final, MOCHA_RX_RESULT_VIEW *out);
/* After SpbRequestComplete returns, using only the pinned controller state. */
int MochaI2c5RxReleased(MOCHA_RX_STATE *s, unsigned ticket, unsigned owner);
#endif
