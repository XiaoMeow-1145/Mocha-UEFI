#include "ref.h"

/* A freestanding, serialized board-service model. No address in this file is
 * dereferenced as a device register. Run and Results are the only exports. */
enum Counter {
    Following, Cases, Checks, Reserves, Grants, ResetReads, ClockReads,
    SetRequests, ClearRequests, SetEffects, ClearEffects, DelayedEffects,
    CleanFinishes, FencedFinishes, ProtocolErrors, CounterCount
};
static unsigned result[CounterCount];
const unsigned *Results(void) { return result; }

#define CHECK(e) do { ++result[Checks]; if (!(e)) return __LINE__; } while (0)
#define TRY(e) do { unsigned line_ = (e); if (line_) return line_; } while (0)

enum Stage { BeforeBegin, AfterSet, BeforeRollback, AfterClear };
enum Fault { NoFault, UnknownReset, UnknownClock, ReleasedReset, WrongGate };
enum Action { Settled, Refused, UncertainBefore, UncertainAfter, Delayed, BadReply };
enum { ClockBase = 0x00400004, ResetBase = 0x00008001, OtherBase = 0x01002000,
       ClockDelta = 0x00040004, ResetDelta = 0x00000101 };
_Static_assert(RefClockStatus == 0x280 && RefClockSet == 0x284 && RefClockClear == 0x288
               && RefResetStatus == 0x28c && RefGpuMask == 0x01000000u,
               "fixture models the X bank GPU bit and its write-one aliases");

struct Board {
    unsigned clock, reset, other_clock; /* other_clock is a different bank */
    unsigned facts, pending, fault_hits, counts[CounterCount];
    int consent, recovery, peers_on_alias;
    void *holder;
    enum Stage stage, fault_stage;
    enum Fault fault;
    enum Action set_action, clear_action;
};
static struct Board board, board_b;
static MOCHA_REF_OWNER owner, competitor;

static void count(struct Board *b, enum Counter i)
{
    ++b->counts[i];
    ++result[i];
}

/* Volatile byte stores avoid freestanding CRT memset calls on ARMNT. */
static void zero(void *p, unsigned bytes)
{
    volatile unsigned char *q = p;
    while (bytes--) *q++ = 0;
}

static int reserve_on(struct Board *b, void *client, unsigned *facts)
{
    count(b, Reserves);
    if (!client || !facts) { count(b, ProtocolErrors); return 0; }
    *facts = b->facts; /* believable output even on failure is not a grant */
    if (b->holder || b->recovery) return 0;
    if (b->consent != 1) return b->consent;
    b->holder = client;
    count(b, Grants);
    return 1;
}

static int authorized(const struct Board *b, void *client)
{
    return client && b->holder == client && !b->recovery &&
           (b->facts & RefRequired) == RefRequired;
}

static int read_on(struct Board *b, void *client, unsigned offset, unsigned *word)
{
    int reset = offset == RefResetStatus;
    enum Fault f = b->stage == b->fault_stage ? b->fault : NoFault;
    if (!authorized(b, client) || !word || (!reset && offset != RefClockStatus)) {
        count(b, ProtocolErrors);
        return 0;
    }
    count(b, reset ? ResetReads : ClockReads);
    if (reset && f == ReleasedReset) {
        ++b->fault_hits;
        b->reset &= ~RefGpuMask;
    } else if (!reset && f == WrongGate) {
        ++b->fault_hits;
        if (b->stage == AfterClear) b->clock |= RefGpuMask;
        else b->clock &= ~RefGpuMask;
    }
    *word = reset ? b->reset : b->clock;
    if ((reset && f == UnknownReset) || (!reset && f == UnknownClock)) {
        ++b->fault_hits;
        return reset ? 0 : -1; /* only exactly 1 means a valid observation */
    }
    return 1;
}

/* Independent peripherals update unrelated bits in X and bit 24 elsewhere. */
static void change_peers(struct Board *b)
{
    b->clock ^= ClockDelta;
    b->reset ^= ResetDelta;
    b->other_clock ^= RefGpuMask;
}

static void apply(struct Board *b, unsigned offset)
{
    if (offset == RefClockSet) {
        b->clock |= RefGpuMask;
        count(b, SetEffects);
    } else {
        b->clock &= ~RefGpuMask;
        count(b, ClearEffects);
    }
}

static int alias_on(struct Board *b, void *client, unsigned offset, unsigned mask)
{
    int set = offset == RefClockSet;
    enum Action a = set ? b->set_action : b->clear_action;
    if (!authorized(b, client) || (!set && offset != RefClockClear) || mask != RefGpuMask ||
        !(b->reset & RefGpuMask) || !!(b->clock & RefGpuMask) == set || b->pending) {
        count(b, ProtocolErrors);
        return RefNotIssued;
    }
    count(b, set ? SetRequests : ClearRequests);
    b->stage = set ? AfterSet : AfterClear;
    if (b->peers_on_alias) change_peers(b); /* after observation, before effect */
    switch (a) {
    case Settled: apply(b, offset); return RefAppliedAndSettled;
    case Refused: return RefNotIssued;
    case UncertainBefore: return RefIndeterminate;
    case UncertainAfter: apply(b, offset); return RefIndeterminate;
    case Delayed: b->pending = offset; return RefIndeterminate;
    case BadReply: return -7; /* not a documented success or refusal */
    }
    count(b, ProtocolErrors);
    return RefIndeterminate;
}

static void finish_on(struct Board *b, void *client, int fence)
{
    if (!client || b->holder != client || b->recovery || (fence != 0 && fence != 1)) {
        count(b, ProtocolErrors);
        return;
    }
    b->holder = 0;
    b->recovery = fence; /* a fenced reservation stays pinned by board recovery */
    count(b, fence ? FencedFinishes : CleanFinishes);
}

/* The entry point chooses the board; the cookie is separately checked against
 * the holder. A wrong table with a right cookie must still be observable. */
static int reserve(void *c, unsigned *f) { return reserve_on(&board, c, f); }
static int read_word(void *c, unsigned o, unsigned *w) { return read_on(&board, c, o, w); }
static int alias(void *c, unsigned o, unsigned m) { return alias_on(&board, c, o, m); }
static void finish(void *c, int f) { finish_on(&board, c, f); }
static const MOCHA_REF_OPS ops = { reserve, read_word, alias, finish };

static int reserve_b(void *c, unsigned *f) { return reserve_on(&board_b, c, f); }
static int read_b(void *c, unsigned o, unsigned *w) { return read_on(&board_b, c, o, w); }
static int alias_b(void *c, unsigned o, unsigned m) { return alias_on(&board_b, c, o, m); }
static void finish_b(void *c, int f) { finish_on(&board_b, c, f); }
static const MOCHA_REF_OPS ops_b = { reserve_b, read_b, alias_b, finish_b };

static void reset_board(struct Board *b, int inherited)
{
    zero(b, sizeof(*b));
    b->clock = ClockBase | (inherited ? RefGpuMask : 0u);
    b->reset = ResetBase | RefGpuMask;
    b->other_clock = OtherBase;
    b->consent = 1;
    b->facts = RefRequired;
}

/* Each case is a fresh physical-board lifetime, including after a fence. */
static void setup(int inherited)
{
    ++result[Cases];
    reset_board(&board, inherited);
    zero(&owner, sizeof(owner));
    zero(&competitor, sizeof(competitor));
    owner.Ops = competitor.Ops = &ops;
    owner.Cookie = &owner;
    competitor.Cookie = &competitor;
    owner.State = competitor.State = RefIdle;
}

static int begin(MOCHA_REF_OWNER *o, MOCHA_REF_LEASE *l)
{
    board.stage = BeforeBegin;
    return MochaGpuRefBegin(o, l);
}

static int rollback(MOCHA_REF_OWNER *o, const MOCHA_REF_LEASE *l)
{
    board.stage = BeforeRollback;
    return MochaGpuRefRollback(o, l);
}

static int empty(const MOCHA_REF_LEASE *l) { return !l->Owner && !l->Generation; }

static unsigned traffic_on(const struct Board *b)
{
    const unsigned *n = b->counts;
    return n[Reserves] + n[ResetReads] + n[ClockReads] + n[SetRequests] +
           n[ClearRequests] + n[CleanFinishes] + n[FencedFinishes] + n[ProtocolErrors];
}

static unsigned traffic(void) { return traffic_on(&board); }

static int words_on(const struct Board *b, int gate, int reset, unsigned peer_changes)
{
    int odd = (peer_changes & 1u) != 0;
    return b->clock == ((ClockBase ^ (odd ? ClockDelta : 0u)) | (gate ? RefGpuMask : 0u)) &&
           b->reset == ((ResetBase ^ (odd ? ResetDelta : 0u)) | (reset ? RefGpuMask : 0u)) &&
           b->other_clock == (OtherBase ^ (odd ? RefGpuMask : 0u));
}

static int words(int gate, int reset, unsigned peer_changes)
{
    return words_on(&board, gate, reset, peer_changes);
}

static unsigned normal(int inherited)
{
    MOCHA_REF_LEASE l = {0, 0};
    unsigned aliases = inherited ? 0u : 1u;
    unsigned before;
    setup(inherited);
    board.peers_on_alias = 1;
    CHECK(begin(&owner, &l) == RefOk);
    CHECK(owner.State == (inherited ? RefBorrowed : RefAcquired));
    CHECK(l.Owner == &owner && l.Generation == 1 && owner.Generation == 1);
    CHECK(board.holder == &owner && !board.recovery);
    CHECK(board.counts[SetRequests] == aliases && !board.counts[ClearRequests]);
    CHECK(words(1, 1, aliases));
    change_peers(&board);
    CHECK(words(1, 1, aliases + 1));
    CHECK(rollback(&owner, &l) == RefOk);
    CHECK(words(inherited, 1, 2 * aliases + 1));
    CHECK(board.counts[SetEffects] == aliases && board.counts[ClearEffects] == aliases);
    CHECK(board.counts[SetRequests] == aliases && board.counts[ClearRequests] == aliases);
    CHECK(board.counts[Grants] == 1 && board.counts[CleanFinishes] == 1);
    CHECK(!board.counts[FencedFinishes] && !board.holder && !board.recovery && owner.State == RefIdle);
    before = traffic();
    CHECK(rollback(&owner, &l) == RefInvalid);
    CHECK(traffic() == before);
    return 0;
}

static unsigned admission(unsigned missing, int consent)
{
    MOCHA_REF_LEASE l = {0, 0};
    setup(0);
    board.facts &= ~missing;
    board.consent = consent;
    CHECK(begin(&owner, &l) == RefUnavailable);
    CHECK(empty(&l) && owner.State == RefIdle && owner.Generation == 0);
    CHECK(board.counts[Reserves] == 1 && board.counts[Grants] == (unsigned)(consent == 1));
    CHECK(board.counts[CleanFinishes] == board.counts[Grants] && !board.counts[FencedFinishes]);
    CHECK(!board.counts[ResetReads] && !board.counts[ClockReads]);
    CHECK(!board.counts[SetRequests] && !board.counts[ClearRequests]);
    CHECK(!board.holder && !board.recovery && words(0, 1, 0));
    return 0;
}

static unsigned missing_provider(void)
{
    static const MOCHA_REF_OPS incomplete = { reserve, read_word, alias, 0 };
    MOCHA_REF_LEASE l = {0, 0};
    setup(1);
    owner.Ops = 0;
    CHECK(begin(&owner, &l) == RefUnavailable);
    owner.Ops = &incomplete;
    CHECK(begin(&owner, &l) == RefUnavailable);
    CHECK(empty(&l) && !traffic() && owner.State == RefIdle);
    return 0;
}

static unsigned shared_lifetime(void)
{
    MOCHA_REF_LEASE first = {0, 0}, next = {0, 0}, other = {0, 0};
    unsigned before;
    setup(0);
    CHECK(begin(&owner, &first) == RefOk);
    before = traffic();
    /* Two callers of one stable owner cannot overlap. A foreign token is not authority. */
    CHECK(begin(&owner, &next) == RefBusy && empty(&next));
    CHECK(rollback(&competitor, &first) == RefInvalid);
    CHECK(traffic() == before);
    /* Model an independently arbitrated client of the same provider. */
    CHECK(begin(&competitor, &other) == RefUnavailable && empty(&other));
    CHECK(traffic() == before + 1 && board.holder == &owner && words(1, 1, 0));
    CHECK(rollback(&owner, &first) == RefOk);
    CHECK(begin(&competitor, &other) == RefOk);
    CHECK(other.Owner == &competitor && other.Generation == first.Generation);
    before = traffic();
    CHECK(rollback(&competitor, &first) == RefInvalid); /* even with equal generation */
    CHECK(traffic() == before && board.holder == &competitor);
    CHECK(rollback(&competitor, &other) == RefOk);
    CHECK(begin(&owner, &next) == RefOk && next.Generation == first.Generation + 1);
    before = traffic();
    CHECK(rollback(&owner, &first) == RefInvalid); /* now stale within the same owner */
    CHECK(begin(&owner, &first) == RefInvalid); /* a nonempty output is not overwritten */
    CHECK(traffic() == before && board.holder == &owner && words(1, 1, 0));
    CHECK(rollback(&owner, &next) == RefOk);
    CHECK(board.counts[Grants] == 3 && board.counts[CleanFinishes] == 3 && !board.counts[FencedFinishes]);
    CHECK(words(0, 1, 0) && !board.holder && !board.recovery);
    return 0;
}

static unsigned generation_limit(void)
{
    MOCHA_REF_LEASE last = {0, 0}, fresh = {0, 0};
    unsigned before;
    setup(0);
    owner.Generation = ~0u - 1u; /* seed the penultimate completed lifetime */
    CHECK(begin(&owner, &last) == RefOk && last.Generation == ~0u);
    CHECK(rollback(&owner, &last) == RefOk);
    before = traffic();
    CHECK(begin(&owner, &fresh) == RefExhausted);
    CHECK(begin(&owner, &fresh) == RefExhausted);
    CHECK(rollback(&owner, &last) == RefInvalid);
    CHECK(empty(&fresh) && owner.Generation == ~0u && owner.State == RefIdle);
    CHECK(traffic() == before && board.counts[Grants] == 1 && board.counts[CleanFinishes] == 1);
    return 0;
}

static unsigned check_fence(const MOCHA_REF_LEASE *l)
{
    MOCHA_REF_LEASE fresh = {0, 0};
    unsigned before = traffic();
    CHECK(owner.State == RefFenced && board.recovery && !board.holder);
    CHECK(board.counts[Grants] == 1 && board.counts[FencedFinishes] == 1 && !board.counts[CleanFinishes]);
    CHECK(rollback(&owner, l) == (empty(l) ? RefInvalid : RefQuarantined));
    CHECK(begin(&owner, &fresh) == RefQuarantined && empty(&fresh));
    CHECK(traffic() == before); /* no callback at all, including another Finish */
    CHECK(begin(&competitor, &fresh) == RefUnavailable && empty(&fresh));
    CHECK(traffic() == before + 1 && board.recovery && !board.counts[ProtocolErrors]);
    return 0;
}

static unsigned alias_outcome(int clear, enum Action action)
{
    MOCHA_REF_LEASE l = {0, 0};
    unsigned before;
    int r, gate;
    setup(0);
    if (clear) {
        CHECK(begin(&owner, &l) == RefOk);
        board.clear_action = action;
        r = rollback(&owner, &l);
    } else {
        board.set_action = action;
        r = begin(&owner, &l);
    }
    CHECK(board.counts[SetRequests] == 1 && board.counts[ClearRequests] == (unsigned)clear);
    gate = clear ? action != UncertainAfter : action == UncertainAfter;
    CHECK(words(gate, 1, 0));
    CHECK(board.counts[SetEffects] == (unsigned)(clear || action == UncertainAfter));
    CHECK(board.counts[ClearEffects] == (unsigned)(clear && action == UncertainAfter));
    CHECK(board.pending == (action == Delayed ? (clear ? RefClockClear : RefClockSet) : 0u));
    CHECK(clear ? (l.Owner == &owner && l.Generation == 1 && owner.Generation == 1) :
                  (empty(&l) && !owner.Generation));
    if (!clear && action == Refused) {
        CHECK(r == RefDeclined && owner.State == RefIdle && !board.holder && !board.recovery);
        CHECK(board.counts[Grants] == 1 && board.counts[CleanFinishes] == 1 && !board.counts[FencedFinishes]);
        board.set_action = Settled;
        CHECK(begin(&owner, &l) == RefOk && l.Generation == 1);
        CHECK(rollback(&owner, &l) == RefOk && board.counts[CleanFinishes] == 2);
        return 0;
    }
    CHECK(r == RefQuarantined);
    TRY(check_fence(&l));
    if (action == Delayed) {
        /* A previously posted alias lands AFTER Finish and a rejected retry. */
        before = traffic();
        apply(&board, board.pending);
        board.pending = 0;
        count(&board, DelayedEffects);
        CHECK(words(!clear, 1, 0) && traffic() == before);
        CHECK(board.counts[SetEffects] == 1 && board.counts[ClearEffects] == (unsigned)clear);
        TRY(check_fence(&l));
    }
    return 0;
}

static unsigned observation(enum Stage stage, enum Fault fault, int inherited)
{
    MOCHA_REF_LEASE l = {0, 0};
    int r, gate;
    setup(inherited);
    board.fault_stage = stage;
    board.fault = fault;
    r = begin(&owner, &l);
    if (stage == BeforeRollback || stage == AfterClear) {
        CHECK(r == RefOk && l.Owner == &owner && l.Generation == 1);
        r = rollback(&owner, &l);
    } else {
        CHECK(empty(&l) && !owner.Generation);
    }
    CHECK(board.fault_hits == 1);
    CHECK(board.counts[SetRequests] == (unsigned)(!inherited && stage != BeforeBegin));
    CHECK(board.counts[ClearRequests] == (unsigned)(stage == AfterClear));
    gate = stage == BeforeBegin ? inherited : stage != AfterClear;
    if (fault == WrongGate) gate = stage == AfterClear;
    CHECK(words(gate, fault != ReleasedReset, 0));
    if (stage == BeforeBegin) {
        CHECK(r == (fault == ReleasedReset ? RefResetReleased : RefObservationFailed));
        CHECK(owner.State == RefIdle && !board.holder && !board.recovery);
        CHECK(board.counts[Grants] == 1 && board.counts[CleanFinishes] == 1 && !board.counts[FencedFinishes]);
    } else {
        CHECK(r == RefQuarantined);
        TRY(check_fence(&l));
    }
    return 0;
}

/* A starts off and B starts on. Distinct cookies model two holds; the
 * dispatch wrappers above do not select their board by inspecting a cookie. */
static void setup_pair(void)
{
    setup(0);
    reset_board(&board_b, 1);
    change_peers(&board_b); /* also give B distinct non-GPU status bits */
    owner.Cookie = &board;
    competitor.Ops = &ops_b;
    competitor.Cookie = &board_b;
}

static unsigned borrow_b(MOCHA_REF_OWNER *o, MOCHA_REF_LEASE *l, unsigned gen)
{
    unsigned before_a = traffic(), grants = board_b.counts[Grants];
    CHECK(MochaGpuRefBegin(o, l) == RefOk);
    CHECK(o->State == RefBorrowed && l->Owner == o && l->Generation == gen && o->Generation == gen);
    CHECK(board_b.counts[Grants] == grants + 1 && board_b.holder == &board_b && !board_b.recovery);
    CHECK(!board_b.counts[SetRequests] && !board_b.counts[ClearRequests] && words_on(&board_b, 1, 1, 1));
    CHECK(traffic() == before_a);
    return 0;
}

static unsigned return_b(MOCHA_REF_OWNER *o, const MOCHA_REF_LEASE *l)
{
    unsigned before_a = traffic(), finishes = board_b.counts[CleanFinishes];
    CHECK(MochaGpuRefRollback(o, l) == RefOk);
    CHECK(o->State == RefIdle && !board_b.holder && !board_b.recovery);
    CHECK(board_b.counts[CleanFinishes] == finishes + 1 && !board_b.counts[FencedFinishes]);
    CHECK(board_b.counts[Grants] == board_b.counts[CleanFinishes]);
    CHECK(!board_b.counts[SetRequests] && !board_b.counts[ClearRequests] && words_on(&board_b, 1, 1, 1));
    CHECK(traffic() == before_a);
    return 0;
}

enum Rebind { OpsOnly, CookieOnly, BothInputs, WithdrawInputs, EditTable };
enum RollbackPath { RestoreA, ReadFailsA, ClearUncertainA };
static MOCHA_REF_OPS writable_ops;

static unsigned rollback_binding(enum Rebind edit, enum RollbackPath path)
{
    MOCHA_REF_LEASE a = {0, 0}, b = {0, 0}, fresh = {0, 0};
    const MOCHA_REF_OPS *new_ops;
    void *new_cookie;
    unsigned before_a, before_b;
    int fenced = path != RestoreA;

    setup_pair();
    if (edit == EditTable) { writable_ops = ops; owner.Ops = &writable_ops; }
    CHECK(begin(&owner, &a) == RefOk);
    CHECK(owner.State == RefAcquired && a.Owner == &owner && a.Generation == 1);
    CHECK(board.counts[Grants] == 1 && board.holder == &board && !board.recovery);
    CHECK(board.counts[SetRequests] == 1 && board.counts[SetEffects] == 1 && words(1, 1, 0));
    CHECK(!traffic_on(&board_b));
    TRY(borrow_b(&competitor, &b, 1));
    before_b = traffic_on(&board_b);

    new_ops = owner.Ops;
    new_cookie = owner.Cookie;
    switch (edit) {
    case OpsOnly: new_ops = &ops_b; break;
    case CookieOnly: new_cookie = &board_b; break;
    case BothInputs: new_ops = &ops_b; new_cookie = &board_b; break;
    case WithdrawInputs: new_ops = 0; new_cookie = 0; break;
    case EditTable: writable_ops = ops_b; break; /* pointer and cookie unchanged */
    }
    owner.Ops = new_ops;
    owner.Cookie = new_cookie;
    board.fault_stage = BeforeRollback;
    if (path == ReadFailsA) board.fault = UnknownClock;
    if (path == ClearUncertainA) board.clear_action = UncertainBefore;

    CHECK(rollback(&owner, &a) == (fenced ? RefQuarantined : RefOk));
    CHECK(owner.Ops == new_ops && owner.Cookie == new_cookie);
    CHECK(owner.State == (fenced ? RefFenced : RefIdle) && !board.holder && board.recovery == fenced);
    CHECK(board.counts[Reserves] == 1 && board.counts[Grants] == 1);
    CHECK(board.counts[CleanFinishes] == (unsigned)!fenced && board.counts[FencedFinishes] == (unsigned)fenced);
    CHECK(board.fault_hits == (unsigned)(path == ReadFailsA));
    CHECK(board.counts[ClearRequests] == (unsigned)(path != ReadFailsA));
    CHECK(board.counts[ClearEffects] == (unsigned)!fenced && words(fenced, 1, 0));
    before_a = traffic();
    CHECK(rollback(&owner, &a) == (fenced ? RefQuarantined : RefInvalid));
    if (fenced || edit == WithdrawInputs) {
        CHECK(begin(&owner, &fresh) == (fenced ? RefQuarantined : RefUnavailable));
        CHECK(empty(&fresh));
    }
    CHECK(traffic() == before_a && traffic_on(&board_b) == before_b);
    CHECK(competitor.State == RefBorrowed && board_b.holder == &board_b && !board_b.recovery);
    CHECK(words_on(&board_b, 1, 1, 1));
    TRY(return_b(&competitor, &b));

    if (!fenced && edit == BothInputs) {
        /* Next idle Begin uses the edited pair, not A's finished binding. */
        TRY(borrow_b(&owner, &fresh, 2));
        TRY(return_b(&owner, &fresh));
    }
    return 0;
}

enum GrantPath { DenyA, PartialA, FullA };

/* Same serialized call stack; only next-Begin inputs change. Both versions
 * select B for the next lifetime, but one edits the table at the same address. */
static int reserve_then_rebind(void *client, unsigned *facts)
{
    int r = reserve_on(&board, client, facts);
    if (client != &board) count(&board, ProtocolErrors);
    if (owner.Ops == &writable_ops) writable_ops = ops_b;
    else owner.Ops = &ops_b;
    owner.Cookie = &board_b;
    return r;
}

static const MOCHA_REF_OPS rebinding_ops = { reserve_then_rebind, read_word, alias, finish };

static unsigned reserve_binding(enum GrantPath path, int in_place)
{
    MOCHA_REF_LEASE a = {0, 0}, b = {0, 0}, fresh = {0, 0};
    unsigned before_b;

    setup_pair();
    TRY(borrow_b(&competitor, &b, 1));
    before_b = traffic_on(&board_b);
    writable_ops = rebinding_ops;
    owner.Ops = in_place ? &writable_ops : &rebinding_ops;
    if (path == DenyA) board.consent = 0;
    if (path == PartialA) board.facts &= ~RefMcHeld;

    CHECK(begin(&owner, &a) == (path == FullA ? RefOk : RefUnavailable));
    CHECK(owner.Ops == (in_place ? &writable_ops : &ops_b) && owner.Cookie == &board_b);
    CHECK(board.counts[Reserves] == 1 && board.counts[Grants] == (unsigned)(path != DenyA));
    if (path == FullA) {
        CHECK(a.Owner == &owner && a.Generation == 1 && owner.State == RefAcquired);
        CHECK(board.holder == &board && words(1, 1, 0));
        CHECK(board.counts[SetRequests] == 1 && board.counts[SetEffects] == 1 && !board.counts[ClearRequests]);
        CHECK(rollback(&owner, &a) == RefOk);
        CHECK(board.counts[ClearRequests] == 1 && board.counts[ClearEffects] == 1);
    } else {
        CHECK(empty(&a) && !owner.Generation);
        CHECK(!board.counts[ResetReads] && !board.counts[ClockReads]);
        CHECK(!board.counts[SetRequests] && !board.counts[ClearRequests]);
    }
    CHECK(owner.State == RefIdle && !board.holder && !board.recovery && words(0, 1, 0));
    CHECK(board.counts[CleanFinishes] == board.counts[Grants] && !board.counts[FencedFinishes]);
    CHECK(traffic_on(&board_b) == before_b && board_b.holder == &board_b && words_on(&board_b, 1, 1, 1));
    TRY(return_b(&competitor, &b));
    TRY(borrow_b(&owner, &fresh, path == FullA ? 2u : 1u));
    TRY(return_b(&owner, &fresh));
    return 0;
}

unsigned Run(void)
{
    unsigned bit;
    int inherited, clear, stage, fault, action;
    zero(result, sizeof(result));
    result[Following] = CounterCount - 1;
    for (inherited = 0; inherited <= 1; ++inherited) TRY(normal(inherited));
    TRY(missing_provider());
    TRY(admission(0, 0));
    TRY(admission(0, -1));
    for (bit = 1; bit <= RefRequired; bit <<= 1) TRY(admission(bit, 1));
    TRY(shared_lifetime());
    TRY(generation_limit());
    for (clear = 0; clear <= 1; ++clear)
        for (action = Refused; action <= BadReply; ++action)
            TRY(alias_outcome(clear, (enum Action)action));
    for (inherited = 0; inherited <= 1; ++inherited)
        for (stage = BeforeBegin; stage <= AfterClear; ++stage) {
            if (inherited && (stage == AfterSet || stage == AfterClear)) continue;
            for (fault = UnknownReset; fault <= WrongGate; ++fault) {
                if (stage == BeforeBegin && fault == WrongGate) continue;
                TRY(observation((enum Stage)stage, (enum Fault)fault, inherited));
            }
        }
    for (int edit = OpsOnly; edit <= EditTable; ++edit)
        for (int path = RestoreA; path <= ClearUncertainA; ++path)
            TRY(rollback_binding((enum Rebind)edit, (enum RollbackPath)path));
    for (int in_place = 0; in_place <= 1; ++in_place)
        for (int path = DenyA; path <= FullA; ++path)
            TRY(reserve_binding((enum GrantPath)path, in_place));
    CHECK(!result[ProtocolErrors]);
    CHECK(result[Grants] == result[CleanFinishes] + result[FencedFinishes]);
    CHECK(result[DelayedEffects] == 2);
    return 0;
}
