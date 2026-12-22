/* Offline, serialized replay. Link the unmodified sample.c and state.c.
 * fixture_wire.h comes from five independent iASL compilations, not sample.c. */
/* The stripped cross-compiler lacks its resource headers, including stddef.h. */
#ifdef __SIZE_TYPE__
typedef __SIZE_TYPE__ fixture_size_t;
#else
#include <stddef.h>
typedef size_t fixture_size_t;
#endif
#include "sample.h"
#include "open.h"
#include "../gpu-smps45-state/spb_read.h"
#include "fixture_wire.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK(e) do { ++stats[Assertions]; if (!(e)) return __LINE__; } while (0)
#define TRY(e) do { unsigned line_ = (e); if (line_) return line_; } while (0)

/* Results ABI: number of following words, then these counters in order. */
enum Counter {
    Following, Cases, Assertions, Pins, Grants, OpenAttempts, Opened, Reads,
    Closes, Unpins, ValidViews, ReadTimeouts, ProtocolErrors, CounterCount
};
static unsigned stats[CounterCount];
const unsigned *Results(void) { return stats; }

/* The ARM compiler can emit libcalls for aggregate initialization/copy. */
void *memset(void *dst, int c, fixture_size_t size)
{
    volatile unsigned char *d = dst;
    while (size--) *d++ = (unsigned char)c;
    return dst;
}

void *memcpy(void *restrict dst, const void *restrict src, fixture_size_t size)
{
    volatile unsigned char *d = dst;
    const unsigned char *s = src;
    while (size--) *d++ = *s++;
    return dst;
}

_Static_assert(sizeof wire_good == 28 && sizeof wire_wrong_controller == 28 &&
               sizeof wire_ten_bit == 28 && sizeof wire_wrong_address == 28 &&
               sizeof wire_different_speed == 28, "expected complete I2C descriptors");

/* All tokens designate ordinary fixture objects. No address below is mapped. */
static unsigned clients[2], controllers[2], lists[2];
static const MOCHA_PMIC_BINDING assignments[] = {
    { {&clients[0], &controllers[0], 0x76543210u, 0x12345678u},
      &lists[0], 0x13579bdfu, 0x2468ace0u, 0x7000d000u, 0x100, 1, wire_good, 28 },
    { {&clients[0], &controllers[0], 0x76543210u, 0x92345678u},
      &lists[1], 0xa1b2c3d4u, 0xfedcba98u, 0x7000d000u, 0x100, 1, wire_good, 28 }
};

/* Literal register order and views, independent of the decoder constants. */
static const unsigned char regs[] = {0x44, 0x28, 0x2b, 0x2b, 0x28, 0x44};
enum { Six = COUNT(regs) };
static const struct {
    unsigned char bytes[Six];
    MOCHA_SMPS45_VIEW view;
} chips[] = {
    {{0x01, 0x76, 0x93, 0x93, 0x76, 0x01}, {2, 3, 1, 1, 19, 1, 1260000}},
    {{0x02, 0x1b, 0x29, 0x29, 0x1b, 0x02}, {3, 1, 2, 0, 41, 0, 850000}}
};

static struct ticket { unsigned chip; } tickets[64]; /* fresh identity on EACH open */
static struct {
    MOCHA_PMIC_BINDING binding;
    unsigned chip, in_d0, pinned;
    struct ticket *live;
    int pin_reply, open_reply;
    unsigned next_read, timeout_at;
    enum { Stable, OtherTopology, VoltageDrift } data;
} board;
static struct {
    unsigned before;
    MOCHA_SMPS45_VIEW view;
    unsigned after;
} slot;

/* Each call has a bounded transcript; totals alone cannot prove ordering. */
static char trace[16];
static unsigned used;
static void event(enum Counter which, char tag)
{
    ++stats[which];
    if (used < COUNT(trace)) trace[used++] = tag;
    else ++stats[ProtocolErrors];
}

static int fault(void) { ++stats[ProtocolErrors]; return 0; }

static int pin(void *cookie, MOCHA_PMIC_BINDING *binding)
{
    event(Pins, 'p');
    if (cookie != &board || !binding || board.pinned || board.live) return fault();
    *binding = board.binding; /* Even a refusal returns tempting, plausible fields. */
    if (!board.in_d0) return 0;
    if (board.pin_reply != 1) return board.pin_reply;
    board.pinned = 1;
    event(Grants, 'g');
    return 1;
}

static void unpin(void *cookie)
{
    event(Unpins, 'u');
    if (cookie != &board || !board.in_d0 || !board.pinned || board.live) {
        fault();
        return;
    }
    board.pinned = 0;
}
static const MOCHA_PMIC_OWNER owner = {pin, unpin};

int MochaPmicOpenAssigned(void *device, void *translated, unsigned low,
                          unsigned high, void **out)
{
    unsigned ticket = stats[Opened];
    event(OpenAttempts, 'o');
    if (!board.in_d0 || !board.pinned || board.live || !out || *out ||
        device != board.binding.Current.Client || translated != board.binding.Translated ||
        low != board.binding.IdLow || high != board.binding.IdHigh || ticket >= COUNT(tickets))
        return fault();
    if (board.open_reply != 1) return board.open_reply; /* empty slot, no transfer */
    board.live = &tickets[ticket];
    board.live->chip = board.chip;
    *out = board.live;
    event(Opened, 't');
    return 1;
}

int MochaSmps45ReadByte(void *target, unsigned reg, unsigned char *out)
{
    unsigned i = board.next_read++;
    event(Reads, 'r');
    if (!board.in_d0 || !board.pinned || !board.live || target != board.live ||
        board.live->chip != board.chip || !out || i >= Six || i > board.timeout_at ||
        reg != regs[i]) return fault();
    if (i == board.timeout_at) {
        event(ReadTimeouts, '!');
        return 0; /* SPB failure does not publish a byte. */
    }
    *out = chips[board.live->chip].bytes[i];
    if (board.data == OtherTopology && i == 0) *out |= 0x20;
    if (board.data == VoltageDrift && i == 3) *out ^= 1;
    return 1;
}

void MochaPmicCloseAssigned(void *target)
{
    event(Closes, 'c');
    if (!board.in_d0 || !board.pinned || !board.live || target != board.live) {
        fault();
        return;
    }
    board.live = 0;
}

static void start_d0(unsigned chip)
{
    board.binding = assignments[chip];
    board.chip = chip;
    board.in_d0 = 1;
    board.pin_reply = board.open_reply = 1;
    board.timeout_at = Six;
    board.data = Stable;
}

/* R stands for exactly n read calls. ! is a read that timed out without a retry. */
static int trace_is(const char *pattern, unsigned n)
{
    unsigned k = 0;
    while (*pattern) {
        char event_code = *pattern++;
        unsigned count = event_code == 'R' ? n : 1;
        if (event_code == 'R') event_code = 'r';
        while (count--) if (k >= used || trace[k++] != event_code) return 0;
    }
    return k == used;
}

static int same_view(const MOCHA_SMPS45_VIEW *a, const MOCHA_SMPS45_VIEW *b)
{
    return a->ActiveMode == b->ActiveMode && a->StatusField == b->StatusField &&
           a->SleepMode == b->SleepMode && a->RoofFloor == b->RoofFloor &&
           a->Selector == b->Selector && a->DoubleRange == b->DoubleRange &&
           a->NominalUv == b->NominalUv;
}

static int same_request(const MOCHA_PMIC_REQUEST *a, const MOCHA_PMIC_REQUEST *b)
{
    return a->Client == b->Client && a->Controller == b->Controller &&
           a->EpochLow == b->EpochLow && a->EpochHigh == b->EpochHigh;
}

static unsigned exercise(const MOCHA_PMIC_OWNER *service, const MOCHA_PMIC_REQUEST *req,
                         MOCHA_SMPS45_VIEW *out, int status, unsigned reads)
{
    static const MOCHA_SMPS45_VIEW empty = {0};
    const MOCHA_SMPS45_VIEW *want;
    MOCHA_SMPS45_VIEW before;
    MOCHA_PMIC_REQUEST request_before;
    const char *path;
    switch (status) {
    case PmicSampleInvalid:      path = ""; break;
    case PmicSampleUnavailable:  path = "p"; break;
    case PmicSampleStale:
    case PmicSampleWrongBinding: path = "pgu"; break;
    case PmicSampleOpenFailed:   path = "pgou"; break;
    case SmpsReadFailed:         path = "pgotR!cu"; break;
    default:                     path = "pgotRcu"; break;
    }
    ++stats[Cases];
    CHECK(!board.pinned && !board.live);
    if (req) request_before = *req;
    /* Keep a real preceding view if present; otherwise seed all seven fields. */
    if (!slot.view.NominalUv) slot.view = chips[0].view;
    before = slot.view;
    want = !out ? &before : status == SmpsObserved ? &chips[board.chip].view : &empty;
    used = board.next_read = 0;
    CHECK(MochaPmicSampleAssigned(service, &board, req, out) == status);
    CHECK(!stats[ProtocolErrors]);
    CHECK(trace_is(path, reads));
    CHECK(board.next_read == reads);
    CHECK(!board.pinned && !board.live);
    CHECK(!req || same_request(req, &request_before));
    CHECK(slot.before == 0xcafecafeu && slot.after == 0xacedacedu);
    CHECK(same_view(&slot.view, want));
    if (status == SmpsObserved) ++stats[ValidViews];
    return 0;
}

static unsigned submit(const MOCHA_PMIC_REQUEST *req, int status, unsigned reads)
{
    return exercise(&owner, req, &slot.view, status, reads);
}

static unsigned current(int status, unsigned reads)
{
    MOCHA_PMIC_REQUEST req = board.binding.Current; /* caller's non-aliasing copy */
    return submit(&req, status, reads);
}

static unsigned admission(void)
{
    static const MOCHA_PMIC_OWNER incomplete[] = {{0, 0}, {0, unpin}, {pin, 0}};
    static const int refusals[] = {0, -1, 2};
    MOCHA_PMIC_REQUEST req = board.binding.Current;
    TRY(exercise(&owner, &req, 0, PmicSampleInvalid, 0));
    TRY(exercise(0, &req, &slot.view, PmicSampleInvalid, 0));
    for (unsigned i = 0; i < COUNT(incomplete); ++i)
        TRY(exercise(&incomplete[i], &req, &slot.view, PmicSampleInvalid, 0));
    TRY(submit(0, PmicSampleInvalid, 0));
    const MOCHA_PMIC_REQUEST invalid[] = {
        {0, req.Controller, req.EpochLow, req.EpochHigh},
        {req.Client, 0, req.EpochLow, req.EpochHigh},
        {req.Client, req.Client, req.EpochLow, req.EpochHigh},
        {req.Client, req.Controller, 0, 0}
    };
    for (unsigned i = 0; i < COUNT(invalid); ++i) TRY(submit(&invalid[i], PmicSampleInvalid, 0));
    for (unsigned i = 0; i < COUNT(refusals); ++i) {
        board.pin_reply = refusals[i];
        TRY(submit(&req, PmicSampleUnavailable, 0));
    }
    board.pin_reply = 1;
    const MOCHA_PMIC_REQUEST stale[] = {
        {&clients[1], req.Controller, req.EpochLow, req.EpochHigh},
        {req.Client, &controllers[1], req.EpochLow, req.EpochHigh},
        {req.Controller, req.Client, req.EpochLow, req.EpochHigh},
        {req.Client, req.Controller, req.EpochLow ^ 0x80000000u, req.EpochHigh},
        {req.Client, req.Controller, req.EpochLow, req.EpochHigh ^ 0x80000000u}
    };
    for (unsigned i = 0; i < COUNT(stale); ++i) TRY(submit(&stale[i], PmicSampleStale, 0));
    /* Either half alone can name a nonzero epoch. Connection IDs are not epochs. */
    board.binding.Current.EpochLow = 0;
    board.binding.IdHigh = 0;
    TRY(current(SmpsObserved, Six));
    board.binding = assignments[0];
    board.binding.Current.EpochHigh = 0;
    board.binding.IdLow = 0;
    TRY(current(SmpsObserved, Six));
    board.binding = assignments[0];
    return 0;
}

static unsigned bindings(void)
{
    static const unsigned char *const controls[] = {
        wire_wrong_controller, wire_ten_bit, wire_wrong_address, wire_different_speed
    };
    static const unsigned lengths[] = {0, 27, 29, 30};
    MOCHA_PMIC_BINDING *b = &board.binding;
    unsigned char padded[30];
    const struct { unsigned *field; unsigned bad; } numeric[] = {
        {&b->ControllerBase, 0x7000c000u}, {&b->ControllerBase, 0x7000d001u},
        {&b->ControllerLength, 0xff}, {&b->ControllerLength, 0x101},
        {&b->RegisterBytes, 0}, {&b->RegisterBytes, 2}, {&b->RegisterBytes, 0x101}
    };
    TRY(current(SmpsObserved, Six));
    b->Translated = 0;
    TRY(current(PmicSampleWrongBinding, 0));
    b->Translated = assignments[0].Translated;
    b->IdLow = b->IdHigh = 0;
    TRY(current(PmicSampleWrongBinding, 0));
    b->IdLow = assignments[0].IdLow;
    b->IdHigh = assignments[0].IdHigh;
    for (unsigned i = 0; i < COUNT(numeric); ++i) {
        unsigned saved = *numeric[i].field;
        *numeric[i].field = numeric[i].bad;
        TRY(current(PmicSampleWrongBinding, 0));
        *numeric[i].field = saved;
    }
    b->Descriptor = 0;
    TRY(current(PmicSampleWrongBinding, 0));
    for (unsigned i = 0; i < COUNT(controls); ++i) {
        b->Descriptor = controls[i];
        TRY(current(PmicSampleWrongBinding, 0));
    }
    /* A full EndTag physically follows these 28 bytes. Only the reported span
     * changes, so a 28-byte prefix match cannot hide a truncated/expanded item. */
    for (unsigned i = 0; i < sizeof wire_good; ++i) padded[i] = wire_good[i];
    padded[28] = 0x79;
    padded[29] = 0;
    b->Descriptor = padded;
    for (unsigned i = 0; i < COUNT(lengths); ++i) {
        b->DescriptorBytes = lengths[i];
        TRY(current(PmicSampleWrongBinding, 0));
    }
    b->DescriptorBytes = sizeof wire_good;
    TRY(current(SmpsObserved, Six));
    for (unsigned i = 0; i < sizeof wire_good; ++i) {
        padded[i] ^= 1;
        TRY(current(PmicSampleWrongBinding, 0));
        padded[i] ^= 1;
    }
    b->Descriptor = wire_good;
    return 0;
}

static unsigned transport(void)
{
    static const int failures[] = {0, -1, 2};
    for (unsigned i = 0; i < COUNT(failures); ++i) {
        board.open_reply = failures[i];
        TRY(current(PmicSampleOpenFailed, 0));
    }
    board.open_reply = 1;
    for (unsigned i = 0; i < Six; ++i) {
        TRY(current(SmpsObserved, Six));
        board.timeout_at = i;
        TRY(current(SmpsReadFailed, i + 1)); /* same output slot as the good sample */
        board.timeout_at = Six;
    }
    board.data = OtherTopology;
    TRY(current(SmpsOtherTopology, 1));
    board.data = VoltageDrift;
    TRY(current(SmpsChanged, Six));
    board.data = Stable;
    return 0;
}

static unsigned restart(void)
{
    MOCHA_PMIC_REQUEST old = board.binding.Current;
    TRY(submit(&old, SmpsObserved, Six));
    CHECK(!board.pinned && !board.live);
    board.in_d0 = 0;
    TRY(submit(&old, PmicSampleUnavailable, 0)); /* stale bytes in board.binding */
    start_d0(1);
    MOCHA_PMIC_REQUEST fresh = board.binding.Current;
    CHECK(fresh.Client == old.Client && fresh.Controller == old.Controller &&
          fresh.EpochLow == old.EpochLow && fresh.EpochHigh != old.EpochHigh);
    CHECK(board.binding.Translated != assignments[0].Translated &&
          board.binding.IdLow != assignments[0].IdLow && board.binding.IdHigh != assignments[0].IdHigh);
    TRY(submit(&old, PmicSampleStale, 0));
    TRY(submit(&fresh, SmpsObserved, Six)); /* same devices, new list/ID/target/register values */
    TRY(submit(&old, PmicSampleStale, 0)); /* clear the new view, never read the retired target */
    board.in_d0 = 0;
    return 0;
}

unsigned Run(void)
{
    for (unsigned i = 0; i < CounterCount; ++i) stats[i] = 0;
    stats[Following] = CounterCount - 1;
    board.pinned = 0;
    board.live = 0;
    slot.before = 0xcafecafeu;
    slot.after = 0xacedacedu;
    slot.view = chips[0].view;
    start_d0(0);
    TRY(admission());
    TRY(bindings());
    TRY(transport());
    TRY(restart());
    CHECK(stats[Grants] == stats[Unpins] && stats[Opened] == stats[Closes]);
    CHECK(stats[ReadTimeouts] == Six && !stats[ProtocolErrors]);
    return 0;
}
