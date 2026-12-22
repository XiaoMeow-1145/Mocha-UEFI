/* Freestanding, serialized mock. Addresses and returned bytes are data only. */
#include "state.h"

enum Counter {
    Following, Cases, Assertions, Reserves, Grants, Releases, Reads, ValidViews,
    ProtocolErrors, CounterCount
};
static unsigned result[CounterCount];
const unsigned *Results(void) { return result; }

#define CHECK(e) do { ++result[Assertions]; if (!(e)) return __LINE__; } while (0)
#define TRY(e) do { unsigned line_ = (e); if (line_) return line_; } while (0)
#define LENGTH(a) (sizeof(a) / sizeof((a)[0]))

/* The script and oracle intentionally do not use the implementation's register,
 * identity, field-mask, selector or policy constants. */
static const unsigned char reg_order[] = {0x44, 0x28, 0x2b, 0x2b, 0x28, 0x44};
enum { SampleBytes = LENGTH(reg_order) };
static const MOCHA_SMPS45_TARGET identities[] = {
    {0x7000d000, 0x58, 7, 1}, /* the sole matching tuple */
    {0x7000c000, 0x58, 7, 1}, {0x7000d001, 0x58, 7, 1},
    {0x7000d000, 0x59, 7, 1}, {0x7000d000, 0xb0, 7, 1},
    {0x7000d000, 0x158, 7, 1}, {0x7000d000, 0x58, 10, 1},
    {0x7000d000, 0x58, 0x107, 1}, {0x7000d000, 0x58, 7, 0},
    {0x7000d000, 0x58, 7, 2}, {0x7000d000, 0x58, 7, 0x101}
};
static const int nonsuccess[] = {0, -1, 2};
static unsigned client;
static struct {
    const MOCHA_SMPS45_TARGET *id;
    void *cookie;
    enum { Fresh, Refused, Held, Released } stage;
    unsigned next, limit, fail_at;
    int reserve_reply, read_reply;
    unsigned char data[SampleBytes];
} bus;
static struct {
    unsigned before;
    MOCHA_SMPS45_VIEW view;
    unsigned after;
} slot;

static int reserve(void *cookie, MOCHA_SMPS45_TARGET *id)
{
    ++result[Reserves];
    if (cookie != bus.cookie || bus.stage != Fresh || !id) {
        ++result[ProtocolErrors];
        return 0;
    }
    *id = *bus.id; /* A plausible identity on refusal still is not a grant. */
    if (bus.reserve_reply != 1) {
        bus.stage = Refused;
        return bus.reserve_reply;
    }
    bus.stage = Held;
    ++result[Grants];
    return 1;
}

static int read_byte(void *cookie, unsigned reg, unsigned char *out)
{
    unsigned i = bus.next++;
    ++result[Reads];
    if (cookie != bus.cookie || bus.stage != Held || !out || i >= bus.limit ||
        i >= SampleBytes || reg != reg_order[i]) {
        ++result[ProtocolErrors];
        return 0;
    }
    *out = bus.data[i]; /* Deliberately return a realistic byte even on failure. */
    return i == bus.fail_at ? bus.read_reply : 1;
}

static void release(void *cookie)
{
    ++result[Releases];
    if (cookie != bus.cookie || bus.stage != Held || bus.next != bus.limit) {
        ++result[ProtocolErrors];
        return;
    }
    bus.stage = Released;
}

static const MOCHA_SMPS45_OPS ops = {reserve, read_byte, release};

static void setup(unsigned ctrl, unsigned vsel)
{
    MOCHA_SMPS45_VIEW *v = &slot.view;
    bus.id = &identities[0];
    bus.cookie = &client;
    bus.reserve_reply = 1;
    bus.fail_at = SampleBytes;
    bus.read_reply = 0;
    bus.data[0] = bus.data[5] = 0x41;
    bus.data[1] = bus.data[4] = (unsigned char)ctrl;
    bus.data[2] = bus.data[3] = (unsigned char)vsel;
    slot.before = 0xcafecafeu;
    slot.after = 0xacedacedu;
    v->ActiveMode = v->StatusField = v->SleepMode = v->RoofFloor =
        v->Selector = v->DoubleRange = v->NominalUv = ~0u;
}

/* One observe call is one case. Each case must balance on its own: a missing
 * release cannot be hidden by a second release in a later case. */
static unsigned observe(const MOCHA_SMPS45_OPS *provider, MOCHA_SMPS45_VIEW *out,
                        int expected, unsigned reads, unsigned uv)
{
    unsigned reserves0 = result[Reserves], grants0 = result[Grants];
    unsigned releases0 = result[Releases], reads0 = result[Reads];
    unsigned admitted = expected != SmpsInvalid && expected != SmpsUnavailable;
    unsigned ctrl = expected == SmpsObserved ? bus.data[1] : 0;
    unsigned vsel = expected == SmpsObserved ? bus.data[2] : 0;
    bus.stage = Fresh;
    bus.next = 0;
    bus.limit = reads;
    ++result[Cases];
    CHECK(MochaSmps45Observe(provider, bus.cookie, out) == expected);
    CHECK(!result[ProtocolErrors]);
    CHECK(result[Reserves] - reserves0 == (unsigned)(expected != SmpsInvalid));
    CHECK(result[Grants] - grants0 == admitted);
    CHECK(result[Releases] - releases0 == admitted);
    CHECK(result[Reads] - reads0 == reads);
    CHECK(bus.stage == (admitted ? Released : expected == SmpsUnavailable ? Refused : Fresh));
    CHECK(slot.before == 0xcafecafeu && slot.after == 0xacedacedu);
    if (out) {
        CHECK(out->ActiveMode == ctrl % 4);
        CHECK(out->StatusField == ctrl / 16 % 4);
        CHECK(out->SleepMode == ctrl / 4 % 4);
        CHECK(out->RoofFloor == ctrl / 64 % 2);
        CHECK(out->Selector == vsel % 128);
        CHECK(out->DoubleRange == vsel / 128);
        CHECK(out->NominalUv == uv);
    }
    if (expected == SmpsObserved) ++result[ValidViews];
    return 0;
}

/* Expected cases expressed in selector space, with interpolation anchored at
 * accepted endpoints instead of reproducing the observer's decode formula. */
static int oracle(unsigned vsel, unsigned *uv)
{
    unsigned s = vsel % 128;
    *uv = 0;
    if (s == 0) return SmpsNoSetpoint;
    if (s >= 122) return SmpsReservedSelector;
    if (vsel < 128) {
        if (s < 26 || s > 96) return SmpsOutsideBoardRange;
        *uv = 700000 + (s - 26) * 10000;
    } else {
        if (s > 26) return SmpsOutsideBoardRange;
        *uv = s <= 6 ? 1000000 : 1000000 + (s - 6) * 20000;
    }
    return SmpsObserved;
}

enum { ExampleCtrl = 0xf6, ExampleVsel = 0x93, ExampleUv = 1260000 };

static unsigned admission(void)
{
    unsigned mask, i;
    setup(ExampleCtrl, ExampleVsel);
    TRY(observe(0, 0, SmpsInvalid, 0, 0));
    TRY(observe(0, &slot.view, SmpsInvalid, 0, 0));
    for (mask = 0; mask < 8; ++mask) {
        MOCHA_SMPS45_OPS partial = {mask & 1 ? reserve : 0, mask & 2 ? read_byte : 0,
                                    mask & 4 ? release : 0};
        setup(ExampleCtrl, ExampleVsel);
        TRY(observe(&partial, 0, SmpsInvalid, 0, 0));
        if (mask != 7) TRY(observe(&partial, &slot.view, SmpsInvalid, 0, 0));
    }
    for (i = 0; i < LENGTH(nonsuccess); ++i) {
        setup(ExampleCtrl, ExampleVsel);
        bus.reserve_reply = nonsuccess[i];
        TRY(observe(&ops, &slot.view, SmpsUnavailable, 0, 0));
    }
    for (i = 1; i < LENGTH(identities); ++i) {
        setup(ExampleCtrl, ExampleVsel);
        bus.id = &identities[i];
        TRY(observe(&ops, &slot.view, SmpsWrongTarget, 0, 0));
    }
    setup(ExampleCtrl, ExampleVsel);
    bus.cookie = 0; /* It is opaque and need not be a non-null token. */
    return observe(&ops, &slot.view, SmpsObserved, SampleBytes, ExampleUv);
}

static unsigned failures(void)
{
    unsigned i, j;
    for (i = 0; i < SampleBytes; ++i) {
        for (j = 0; j < LENGTH(nonsuccess); ++j) {
            setup(ExampleCtrl, ExampleVsel);
            /* All seven output fields are nonzero in this actual prior view. */
            TRY(observe(&ops, &slot.view, SmpsObserved, SampleBytes, ExampleUv));
            bus.fail_at = i;
            bus.read_reply = nonsuccess[j];
            TRY(observe(&ops, &slot.view, SmpsReadFailed, i + 1, 0));
        }
    }
    /* An earlier mismatch must not hide the final read failure. */
    setup(ExampleCtrl, ExampleVsel);
    bus.data[3] ^= 0x80;
    bus.fail_at = 5;
    return observe(&ops, &slot.view, SmpsReadFailed, SampleBytes, 0);
}

static unsigned stability(void)
{
    unsigned i, bit;
    for (i = 0; i < 256; ++i) {
        setup(ExampleCtrl, ExampleVsel);
        bus.data[0] = (unsigned char)i;
        bus.data[5] = (unsigned char)((i ^ 0xdf) & 0xdf); /* flip every peer bit */
        if (i & 0x20) TRY(observe(&ops, &slot.view, SmpsOtherTopology, 1, 0));
        else TRY(observe(&ops, &slot.view, SmpsObserved, SampleBytes, ExampleUv));
    }
    for (i = 3; i < SampleBytes; ++i) {
        for (bit = 1; bit <= 0x80; bit *= 2) {
            int changed = i != 5 || bit == 0x20;
            setup(ExampleCtrl, ExampleVsel);
            bus.data[i] ^= (unsigned char)bit;
            TRY(observe(&ops, &slot.view, changed ? SmpsChanged : SmpsObserved,
                        SampleBytes, changed ? 0 : ExampleUv));
        }
    }
    /* Same nominal value, different raw VSEL. No normalization before compare. */
    setup(ExampleCtrl, 0x81);
    bus.data[3] = 0x82;
    TRY(observe(&ops, &slot.view, SmpsChanged, SampleBytes, 0));
    /* An invalid selector cannot take priority over an unstable sample. */
    setup(ExampleCtrl, 0);
    bus.data[4] ^= 1;
    return observe(&ops, &slot.view, SmpsChanged, SampleBytes, 0);
}

unsigned Run(void)
{
    unsigned i, uv;
    int expected;
    for (i = 0; i < CounterCount; ++i) ((volatile unsigned *)result)[i] = 0;
    result[Following] = CounterCount - 1;
    TRY(admission());
    TRY(failures());
    TRY(stability());
    for (i = 0; i < 256; ++i) {
        setup(i, ExampleVsel);
        TRY(observe(&ops, &slot.view, SmpsObserved, SampleBytes, ExampleUv));
        setup(ExampleCtrl, i);
        expected = oracle(i, &uv);
        TRY(observe(&ops, &slot.view, expected, SampleBytes, uv));
    }
    CHECK(result[Grants] == result[Releases]);
    CHECK(!result[ProtocolErrors]);
    return 0;
}
