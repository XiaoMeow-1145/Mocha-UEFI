#include "packets.h"
#include "reference_words.h"

_Static_assert(sizeof(MOCHA_I2C5_PACKET_PAIR) == 28, "seven FIFO words");
_Static_assert(sizeof reference / sizeof reference[0] == 16, "all encoded tags");

enum { Cases = 1, Checks, Accepted, Refused, ComparedWords, PreservedWords, StatEnd };
static unsigned stats[StatEnd];
#define CHECK(c) do { ++stats[Checks]; if (!(c)) return __LINE__; } while (0)

static int one(const MOCHA_I2C5_ROUTE *route, unsigned reg, const unsigned *expect, int null_out)
{
    struct { unsigned pre; MOCHA_I2C5_PACKET_PAIR pair; unsigned post; } dst;
    unsigned i, old = 0x5a5ad1e5u ^ (stats[Cases] << 8);
    dst.pre = old + 31; dst.post = old + 63;
    for (i = 0; i < 4; ++i) dst.pair.Pointer[i] = old + i;
    for (i = 0; i < 3; ++i) dst.pair.Read[i] = old + 4 + i;
    ++stats[Cases];
    CHECK(MochaI2c5PlanRegRead(route, reg, null_out ? 0 : &dst.pair) == (expect != 0));
    CHECK(dst.pre == old + 31 && dst.post == old + 63);
    for (i = 0; i < 4; ++i) CHECK(dst.pair.Pointer[i] == (expect ? expect[i] : old + i));
    for (i = 0; i < 3; ++i) CHECK(dst.pair.Read[i] == (expect ? expect[4+i] : old + 4+i));
    ++stats[expect ? Accepted : Refused];
    stats[expect ? ComparedWords : PreservedWords] += 7;
    return 0;
}

#define TEST(route, reg, words, noout) do { int err = one(route, reg, words, noout); if (err) return err; } while (0)
#define BAD(field, value) do { bad = good; bad.field = (value); CHECK(!MochaI2c5RouteMatches(&bad)); TEST(&bad, 0x28, 0, 0); } while (0)

int Run(void)
{
    const MOCHA_I2C5_ROUTE good = {stats, 0x7000d000u, 0x100, 400000, 0x58, 7, 1, 0};
    MOCHA_I2C5_ROUTE route = good, bad;
    unsigned tag, reg, i;
    for (i = 0; i < StatEnd; ++i) stats[i] = 0;
    stats[0] = StatEnd - 1;
    for (tag = 0; tag < 16; ++tag) {
        route.PacketTag = tag;
        CHECK(MochaI2c5RouteMatches(&route) == 1);
        for (reg = 0; reg < 256; ++reg) {
            const unsigned *words = 0;
            for (i = 0; i < 3; ++i) if (reg == selectors[i]) words = reference[tag][i];
            TEST(&route, reg, words, 0);
        }
    }
    TEST(&good, 0x128, 0, 0); TEST(&good, ~0u, 0, 0);
    TEST(&good, 0x28, 0, 1); TEST(0, 0x28, 0, 0);
    CHECK(!MochaI2c5RouteMatches(0));
    BAD(Target, 0); BAD(ControllerBase, 0); BAD(ControllerBase, 0x7000d004u);
    BAD(ControllerBytes, 0); BAD(ControllerBytes, 0xff); BAD(ControllerBytes, 0x101);
    BAD(SpeedHz, 0); BAD(SpeedHz, 100000); BAD(SpeedHz, 1000000);
    BAD(Address, 0x59); BAD(Address, 0xb0); BAD(AddressBits, 0); BAD(AddressBits, 10);
    BAD(TagKnown, 0); BAD(TagKnown, 2); BAD(TagKnown, ~0u);
    BAD(PacketTag, 16); BAD(PacketTag, 17); BAD(PacketTag, 255); BAD(PacketTag, ~0u);
    return 0;
}

const unsigned *Results(void) { return stats; }
