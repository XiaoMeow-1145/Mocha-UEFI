/* Host-native tests of owner.c. API adapters model observations, never devices. */
#include "owner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* libc's wchar_t can be 32-bit. Use no libc wide routines: the suite also runs
   with -fshort-wchar to test the Windows 16-bit representation. */
static int idcmp(const wchar_t *a, const wchar_t *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a != *b;
}

#define EP L"SWD\\MMDEVAPI\\{0.0.0.00000000}.{9cfa8bb7-a39b-4d7f-bc50-a11b1a6b47ea}"
#define LOWER_BOARD L"acpi\\moch0002\\0"
#define USB L"USB\\VID_1234&PID_5678\\A42"
#define OLD L"ACPI\\MOCH0002\\01" /* installed phantom, not another present guard match */
#define ROOT_NODE L"HTREE\\ROOT\\0"
#define BAD_ROUNDTRIP L"ACPI\\UNRELATED\\0"
static const char *running;
static unsigned passed;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d [%s] %s\n", __FILE__, __LINE__, running, #x); exit(1); } } while (0)
#define IS(a,b) (!strcmp((a), (b)))

enum { MAX_FIX = 8 };
struct endpoint { uint32_t state; const wchar_t *top, *ep, *parent; int lost, state_error; };
struct model {
    struct endpoint ep[MAX_FIX];
    unsigned total, cur, starts, items, releases, tops, ep_ids, parents, printed;
    int enum_error;
    struct eo_row rows[MAX_FIX];
    struct eo_summary sum;
};
static struct eo_status begin(void *p, uint32_t mask, unsigned *count) {
    struct model *m = p; ++m->starts;
    CHECK(mask == 0xf);
    if (m->enum_error) return EO_ERROR("ENUM_RENDER_ALL", "HR", 0x80070490);
    *count = m->total; return EO_OK;
}
static struct eo_status item(void *p, unsigned i) {
    struct model *m = p;
    CHECK(i < MAX_FIX && i == m->items && m->releases == i);
    m->cur = i; ++m->items;
    return m->ep[i].lost ? EO_ERROR("COLLECTION_ITEM", "HR", 0x80070490) : EO_OK;
}
static struct eo_status get_state(void *p, uint32_t *s) {
    struct model *m = p; struct endpoint *e = &m->ep[m->cur];
    CHECK(!e->lost);
    if (e->state_error) return EO_ERROR("GET_STATE", "HR", 0x88890004);
    *s = e->state; return EO_OK;
}
static struct eo_status top_id(void *p, eo_id out) {
    struct model *m = p; ++m->tops;
    return eo_copy_id(out, m->ep[m->cur].top) ? EO_OK : EO_ERROR("ACTIVATE_TOPOLOGY", "HR", 0x88890004);
}
static struct eo_status endpoint_id(void *p, eo_id out) {
    struct model *m = p; ++m->ep_ids;
    return eo_copy_id(out, m->ep[m->cur].ep) ? EO_OK : EO_ERROR("INSTANCE_TYPE", "VT", 0); /* VT_EMPTY */
}
static struct eo_status lookup(void *p, const wchar_t *id, struct eo_node *n) {
    (void)p; n->devinst = 1;
    if (!idcmp(id, EP)) { n->devinst = 9; n->cls = EO_AUDIOENDPOINT; }
    else if (!idcmp(id, EO_TARGET) || !idcmp(id, LOWER_BOARD) || !idcmp(id, USB) ||
             !idcmp(id, OLD) || !idcmp(id, BAD_ROUNDTRIP)) n->cls = EO_MEDIA;
    else if (!idcmp(id, ROOT_NODE)) n->cls = EO_OTHER_CLASS;
    else return EO_ERROR("CM_LOCATE", "CR", 0x0d); /* CR_NO_SUCH_DEVNODE */
    const wchar_t *actual = !idcmp(id, LOWER_BOARD) || !idcmp(id, BAD_ROUNDTRIP) ? EO_TARGET : id;
    CHECK(eo_copy_id(n->canonical, actual)); return EO_OK;
}
static struct eo_status parent_id(void *p, uint32_t dev, eo_id out) {
    struct model *m = p; ++m->parents;
    CHECK(dev == 9);
    return eo_copy_id(out, m->ep[m->cur].parent) ? EO_OK : EO_ERROR("CM_PARENT", "CR", 0x25);
}
static void row(void *p, const struct eo_row *r) {
    struct model *m = p; CHECK(m->printed < MAX_FIX && r->index == m->printed);
    m->rows[m->printed++] = *r;
}
static void drop(void *p) { struct model *m = p; ++m->releases; }
static const struct eo_api api = { begin, item, get_state, top_id, endpoint_id, lookup, parent_id, row, drop };
static int scan(struct model *m) { return eo_scan(&api, m, 0, EO_TARGET, &m->sum); }

static struct model one(const char *name, struct endpoint e, enum eo_state state, enum eo_owner owner,
                        const char *basis) {
    running = name;
    struct model m = {.total=1}; m.ep[0] = e;
    int partial = state == EO_UNKNOWN_STATE || owner == EO_UNKNOWN_OWNER;
    CHECK(scan(&m) == (partial ? EO_INCOMPLETE : EO_SNAPSHOT));
    CHECK(m.starts == 1 && m.items == 1 && m.releases == 1 && m.printed == 1);
    CHECK(m.tops == !e.lost && m.ep_ids == !e.lost);
    CHECK(m.sum.count_known && m.sum.total == 1 && !m.sum.stop.step);
    CHECK(m.sum.states[state] == 1 && m.sum.owners[owner] == 1);
    CHECK(m.rows[0].owner == owner && m.rows[0].state == state && IS(m.rows[0].basis, basis));
    ++passed; return m;
}

static void field(int argc, char **argv) {
    running = "physical field shape, modeled unavailable links";
    CHECK(argc == 7); /* total, active, disabled, not-present, unplugged, unknown-state */
    struct model m = one(running, (struct endpoint){.state=4, .ep=EP}, EO_NOTPRESENT, EO_UNKNOWN_OWNER, "NO_VERIFIED_ADAPTER");
    const unsigned observed[] = {m.sum.total, m.sum.states[EO_ACTIVE], m.sum.states[EO_DISABLED],
                                 m.sum.states[EO_NOTPRESENT], m.sum.states[EO_UNPLUGGED], m.sum.states[EO_UNKNOWN_STATE]};
    for (unsigned i = 0; i < sizeof(observed)/sizeof(*observed); ++i) {
        char *end = NULL; unsigned long expected = strtoul(argv[i+1], &end, 10);
        CHECK(*argv[i+1] && !*end && expected == observed[i]);
    }
    CHECK(m.parents == 1 && m.sum.owners[EO_BOARD] == 0 && m.sum.owners[EO_FOREIGN] == 0);
    CHECK(IS(m.rows[0].topology.status.step, "ACTIVATE_TOPOLOGY") && m.rows[0].topology.status.code == 0x88890004);
    CHECK(IS(m.rows[0].parent.status.step, "CM_PARENT") && m.rows[0].parent.status.code == 0x25);
}

int main(int argc, char **argv) {
    field(argc, argv);
    struct model m = one("active both agree and fold case", (struct endpoint){1,LOWER_BOARD,EP,EO_TARGET,0,0},
                         EO_ACTIVE,EO_BOARD,"BOTH");
    CHECK(!idcmp(m.rows[0].topology.adapter, EO_TARGET) && !idcmp(m.rows[0].parent.adapter, EO_TARGET));
    one("disabled topology only", (struct endpoint){.state=2,.top=EO_TARGET}, EO_DISABLED,EO_BOARD,"TOPOLOGY");
    one("absent with retained direct parent", (struct endpoint){.state=4,.ep=EP,.parent=LOWER_BOARD},
        EO_NOTPRESENT,EO_BOARD,"PNP_PARENT");
    one("absent topology only", (struct endpoint){.state=4,.top=EO_TARGET}, EO_NOTPRESENT,EO_BOARD,"TOPOLOGY");
    one("unplugged foreign USB", (struct endpoint){8,USB,EP,USB,0,0}, EO_UNPLUGGED,EO_FOREIGN,"BOTH");
    one("absent retained foreign near-match", (struct endpoint){.state=4,.ep=EP,.parent=OLD}, EO_NOTPRESENT,EO_FOREIGN,"PNP_PARENT");
    one("conflicting board and foreign sources", (struct endpoint){2,EO_TARGET,EP,USB,0,0}, EO_DISABLED,EO_UNKNOWN_OWNER,"CONFLICT");
    one("two distinct foreign sources", (struct endpoint){2,OLD,EP,USB,0,0}, EO_DISABLED,EO_UNKNOWN_OWNER,"CONFLICT");
    m = one("historic parent collapsed to root", (struct endpoint){.state=4,.ep=EP,.parent=ROOT_NODE},
            EO_NOTPRESENT,EO_UNKNOWN_OWNER,"NO_VERIFIED_ADAPTER");
    CHECK(IS(m.rows[0].parent.status.step,"NOT_MEDIA_ADAPTER"));
    m = one("endpoint property is a MEDIA node, not an endpoint instance", (struct endpoint){.state=4,.ep=EO_TARGET,.parent=USB},
            EO_NOTPRESENT,EO_UNKNOWN_OWNER,"NO_VERIFIED_ADAPTER");
    CHECK(!m.parents && IS(m.rows[0].parent.status.step,"NOT_AUDIOENDPOINT_DEVNODE"));
    m = one("peer property names an endpoint, not an adapter", (struct endpoint){.state=1,.top=EP},
            EO_ACTIVE,EO_UNKNOWN_OWNER,"NO_VERIFIED_ADAPTER");
    CHECK(IS(m.rows[0].topology.status.step,"NOT_MEDIA_ADAPTER"));
    m = one("canonical reply does not match requested ID", (struct endpoint){.state=1,.top=BAD_ROUNDTRIP},
            EO_ACTIVE,EO_UNKNOWN_OWNER,"NO_VERIFIED_ADAPTER");
    CHECK(IS(m.rows[0].topology.status.step,"INSTANCE_ROUNDTRIP_MISMATCH"));
    m = one("suggestive string and unresolvable ID", (struct endpoint){.state=4,.top=L"Mocha speakers (ACPI)"},
            EO_NOTPRESENT,EO_UNKNOWN_OWNER,"NO_VERIFIED_ADAPTER");
    CHECK(IS(m.rows[0].topology.status.step,"CM_LOCATE") && IS(m.rows[0].parent.status.step,"INSTANCE_TYPE"));
    one("verified foreign even if parent store missing", (struct endpoint){.state=1,.top=USB}, EO_ACTIVE,EO_FOREIGN,"TOPOLOGY");
    m = one("unknown state never aliases active", (struct endpoint){.state=3,.top=EO_TARGET}, EO_UNKNOWN_STATE,EO_BOARD,"TOPOLOGY");
    CHECK(IS(m.rows[0].state_read.step,"UNRECOGNIZED_STATE") && m.rows[0].state_read.code == 3);
    m = one("state query invalidated", (struct endpoint){.state=1,.top=USB,.state_error=1}, EO_UNKNOWN_STATE,EO_FOREIGN,"TOPOLOGY");
    CHECK(IS(m.rows[0].state_read.step,"GET_STATE"));
    one("collection item vanished", (struct endpoint){.state=1,.top=EO_TARGET,.lost=1}, EO_UNKNOWN_STATE,EO_UNKNOWN_OWNER,"NO_ITEM");

    running = "one collection with all four states and a missing item";
    m = (struct model){.total=5, .ep={{1,EO_TARGET,0,0,0,0},{2,0,0,0,0,0},{4,0,EP,EO_TARGET,0,0},
                                       {8,USB,0,0,0,0},{.lost=1}}};
    CHECK(scan(&m)==EO_INCOMPLETE && m.printed==5 && m.releases==5 && m.tops==4 && m.ep_ids==4);
    for (unsigned i=0;i<EO_STATES;++i) CHECK(m.sum.states[i]==1);
    CHECK(m.sum.owners[EO_BOARD]==2 && m.sum.owners[EO_FOREIGN]==1 && m.sum.owners[EO_UNKNOWN_OWNER]==2); ++passed;
    running = "nonzero guard rc with stale valid board string"; m=(struct model){0};
    CHECK(eo_scan(&api,&m,14,EO_TARGET,&m.sum)==EO_REFUSED && !m.starts && !m.sum.count_known); ++passed;
    running = "guard accepted different MOCH instance";
    CHECK(eo_scan(&api,&m,0,OLD,&m.sum)==EO_REFUSED && !m.starts && !m.sum.count_known); ++passed;
    running = "success with no guard ID";
    CHECK(eo_scan(&api,&m,0,NULL,&m.sum)==EO_REFUSED && !m.starts); ++passed;
    running = "enumeration error is not zero endpoints"; m=(struct model){.enum_error=1};
    CHECK(scan(&m)==EO_INCOMPLETE && !m.sum.count_known && !m.items && m.sum.stop.step); ++passed;
    running = "genuinely empty collection"; m=(struct model){0};
    CHECK(scan(&m)==EO_SNAPSHOT && m.sum.count_known && !m.sum.total && !m.items); ++passed;
    running = "count safety limit reports missing breakdown"; m=(struct model){.total=257};
    CHECK(scan(&m)==EO_INCOMPLETE && m.sum.count_known && m.sum.total==257 && !m.items && IS(m.sum.stop.step,"COLLECTION_LIMIT")); ++passed;
    running = "length and NUL bounds"; eo_id out, long_id;
    for (size_t i=0; i<EO_CAP; ++i) long_id[i]=L'x';
    CHECK(!eo_copy_id(out,long_id) && !out[0] && !eo_copy_id(out,NULL) && !eo_copy_id(out,L""));
    long_id[EO_CAP-1]=0;
    CHECK(eo_copy_id(out,long_id) && !idcmp(out,long_id));
    CHECK(!eo_sized_id(out,L"a\0b",4) && !out[0] && !eo_sized_id(out,L"ab",2));
    CHECK(!eo_sized_id(out,L"a\n",3) && !eo_sized_id(out,L"a",EO_CAP+1)); ++passed;
    printf("PASS: %u native fixture groups; field shape 1 not-present, 0 active -> 1 unknown owner with missing links.\n", passed);
    return 0;
}
