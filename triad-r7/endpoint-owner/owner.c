#include "owner.h"

const char *const eo_state_names[EO_STATES] = {"unknown", "active", "disabled", "not-present", "unplugged"};
const char *const eo_owner_names[EO_OWNERS] = {"unknown", "board", "foreign"};

int eo_sized_id(eo_id out, const wchar_t *in, size_t chars) {
    /* The board and supported PnP instance IDs are printable ASCII. Do not make
       an ownership claim from damaged, unprintable or truncated evidence. */
    if (!in || chars < 2 || chars > EO_CAP || in[chars - 1]) goto bad;
    for (size_t i = 0; i + 1 < chars; ++i)
        if (in[i] < 0x20 || in[i] > 0x7e) goto bad;
    for (size_t i = 0; i < chars; ++i) out[i] = in[i];
    return 1;
bad:
    out[0] = 0;
    return 0;
}

int eo_copy_id(eo_id out, const wchar_t *in) {
    size_t n = 0;
    if (in) while (n < EO_CAP && in[n]) ++n;
    return eo_sized_id(out, in, n + 1);
}

static wchar_t fold(wchar_t c) { return c >= L'a' && c <= L'z' ? c - L'a' + L'A' : c; }
static int same_id(const wchar_t *a, const wchar_t *b) {
    if (!a || !b || !*a) return 0;
    for (size_t i = 0; i < EO_CAP; ++i) {
        if (fold(a[i]) != fold(b[i])) return 0;
        if (!a[i]) return 1;
    }
    return 0;
}

static struct eo_status resolve(const struct eo_api *api, void *ctx, const wchar_t *id,
                                enum eo_class expected, struct eo_node *node) {
    if (!id[0]) return EO_STOP("EMPTY_INSTANCE");
    struct eo_status s = api->lookup(ctx, id, node);
    if (s.step) return s;
    if (!same_id(id, node->canonical)) return EO_STOP("INSTANCE_ROUNDTRIP_MISMATCH");
    if (node->cls != expected)
        return expected == EO_MEDIA ? EO_STOP("NOT_MEDIA_ADAPTER") : EO_STOP("NOT_AUDIOENDPOINT_DEVNODE");
    return EO_OK;
}

static struct eo_status evidence(const struct eo_api *api, void *ctx, int via_parent, eo_id out) {
    eo_id id = {0};
    struct eo_node node = {0};
    struct eo_status s;
    if (via_parent) {
        s = api->endpoint_instance(ctx, id);
        if (s.step) return s;
        s = resolve(api, ctx, id, EO_AUDIOENDPOINT, &node);
        if (s.step) return s;
        /* Direct PnP parent only. A root fallback for a missing historical parent
           or a software/bus intermediary is not evidence of a foreign adapter. */
        id[0] = 0;
        s = api->parent_id(ctx, node.devinst, id);
    } else {
        s = api->topology_adapter(ctx, id);
    }
    if (s.step) return s;
    s = resolve(api, ctx, id, EO_MEDIA, &node);
    if (s.step) return s;
    return eo_copy_id(out, node.canonical) ? EO_OK : EO_STOP("BAD_CANONICAL_INSTANCE");
}

static void assign_owner(const struct eo_api *api, void *ctx, const wchar_t *board, struct eo_row *r) {
    r->topology.status = evidence(api, ctx, 0, r->topology.adapter);
    r->parent.status = evidence(api, ctx, 1, r->parent.adapter);
    int t = !r->topology.status.step, p = !r->parent.status.step;
    if (!t && !p) { r->basis = "NO_VERIFIED_ADAPTER"; return; }
    if (t && p && !same_id(r->topology.adapter, r->parent.adapter)) {
        r->basis = "CONFLICT";
        return;
    }
    r->basis = t && p ? "BOTH" : t ? "TOPOLOGY" : "PNP_PARENT";
    r->owner = same_id(t ? r->topology.adapter : r->parent.adapter, board) ? EO_BOARD : EO_FOREIGN;
}

static enum eo_state state_for(uint32_t raw) {
    switch (raw) {
    case 1: return EO_ACTIVE;
    case 2: return EO_DISABLED;
    case 4: return EO_NOTPRESENT;
    case 8: return EO_UNPLUGGED;
    default: return EO_UNKNOWN_STATE; /* including zero and mixed bit masks */
    }
}

int eo_scan(const struct eo_api *api, void *ctx, int guard_rc, const wchar_t *guard_id, struct eo_summary *sum) {
    *sum = (struct eo_summary){0};
    if (guard_rc) { sum->stop = EO_ERROR("BOARD_GUARD", "RC", guard_rc); return EO_REFUSED; }
    if (!same_id(EO_TARGET, guard_id)) { sum->stop = EO_STOP("UNEXPECTED_BOARD_INSTANCE"); return EO_REFUSED; }
    sum->stop = api->begin_render(ctx, EO_ALL, &sum->total);
    if (sum->stop.step) return EO_INCOMPLETE;
    sum->count_known = 1;
    if (sum->total > 256) { sum->stop = EO_STOP("COLLECTION_LIMIT"); return EO_INCOMPLETE; }
    for (unsigned i = 0; i < sum->total; ++i) {
        struct eo_row r = {0};
        r.index = i;
        struct eo_status item = api->item(ctx, i);
        if (item.step) {
            r.state_read = r.topology.status = r.parent.status = item;
            r.basis = "NO_ITEM";
        } else {
            r.state_read = api->state(ctx, &r.raw_state);
            if (!r.state_read.step) {
                r.state = state_for(r.raw_state);
                if (r.state == EO_UNKNOWN_STATE) r.state_read = EO_ERROR("UNRECOGNIZED_STATE", "RAW", r.raw_state);
            }
            /* State and physical association are independent; always try both paths. */
            assign_owner(api, ctx, guard_id, &r);
        }
        ++sum->states[r.state]; ++sum->owners[r.owner];
        api->row(ctx, &r);
        api->release_item(ctx);
    }
    return sum->states[EO_UNKNOWN_STATE] || sum->owners[EO_UNKNOWN_OWNER] ? EO_INCOMPLETE : EO_SNAPSHOT;
}
