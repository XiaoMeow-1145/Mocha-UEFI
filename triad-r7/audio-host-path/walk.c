#include "walk.h"

const char *const hp_result_names[] = {"FORMAT_PAIR_SAMPLED", "QUERY_INCOMPLETE", "UNEXPECTED_PART",
    "MULTIPLE_INCOMING", "NO_UPSTREAM_EDGE", "REPEATED_PART", "PART_LIMIT"};

enum hp_result hp_walk(const struct hp_api *a, void *ctx) {
    struct hp_part seen[HP_LIMIT];
    int after_peer = 0;
    for (unsigned i = 0; i < HP_LIMIT; ++i) {
        struct hp_part p = {0};
        if (!a->describe(ctx, i, &p) || !p.topology) return HP_UNKNOWN;
        for (unsigned j = 0; j < i; ++j)
            if (seen[j].topology == p.topology && seen[j].local == p.local) return HP_CYCLE;
        seen[i] = p;
        if ((!i && (!p.connector || !p.speaker || p.input)) ||
            (after_peer && (!p.connector || p.input))) return HP_WRONG_PART;
        if (p.connector && p.software_io) {
            if (!p.input || !p.audio) return HP_WRONG_PART;
            return a->sample(ctx, i) ? HP_SAMPLED : HP_UNKNOWN;
        }
        if (i + 1 == HP_LIMIT) return HP_LIMIT_HIT;
        after_peer = p.connector && p.input;
        if (after_peer) {
            enum hp_next e = a->peer(ctx, i);
            if (e != HP_OK) return e == HP_NO_PEER ? HP_NO_EDGE : HP_UNKNOWN;
        } else {
            unsigned count = 0;
            if (!a->incoming(ctx, i, &count)) return HP_UNKNOWN;
            if (count != 1) return count ? HP_AMBIGUOUS : HP_NO_EDGE;
        }
    }
    return HP_LIMIT_HIT;
}
