#ifndef MOCHA_SPK_GATE_H
#define MOCHA_SPK_GATE_H
enum spk_rc { SPK_OK=0, SPK_ABSENT=10, SPK_NOT_READY, SPK_STACK, SPK_NO_ENDPOINT,
              SPK_AMBIGUOUS, SPK_PLAY_FAILED, SPK_NO_WITNESS, SPK_TIMEOUT, SPK_INTERNAL, SPK_USAGE=64 };
struct spk_ops { int (*bind)(void *, int); int (*ask)(void *, int); int (*play)(void *); };
static inline int field_gate(const struct spk_ops *ops, void *ctx) {
    int r;
    if ((r=ops->bind(ctx,0))!=SPK_OK) return r;
    if ((r=ops->ask(ctx,0))!=SPK_OK) return r;
    if ((r=ops->bind(ctx,1))!=SPK_OK) return r;
    if ((r=ops->play(ctx))!=SPK_OK) return r;
    if ((r=ops->ask(ctx,1))!=SPK_OK) return r;
    return ops->bind(ctx,1);
}
#endif
