#ifndef MOCHA_GPU_REF_H
#define MOCHA_GPU_REF_H

/* Private to one serialized board service, never a user/KMD supplied I/O table. */
enum {
    RefCoordinatedCar = 1, RefRailPinned = 2, RefParentsPinned = 4,
    RefClampHeld = 8, RefMcHeld = 16, RefEngineQuiet = 32, RefRequired = 63
};
enum { RefClockStatus = 0x280, RefClockSet = 0x284, RefClockClear = 0x288,
       RefResetStatus = 0x28c, RefGpuMask = 1u << 24 };
enum { RefNotIssued = 0, RefAppliedAndSettled = 1, RefIndeterminate = 2 };
enum { RefIdle, RefWorking, RefBorrowed, RefAcquired, RefFenced };
enum { RefOk, RefInvalid, RefBusy, RefUnavailable, RefObservationFailed,
       RefResetReleased, RefDeclined, RefQuarantined, RefExhausted };

typedef struct {
    /* A 1 pins the provider and its reported facts until Finish. Any other
     * result means no reservation was transferred; no CAR access is allowed. */
    int (*Reserve)(void *cookie, unsigned *facts);
    int (*Read)(void *cookie, unsigned offset, unsigned *word); /* 1 = valid */
    /* Single write-one alias only. Success includes ordering and settling;
     * NotIssued guarantees no write. Every other outcome may arrive later. */
    int (*Alias)(void *cookie, unsigned offset, unsigned mask);
    /* On fence, transfer the reservation to board recovery; do not just drop
     * the rail/parent/isolation holds. On clean finish, drop our reservation. */
    void (*Finish)(void *cookie, int fence);
} MOCHA_REF_OPS;

typedef struct {
    MOCHA_REF_OPS Ops;
    void *Cookie;
} MOCHA_REF_BINDING;

typedef struct {
    const MOCHA_REF_OPS *Ops; /* Configuration for the next Begin only. */
    void *Cookie;
    unsigned State, Generation;
    MOCHA_REF_BINDING Held; /* Private to the transaction, not caller configuration. */
} MOCHA_REF_OWNER;

typedef struct { const MOCHA_REF_OWNER *Owner; unsigned Generation; } MOCHA_REF_LEASE;

/* Zero-initialize the owner and output lease; configure Ops and Cookie before use.
 * One stable owner per physical partition; do not copy or reinitialize it.
 * Serialize all calls and configuration changes. Rebinding the defaults does not
 * retarget a live reservation. The original callback code and cookie target must
 * stay valid through Finish; replacing a pointer does not pin or copy its target.
 * The grant excludes other users of the GPU bit; peer bits may change. Arguments
 * are disjoint. Only the transaction implementation may modify Held or State. */
int MochaGpuRefBegin(MOCHA_REF_OWNER *owner, MOCHA_REF_LEASE *out);
int MochaGpuRefRollback(MOCHA_REF_OWNER *owner, const MOCHA_REF_LEASE *lease);

#endif
