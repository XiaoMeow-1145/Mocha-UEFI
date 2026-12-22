/* No Windows boot, HAL or board I/O. Both original images run on one A15. */
typedef unsigned int U;
typedef unsigned char B;
struct Case { U vt, size, bytes, pin; B ks[104]; };
struct Inbox { U n, envelope, wave_check, callback, item, memcmp_iat, intersection, ranges[2], tags, pad[2]; struct Case c[]; };
struct Variant { U vt, reserved, size; const B *data; };
struct Request { U major, minor, node, item, verb, instance_bytes; const U *instance; U size; const B *data; U irp; };
struct Row { U envelope, wave_hr, driver_status, size, compares; };
struct Out { U ready, completed, comparisons, stage; struct Row row[32]; };
_Static_assert(sizeof(U)==4 && sizeof(struct Case)==120 && sizeof(struct Variant)==16 &&
               sizeof(struct Request)==40 && __builtin_offsetof(struct Inbox,c)==48, "ARM32 layouts");
#define IN ((const struct Inbox *)0x40400000u)
#define OUT ((volatile struct Out *)0x40100000u)

static int lab_memcmp(const B *a, const B *b, U n) {
    OUT->comparisons++;
    for (U i=0; i<n; ++i) if (a[i]!=b[i]) return (int)a[i]-(int)b[i];
    return 0;
}

struct PathRow { U tag, pin, seed, query_status, required, result, bytes, finished; B query[64], data[104]; };
_Static_assert(sizeof(struct PathRow)==200, "ARM path report layout");
extern void builder_header(B *frame, U wave_tag);

static void exercise_paths(void) {
    volatile struct PathRow *rows=(void *)0x40102000u;
    U (*intersection)(U,const B *,const B *,U,B *,U *)=(void *)IN->intersection;
    const unsigned short *tags=(const unsigned short *)IN->tags;
    for (U i=0;i<12;i++) {
        volatile struct PathRow *r=&rows[i];
        U pin=i%2, seed=i/6?0xa5:0, tag=tags[(i/2)%3];
        _Alignas(8) B frame[0xa8], reply[104];
        B *q=frame+0x38;
        const B *mine=(const B *)IN->ranges[pin];
        U need=0xffffffff, used=0xffffffff;
        for (U j=0;j<sizeof(frame);j++) frame[j]=(B)seed;
        builder_header(frame,tag);
        for (U j=0;j<sizeof(reply);j++) reply[j]=0xa5;
        r->tag=tag; r->pin=pin; r->seed=seed;
        for (U j=0;j<64;j++) r->query[j]=q[j];
        r->query_status=intersection(pin,q,mine,0,(B *)0,&need);
        r->required=need;
        r->result=intersection(pin,q,mine,sizeof(reply),reply,&used);
        r->bytes=used;
        for (U j=0;j<sizeof(reply);j++) r->data[j]=reply[j];
        r->finished=1;
    }
}

void exercise(void) {
    U (*envelope)(const struct Variant *)=(void *)IN->envelope;
    U (*wave_check)(const B *)=(void *)IN->wave_check;
    U (*callback)(struct Request *)=(void *)IN->callback;
    /* The original DLL calls its normal CRT memcmp import for subtype GUIDs. */
    *(int (**)(const B *,const B *,U))IN->memcmp_iat=lab_memcmp;
    OUT->stage=1;
    if (IN->n>32) return;
    for (U i=0; i<IN->n; ++i) {
        const struct Case *c=&IN->c[i];
        const struct Variant v={c->vt,0,c->size,c->ks+64};
        const U instance[2]={c->pin,0};
        struct Request req={0,0,0xffffffff,IN->item,2,8,instance,c->bytes,c->ks,0};
        volatile struct Row *r=&OUT->row[i];
        OUT->stage=2;
        r->envelope=envelope(&v);
        OUT->stage=3;
        U old_count=OUT->comparisons;
        r->wave_hr=r->envelope ? wave_check(c->ks+64) : 0xfaceface;
        r->compares=OUT->comparisons-old_count;
        OUT->stage=4;
        r->driver_status=callback(&req);
        r->size=req.size;
        OUT->completed=i+1;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    OUT->stage=5;
    exercise_paths();
    __asm__ volatile("dsb sy" ::: "memory");
    OUT->ready=0x57415645;
    __asm__ volatile("dsb sy" ::: "memory");
}
