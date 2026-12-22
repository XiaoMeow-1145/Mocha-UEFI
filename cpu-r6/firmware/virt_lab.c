/* Freestanding QEMU virt ONLY. MMU and caches off, no devices or disks attached.
 * The BSP acts as a narrow OS-contract test; this is not a Windows boot. */
typedef unsigned int u32;
typedef unsigned char u8;
#define VIRT_GICD 0x08000000u
#define VIRT_GICC 0x08010000u
#define UART 0x09000000u
#define SGI 7u
#define MMIO(addr) (*(volatile u32 *)(addr))
#define PARK 0x4b524150u
#define OSOK 0x4b4f534fu
#define A5 0xa5a5a5a5u
#define N 4
extern const u8 parking_v1[], parking_v1_end[];
extern void virt_os_entry(void), virt_off(void) __attribute__((noreturn));
extern int virt_cpu_on(u32);
u8 lab_stacks[N][4096] __attribute__((aligned(4096)));
static volatile u32 pages[N][1024] __attribute__((aligned(4096)));
struct ap_trace {u32 magic, mpidr, midr, cpsr, sctlr, gicc, reason, waits, iar, irqs;};
struct state {struct ap_trace pt; u32 id, mask, entry, midr, cpsr, sctlr, mpidr, gicc, ack_lo, ack_hi, kept_id;};
static volatile struct state obs[N];
static inline void dsb(void) { __asm__ volatile("dsb sy" ::: "memory"); }
static inline void isb(void) { __asm__ volatile("isb" ::: "memory"); }
static void putc(char c) { while(MMIO(UART+0x18)&32u){} MMIO(UART)=c; }
static void puts(const char *s) { while(*s) putc(*s++); }
static void spacehex(u32 v) {puts(" ");for(int n=28;n>=0;n-=4) putc("0123456789abcdef"[(v>>n)&15u]);}
#define CHECK(x) do {if(!(x)){puts("FAIL line");spacehex(__LINE__);putc('\n');dsb();virt_off();}}while(0)
static void wait_eq(volatile u32 *p,u32 v) {while(*p!=v){} dsb();}
static void set(volatile u32 *p,u32 v) {*p=v; dsb();}
static u32 self_mask(void) {return MMIO(VIRT_GICD+0x800)&255u;} /* banked ITARGETSR0 */
static u32 self_id(u32 mask) {u32 i=0; for(;i<8 && (1u<<i)!=mask;i++){} return i;}
static void sgi(u32 target) {dsb(); MMIO(VIRT_GICD+0xf00)=(target<<16)|SGI; dsb();}
static void gicc_enable(void) {MMIO(VIRT_GICC+4)=0xff; MMIO(VIRT_GICC)=1; dsb(); isb();}
void lab_ap(u32 aff0) {
    volatile struct state *s=&obs[aff0];
    gicc_enable(); s->mask=self_mask(); s->id=self_id(s->mask); dsb();
    u32 zero=0; __asm__ volatile("mcr p15, 0, %0, c7, c5, 0" :: "r"(zero) : "memory");
    dsb(); isb();
    typedef void (*entry_t)(volatile u32 *,u32,u32,volatile struct ap_trace *);
    entry_t fn=(entry_t)&pages[aff0][512];
    fn(pages[aff0],s->id,VIRT_GICC,&s->pt);
    __builtin_unreachable();
}
void lab_os(u32 cpsr,u32 sctlr,u32 mpidr,u32 midr) {
    u32 i=mpidr&3u; volatile struct state *s=&obs[i];
    s->cpsr=cpsr; s->sctlr=sctlr; s->mpidr=mpidr; s->midr=midr;
    s->gicc=MMIO(VIRT_GICC); s->ack_lo=pages[i][2]; s->ack_hi=pages[i][3]; s->kept_id=pages[i][0];
    dsb(); s->entry=OSOK; dsb();
    for(;;) __asm__ volatile("wfi");
}
/* Only the fixture paints memory. Firmware cold-init touches slots 0, 8, 12 only. */
static void cold(void) {
    u32 len=(u32)parking_v1_end-(u32)parking_v1;
    CHECK(len>0 && len<=2048);
    for(u32 i=0;i<N;i++) {
        for(u32 w=0;w<1024;w++) pages[i][w]=A5;
        set(&pages[i][0],~0u); set(&pages[i][2],0); set(&pages[i][3],0);
        volatile u8 *fw=(volatile u8*)&pages[i][512];
        for(u32 b=0;b<len;b++) fw[b]=parking_v1[b];
    }
    dsb();
}
/* Host independently checks UART rows; all positive and negative assertions here run on CPU0. */
void lab_bsp(void) {
    puts("VIRT-A15-PARK-V1\n");
    u32 all=self_mask(); CHECK(all && !(all&(all-1)));
    CHECK(((MMIO(VIRT_GICD+4)>>5)&7u)==N-1); /* GICD_TYPER.CPUNumber */
    cold(); MMIO(VIRT_GICD)=1; dsb(); gicc_enable();
    for(u32 i=1;i<N;i++) {
        CHECK(virt_cpu_on(i)==0); wait_eq(&obs[i].pt.magic,PARK); wait_eq(&obs[i].pt.waits,1);
        volatile struct state *s=&obs[i];
        CHECK(s->mask && !(s->mask&(s->mask-1)) && !(all & s->mask)); all|=s->mask;
        CHECK(s->id<8 && (s->pt.mpidr&0xffffffu)==i && ((s->pt.midr>>4)&0xfffu)==0xc0fu);
        CHECK(s->pt.reason==1 && pages[i][0]==~0u && !pages[i][2] && !pages[i][3]);
    }
    puts("ALL-PARKED; BEGIN MOCK POST-EBS\n");
    for(u32 i=1;i<N;i++) {
        volatile struct state *s=&obs[i]; volatile u32 *page=pages[i]; u32 target=(u32)&virt_os_entry;
        /* Correct address, wrong GICC ID; contents must not be acknowledged. */
        set(&page[2],target); set(&page[0],s->id^1u); sgi(s->mask);
        wait_eq(&s->pt.waits,2); CHECK(s->pt.irqs==1 && s->pt.reason==1 && s->pt.iar==SGI && !s->entry && page[2]==target);
        /* Invalidate first, then publish address and ID last (spec section 3.5). */
        set(&page[0],~0u); set(&page[2],0); set(&page[0],s->id); sgi(s->mask);
        wait_eq(&s->pt.waits,3); CHECK(s->pt.irqs==2 && s->pt.reason==2 && !s->entry);
        set(&page[0],~0u); set(&page[2],target); set(&page[3],1); set(&page[0],s->id); sgi(s->mask);
        wait_eq(&s->pt.waits,4); CHECK(s->pt.irqs==3 && s->pt.reason==3 && !s->entry && page[2]==target && page[3]==1);
        /* Prove an unrelated CPU never consumed the three targeted SGIs. */
        for(u32 j=i+1;j<N;j++) CHECK(!obs[j].pt.irqs && !obs[j].entry && obs[j].pt.waits==1);
        set(&page[0],~0u); set(&page[3],0); set(&page[2],target); set(&page[0],s->id); sgi(s->mask);
        wait_eq(&s->entry,OSOK);
        CHECK(s->mpidr==s->pt.mpidr && s->midr==s->pt.midr && (s->gicc&1) && (s->pt.gicc&1));
        CHECK(!((s->sctlr|s->pt.sctlr)&0x1005u) && !(s->sctlr^s->pt.sctlr));
        CHECK((s->cpsr&0x3ffu)==0x1d3u && (s->pt.cpsr&0x3ffu)==0x1d3u);
        CHECK(!s->ack_lo && !s->ack_hi && s->kept_id==s->id && s->pt.irqs==4 && s->pt.iar==SGI);
        puts("ROW");spacehex(i);spacehex(s->id);spacehex(s->mask);spacehex(s->mpidr);spacehex(s->midr);
        spacehex(s->cpsr);spacehex(s->sctlr);spacehex(s->gicc);spacehex(s->pt.waits);spacehex(s->pt.irqs);
        spacehex(s->pt.iar);spacehex(s->ack_lo);spacehex(s->ack_hi);spacehex(s->kept_id);spacehex(s->entry);
        spacehex((u32)page);spacehex((u32)&page[512]);spacehex(target);putc('\n');
    }
    u32 len=(u32)parking_v1_end-(u32)parking_v1;
    for(u32 i=0;i<N;i++) {
        for(u32 j=1;j<512;j++) if(j!=2 && j!=3) CHECK(pages[i][j]==A5);
        volatile u8 *fw=(volatile u8*)&pages[i][512];
        for(u32 j=0;j<2048;j++) CHECK(fw[j]==(j<len?parking_v1[j]:0xa5));
    }
    CHECK(pages[0][0]==~0u && !pages[0][2] && !pages[0][3]);
    puts("PASS 3 APs; OS/fw guards; BSP mailbox unchanged\n");dsb();virt_off();
}
