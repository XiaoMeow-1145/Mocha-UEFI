/* One allocated configuration of ONE devnode. Never use these values as pointers. */
#ifndef MOCHA_RESOURCE_H
#define MOCHA_RESOURCE_H
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned char U8;
_Static_assert(sizeof(U32)==4 && sizeof(U64)==8, "fixed-width ABI");
enum { RT_MEM=1, RT_IRQ=4, RT_MEM_LARGE=7 };
enum { REG_A=1, REG_B=2, SIM=4, DC0=8, DC1=16 };
typedef struct { U32 mem,irq,exact,overlaps,first_irq,repeated,edge,invalid,other; } BOARD_NODE;
typedef struct { U64 lo,hi; U32 flags; } ALLOCATION;
static U32 get32(const U8 *b) {
    return (U32)b[0] | ((U32)b[1]<<8) | ((U32)b[2]<<16) | ((U32)b[3]<<24);
}
static U64 get64(const U8 *b) { return get32(b) | ((U64)get32(b+4)<<32); }
static int decode(BOARD_NODE *s,U32 t,const U8 *b,U32 size,ALLOCATION *a) {
    static const U32 span[][3]={{0x57000000,0x57ffffff,REG_A},{0x58000000,0x58ffffff,REG_B},
        {0x538f0000,0x538f0fff,SIM},{0x54200000,0x5423ffff,DC0},{0x54240000,0x5427ffff,DC1}};
    if(t!=RT_MEM && t!=RT_MEM_LARGE && t!=RT_IRQ) { ++s->other; return 1; }
    /* A resource-list header has count 0; a request/range array is not an assignment. */
    if(size<(t==RT_IRQ?20u:32u) || get32(b)!=0 || get32(b+4)!=(t==RT_IRQ?12u:t==RT_MEM?36u:40u)) { ++s->invalid; return 0; }
    if(t==RT_IRQ) {
        a->lo=a->hi=get32(b+12); a->flags=get32(b+8);
        if(a->flags & 2u) s->edge=1; /* SDK fIRQD_Edge, low flag bits (not group). */
        if(s->irq==0) s->first_irq=(U32)a->lo;
        else if(s->first_irq==(U32)a->lo) s->repeated=1;
        ++s->irq; return 1;
    }
    a->lo=get64(b+8); a->hi=get64(b+16); a->flags=get32(b+24);
    if(a->hi<a->lo) { ++s->invalid; return 0; }
    ++s->mem;
    for(U32 i=0;i<sizeof(span)/sizeof(span[0]);++i) {
        if(a->lo<=span[i][1] && a->hi>=span[i][0]) s->overlaps |= span[i][2];
        if(a->lo==span[i][0] && a->hi==span[i][1]) s->exact |= span[i][2];
    }
    return 1;
}
static int board_shape(const BOARD_NODE *s) {
    return s->mem==2 && s->irq==2 && s->exact==(REG_A|REG_B) && s->overlaps==(REG_A|REG_B)
        && !s->invalid && !s->repeated && !s->edge && !s->other;
}
#endif
