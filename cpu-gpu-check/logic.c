#include "inspect.h"
static uint32_t u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}
int madt_parse(const uint8_t *p, unsigned len, struct madt *t) {
    uint8_t sum=0;
    if (!t || !p || len<44 || len>1048576 || u32(p)!=0x43495041u || u32(p+4)!=len) return 0;
    t->count=t->enabled=0;
    for (unsigned i=0;i<len;i++) sum=(uint8_t)(sum+p[i]);
    if (sum) return 0;
    for (unsigned off=44;off<len;) {
        if (len-off<2 || p[off+1]<2 || p[off+1]>len-off) return 0;
        unsigned n=p[off+1];
        if (p[off]==11) {
            if (n<76 || t->count==32) return 0; /* ARM GICC through MPIDR. */
            struct gicc *c=&t->cpu[t->count];
            c->uid=u32(p+off+8); c->flags=u32(p+off+12); c->parking=u32(p+off+16);
            c->addr_lo=u32(p+off+24); c->addr_hi=u32(p+off+28);
            for (unsigned k=0;k<t->count;k++) if (t->cpu[k].uid==c->uid) return 0;
            t->count++; if(c->flags&1) t->enabled++;
        }
        off+=n;
    }
    return 1;
}
/* DXGI REMOTE=1, SOFTWARE=2. Vendor alone is not proof of GK20A. */
int local_nvidia(uint32_t vendor,uint32_t flags) { return vendor==0x10de && !(flags&3); }
int pixels_match(const uint8_t *p,uint32_t pitch) {
    if (!p || pitch<16 || pitch>1048576) return 0;
    for(unsigned y=0;y<4;y++) for(unsigned x=0;x<4;x++) {
        const uint8_t *s=p+y*pitch+x*4; int red=x<2 && y<2;
        if(s[0]!=(red?255:0) || s[1] || s[2]!=(red?0:255) || s[3]!=255) return 0;
    }
    return 1;
}
