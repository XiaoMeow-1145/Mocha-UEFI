/* SPDX-License-Identifier: GPL-2.0-only */
/* Read only the boot ABI's r2 FDT. Never infer scanout from a DC register,
 * a command line, a static panel timing, an R6 address or a sample value. */
#include <libfdt.h>

#define LOW 0x80000000U
#define ARG_END 0x88000000U
#define PRAM 0xf1f00000U
#define FB_BYTES (1536U * 2048U * 4U)
#define MAX_DT (256U * 1024U)
extern const char _start[], _image_end[];

/* Freestanding libfdt uses only byte operations; no speculative overread at
 * the end of a validated range and no libc or compiler runtime. */
size_t strlen(const char *s) { size_t n = 0; while (s[n]) ++n; return n; }
size_t strnlen(const char *s, size_t n) { size_t i = 0; while (i < n && s[i]) ++i; return i; }
void *memchr(const void *buf, int c, size_t n) {
    const unsigned char *s = buf;
    for (size_t i=0; i<n; ++i) if (s[i] == (unsigned char)c) return (void *)(s+i);
    return 0;
}
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *p=a, *q=b;
    while (n--) { if (*p != *q) return *p - *q; ++p; ++q; } return 0;
}
char *strrchr(const char *s, int c) {
    const char *last=0; do { if (*s==(char)c) last=s; } while (*s++);
    return (char *)last;
}
static int exact(const void *v, int n, const char *s) {
    return v && n == (int)strlen(s)+1 && !memcmp(v,s,n);
}
static int named(const char *s, int n, const char *want) {
    return s && n==(int)strlen(want) && !memcmp(s,want,n);
}
/* Only one occurrence of each property used for a decision. */
static const void *prop(const void *f, int node, const char *key, int *out) {
    int off, n, seen=0; const char *k; const void *v, *result=0; *out=-1;
    fdt_for_each_property_offset(off, f, node) {
        v=fdt_getprop_by_offset(f,off,&k,&n);
        if (!v) { *out=-2; return 0; }
        if (!named(k,strlen(k),key)) continue;
        if (seen++) { *out=-2; return 0; }
        result=v; *out=n;
    }
    return result;
}
static unsigned cell32(const fdt32_t *v) { return fdt32_to_cpu(*v); }
static int cell(const void *f, int node, const char *key, unsigned want) {
    int n; const fdt32_t *v=prop(f,node,key,&n);
    return v && n==4 && cell32(v)==want;
}
static int valid_tree(const void *f) {
    int off=0, next=0, depth=0, roots=0, count=0;
    unsigned has_child=0, size=fdt_size_dt_struct(f);
    do {
        /* Old libfdt advances a signed int by the raw property length. Bound
         * it first; also require the grammar root name / and props before children. */
        if ((unsigned)off>size || size-(unsigned)off<4) return 0;
        const fdt32_t *p=(const fdt32_t *)((const char *)f+fdt_off_dt_struct(f)+off);
        if (cell32(p)==FDT_PROP && (size-(unsigned)off<12 || cell32(p+1)>size-(unsigned)off-12)) return 0;
        if (!off && (cell32(p)!=FDT_BEGIN_NODE || size<8 || ((const char *)p)[4])) return 0;
        unsigned tag=fdt_next_tag(f,off,&next);
        if (next<=off || ++count>24000) return 0;
        if (tag==FDT_BEGIN_NODE) {
            if (!depth && ++roots!=1) return 0;
            if (depth) has_child |= 1U<<(depth-1);
            if (++depth>32) return 0;
            has_child &= ~(1U<<(depth-1));
        }
        else if (tag==FDT_END_NODE) { if (--depth<0) return 0; }
        else if (tag==FDT_PROP) {
            int n; const char *name;
            if (!depth || (has_child & (1U<<(depth-1))) || !fdt_getprop_by_offset(f,off,&name,&n) || !name) return 0;
        } else if (tag==FDT_END) return roots==1 && !depth && (unsigned)next==fdt_size_dt_struct(f);
        else if (tag!=FDT_NOP) return 0;
        off=next;
    } while ((unsigned)off < fdt_size_dt_struct(f));
    return 0;
}
/* Reject ambiguous nodes, including name@unit variants of a required name. */
static int child(const void *f, int parent, const char *name, int unit) {
    int it, result=-1, len=strlen(name);
    fdt_for_each_subnode(it,f,parent) {
        int n; const char *s=fdt_get_name(f,it,&n);
        if (!s || n<len || memcmp(s,name,len) || (n!=len && s[len]!='@')) continue;
        if (result>=0 || (!unit && n!=len)) return -2;
        result=it;
    }
    return result;
}
static int okay(const void *f, int node) {
    int n; const char *s=prop(f,node,"status",&n);
    return n==-1 || exact(s,n,"okay");
}
static int regular_ram(const void *f) {
    int n, node=child(f,0,"memory",1);
    if (node<0 || !okay(f,node)) return 0;
    const char *type=prop(f,node,"device_type",&n);
    if (!exact(type,n,"memory")) return 0;
    const fdt32_t *reg=prop(f,node,"reg",&n);
    return reg && n==8 && cell32(reg)==LOW && cell32(reg+1)==0x80000000U;
}
static int reserved(const void *f, unsigned base) {
    /* Explicit, exact owner reservation, no intersecting reserve-map entries.
     * This conservative v1 does not support other reservation schemes. */
    if (child(f,0,"reserved-memory",1)!=-1) return 0;
    unsigned start=fdt_off_mem_rsvmap(f), end=fdt_off_dt_struct(f); int matched=0;
    if (start<40 || (start&7) || end<start) return 0;
    for (unsigned i=0; i<(end-start)/16 && i<128; ++i) {
        uint64_t a,z;
        if (fdt_get_mem_rsv(f,i,&a,&z)) return 0;
        if (!a && !z) return matched==1;
        if (!z || a+z<a) return 0;
        if (a==(uint64_t)base && z==FB_BYTES) ++matched;
        else if (a<(uint64_t)base+FB_BYTES && base<a+z) return 0;
    }
    return 0;
}
unsigned framebuffer_from_handoff(unsigned ptr) {
    const void *f=(const void *)ptr;
    if ((ptr&7) || ptr<LOW || ptr>ARG_END-40 ||
        (ptr<(unsigned)_image_end && ptr+40>(unsigned)_start)) return 0;
    if (fdt_magic(f)!=FDT_MAGIC || fdt_version(f)!=17 || fdt_last_comp_version(f)!=16) return 0;
    unsigned total=fdt_totalsize(f);
    if (total<40 || total>MAX_DT || total>ARG_END-ptr ||
        (ptr<(unsigned)_image_end && ptr+total>(unsigned)_start) || fdt_check_header(f)) return 0;
    unsigned st=fdt_off_dt_struct(f), str=fdt_off_dt_strings(f);
    if ((st&3) || str<st+fdt_size_dt_struct(f) || !valid_tree(f)) return 0;
    int n;
    const char *v=prop(f,0,"compatible",&n);
    if (!v || n<1 || v[n-1] || !fdt_stringlist_contains(v,n,"nvidia,tegra124") ||
        !(fdt_stringlist_contains(v,n,"xiaomi,mocha") || fdt_stringlist_contains(v,n,"nvidia,mocha")) ||
        !cell(f,0,"#address-cells",1) || !cell(f,0,"#size-cells",1) || !regular_ram(f)) return 0;
    int chosen=child(f,0,"chosen",0);
    if (chosen<0 || !okay(f,0) || !okay(f,chosen) || !cell(f,chosen,"#address-cells",1) || !cell(f,chosen,"#size-cells",1)) return 0;
    prop(f,chosen,"ranges",&n); if (n!=0) return 0; /* empty ranges = identity */
    prop(f,chosen,"linux,initrd-start",&n); if (n!=-1) return 0;
    prop(f,chosen,"linux,initrd-end",&n); if (n!=-1) return 0;
    int fb=child(f,chosen,"framebuffer",1);
    if (fb<0) return 0;
    v=prop(f,fb,"compatible",&n); if (!exact(v,n,"simple-framebuffer")) return 0;
    v=prop(f,fb,"status",&n); if (!exact(v,n,"okay")) return 0;
    prop(f,fb,"memory-region",&n); if (n!=-1) return 0;
    v=prop(f,fb,"format",&n); if (!exact(v,n,"x8r8g8b8")) return 0;
    if (!cell(f,fb,"width",1536) || !cell(f,fb,"height",2048) || !cell(f,fb,"stride",6144)) return 0;
    const fdt32_t *reg=prop(f,fb,"reg",&n);
    if (!reg || n!=8 || cell32(reg+1)!=FB_BYTES) return 0;
    unsigned base=cell32(reg);
    if ((base&4095) || base<ARG_END || base>PRAM-FB_BYTES || !reserved(f,base)) return 0;
    return base;
}
