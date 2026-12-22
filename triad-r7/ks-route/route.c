#include "route.h"
#include <string.h>

static uint16_t u16(const uint8_t *p) { return (uint16_t)(p[0] | (unsigned)p[1]<<8); }
uint32_t kr_u32(const uint8_t *p) { return (uint32_t)u16(p) | (uint32_t)u16(p+2)<<16; }
static unsigned fold(unsigned c) { return c>='A' && c<='Z' ? c+('a'-'A') : c; }

/* Compare the entire returned name with a CM-enumerated interface, never a label
   or suffix. The sole spelling adjustment is the NT vs Win32 DOS-device prefix. */
static int path_equal(const uint8_t *wire, size_t n, const uint16_t *path) {
    if (n<5 || n>=KR_PATH || path[0]!='\\' || path[1]!='\\' || path[2]!='?' || path[3]!='\\') return 0;
    if (u16(wire)!='\\' || (u16(wire+2)!='?' && u16(wire+2)!='\\') ||
        u16(wire+4)!='?' || u16(wire+6)!='\\') return 0;
    for (size_t i=4;i<n;i++) if (!path[i] || fold(path[i])!=fold(u16(wire+2*i))) return 0;
    return path[n]==0;
}

size_t kr_link_chars(const uint8_t *p, size_t n) {
    if (!p || n<10 || n>KR_LIMIT || (n&1) || kr_u32(p)!=n) return 0;
    size_t room=(n-8)/2, chars=0;
    while (chars<room && u16(p+8+2*chars)) chars++;
    if (chars<5 || chars==room || chars>=KR_PATH || room-chars>3) return 0;
    for (size_t i=chars;i<room;i++) if (u16(p+8+2*i)) return 0;
    if (u16(p+8)!='\\' || (u16(p+10)!='?' && u16(p+10)!='\\') ||
        u16(p+12)!='?' || u16(p+14)!='\\') return 0; /* unsupported link spelling */
    for (size_t i=4;i<chars;i++) if (u16(p+8+2*i)<32 || u16(p+8+2*i)>126) return 0;
    return chars;
}

int kr_peer(const uint8_t *p, size_t n, uint32_t pin, const struct names *expected) {
    size_t chars=kr_link_chars(p,n);
    if (!chars || !expected || !expected->count || expected->count>KR_ALIAS) return KR_UNKNOWN;
    if (kr_u32(p+4)!=pin) return KR_DIFFERENT;
    for (unsigned i=0;i<expected->count;i++) if (path_equal(p+8,chars,expected->path[i])) return KR_MATCH;
    return KR_DIFFERENT; /* Does not match any observed alias; not an ownership inference. */
}

int kr_edges(const uint8_t *p, size_t n, const uint32_t (*want)[4], unsigned count) {
    if (!p || n<8 || n>KR_LIMIT || kr_u32(p)!=n || (n-8)%16 || kr_u32(p+4)!=(n-8)/16) return KR_UNKNOWN;
    for (unsigned i=0;i<count;i++) {
        int found=0;
        for (size_t at=8;at<n;at+=16) {
            unsigned j=0; while (j<4 && kr_u32(p+at+j*4)==want[i][j]) j++;
            if (j==4) { found=1; break; }
        }
        if (!found) return KR_DIFFERENT;
    }
    return KR_MATCH;
}

/* Validate the returned format, not just a successful DATAINTERSECTION IOCTL. */
int kr_pcm(const uint8_t *p, size_t n) {
    static const uint8_t audio[]={0x61,0x75,0x64,0x73,0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71};
    static const uint8_t pcm[]={1,0,0,0,0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71};
    static const uint8_t wave[]={0x81,0x9f,0x58,0x05,0x56,0xc3,0xce,0x11,0xbf,1,0,0xaa,0,0x55,0x59,0x5a};
    if (!p || n<64 || n>KR_LIMIT || kr_u32(p)!=n) return KR_UNKNOWN;
    /* No attributes or unparsed format extensions in the format we corroborate. */
    if (kr_u32(p+4) || kr_u32(p+12)) return KR_UNKNOWN;
    if (memcmp(p+16,audio,16) || memcmp(p+32,pcm,16) || memcmp(p+48,wave,16)) return KR_DIFFERENT;
    if (n<80) return KR_UNKNOWN;
    uint16_t tag=u16(p+64);
    if (tag==1) {
        /* PCMWAVEFORMAT, WAVEFORMATEX, or sizeof the ABI-padded KS wrapper. */
        if (n!=80 && n!=82 && n!=84 && n!=88) return KR_UNKNOWN;
        if (n>=82 && u16(p+80)!=0) return KR_UNKNOWN;
    } else if (tag==0xfffe) {
        if (n!=104 || u16(p+80)!=22) return KR_UNKNOWN;
        if (u16(p+82)!=16 || (kr_u32(p+84)!=0 && kr_u32(p+84)!=3) || memcmp(p+88,pcm,16)) return KR_DIFFERENT;
    } else return KR_DIFFERENT;
    return kr_u32(p+8)==4 && u16(p+66)==2 && kr_u32(p+68)==48000 &&
        kr_u32(p+72)==192000 && u16(p+76)==4 && u16(p+78)==16 ? KR_MATCH : KR_DIFFERENT;
}

int kr_check(enum kr_item item, struct kr_answer a, const struct names roles[2], int topo_peer) {
    static const uint8_t audio_cat[]={4,0xad,0x94,0x69,0xef,0x93,0xd0,0x11,0xa3,0xcc,0,0xa0,0xc9,0x22,0x31,0x96};
    static const uint8_t speaker_cat[]={0xe1,0x1c,0xf2,0xdf,0x0f,0xf7,0xd0,0x11,0xb9,0x17,0,0xa0,0xc9,0x22,0x31,0x96};
    static const uint32_t w[][4]={{UINT32_MAX,0,0,1},{0,0,UINT32_MAX,1}}, t[][4]={{UINT32_MAX,0,UINT32_MAX,1}};
    if (!a.ok) {
        /* Only accept item-not-found on Topology1 after a matched same-property
           positive control on this open Topology filter's pin 0. */
        return item==KR_SPEAKER_PEER && a.error==KR_ITEM_NOT_FOUND && a.bytes==0 && topo_peer==KR_MATCH ? KR_MATCH : KR_UNKNOWN;
    }
    if (a.error || !a.data || a.bytes>KR_LIMIT) return KR_UNKNOWN;
    const uint8_t *p=a.data; size_t n=a.bytes;
    switch (item) {
    case KR_WAVE_PEER: return roles ? kr_peer(p,n,0,&roles[1]) : KR_UNKNOWN;
    case KR_TOPO_PEER: return roles ? kr_peer(p,n,1,&roles[0]) : KR_UNKNOWN;
    case KR_SPEAKER_PEER: return kr_link_chars(p,n) ? KR_DIFFERENT : KR_UNKNOWN;
    case KR_HOST_CATEGORY: case KR_SPEAKER_CATEGORY:
        if (n!=16) return KR_UNKNOWN;
        return !memcmp(p,item==KR_HOST_CATEGORY ? audio_cat : speaker_cat,n) ? KR_MATCH : KR_DIFFERENT;
    case KR_HOST_FLOW: case KR_SPEAKER_FLOW: case KR_HOST_COMM: case KR_SPEAKER_COMM:
        if (n!=4) return KR_UNKNOWN;
        if (item==KR_HOST_FLOW || item==KR_SPEAKER_FLOW) {
            uint32_t v=kr_u32(p);
            if (v!=1 && v!=2) return KR_UNKNOWN; /* KS dataflow IN, OUT */
            return v==(item==KR_HOST_FLOW ? 1u : 2u) ? KR_MATCH : KR_DIFFERENT;
        }
        if (kr_u32(p)>4) return KR_UNKNOWN;
        if (item==KR_HOST_COMM) return kr_u32(p)==1 || kr_u32(p)==3 ? KR_MATCH : KR_DIFFERENT;
        return kr_u32(p)==0 ? KR_MATCH : KR_DIFFERENT;
    case KR_WAVE_EDGES: return kr_edges(p,n,w,2);
    case KR_TOPO_EDGES: return kr_edges(p,n,t,1);
    case KR_INTERSECTION: return kr_pcm(p,n);
    default: return KR_UNKNOWN;
    }
}

int kr_result(const int items[KR_COUNT]) {
    int complete=1;
    for (unsigned i=0;i<KR_COUNT;i++) {
        if (items[i]==KR_DIFFERENT) return 24;
        if (items[i]!=KR_MATCH) complete=0;
    }
    return complete ? 20 : 21;
}
