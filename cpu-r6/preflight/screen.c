/* SPDX-License-Identifier: GPL-2.0-only */
/* Portrait scanout is already running; pixels go solely to handed-off SDRAM. */
#include <stdint.h>

enum { W=1536, H=2048, LEFT=112 };
enum { BG=0x101517, FG=0xf7f6ee, LABEL=0xafd8c8, RULE=0x42655c };
extern const uint8_t r6_ascii[]; /* 0x20..0x7e from R6's 16x32 Terminus */
static void rect(volatile uint32_t *fb, unsigned x, unsigned y, unsigned w, unsigned h, uint32_t rgb) {
    for (unsigned j=0; j<h; ++j) {
        volatile uint32_t *row=fb+(y+j)*W+x;
        for (unsigned i=0; i<w; ++i) row[i]=rgb;
    }
}
static void text(volatile uint32_t *fb, unsigned x, unsigned y, unsigned scale, uint32_t rgb, const char *s) {
    for (; *s && scale && x+16*scale<=W && y+32*scale<=H; ++s,x+=16*scale) {
        unsigned c=(unsigned char)*s;
        if (c<32 || c>126) continue;
        const uint8_t *glyph=r6_ascii+(c-32)*64;
        for (unsigned r=0; r<32; ++r) {
            unsigned bits=(glyph[2*r]<<8)|glyph[2*r+1];
            for (unsigned b=0; b<16; ++b)
                if (bits & (0x8000U>>b)) rect(fb,x+b*scale,y+r*scale,scale,scale,rgb);
        }
    }
}
static void hex(char *s, unsigned value, unsigned digits) {
    s[0]='0'; s[1]='x';
    for (unsigned i=0; i<digits; ++i) {
        unsigned v=(value>>(4*(digits-1-i)))&15;
        s[2+i]=v<10 ? '0'+v : 'A'+v-10;
    }
    s[2+digits]=0;
}
void draw_screen(volatile uint32_t *fb, unsigned midr, unsigned mpidr, unsigned mode) {
    char value[12];
    rect(fb,0,0,W,H,BG);
    rect(fb,LEFT,136,96,12,LABEL);
    text(fb,LEFT,204,3,FG,"MOCHA CPU PREFLIGHT");
    text(fb,LEFT,336,2,LABEL,"CURRENT CORE ONLY");
    rect(fb,LEFT,484,W-2*LEFT,4,RULE);
    text(fb,LEFT,576,2,LABEL,"MIDR");
    hex(value,midr,8); text(fb,LEFT,684,4,FG,value);
    rect(fb,LEFT,900,W-2*LEFT,4,RULE);
    text(fb,LEFT,984,2,LABEL,"MPIDR");
    hex(value,mpidr,8); text(fb,LEFT,1092,4,FG,value);
    rect(fb,LEFT,1308,W-2*LEFT,4,RULE);
    text(fb,LEFT,1392,2,LABEL,"CPSR MODE");
    hex(value,mode,2); text(fb,LEFT,1500,4,FG,value);
    text(fb,LEFT+6*64,1500,4,FG,mode==0x13 ? "SVC" : "SYS");
    rect(fb,LEFT,1764,W-2*LEFT,4,RULE);
}
