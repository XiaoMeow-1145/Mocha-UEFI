#include "route.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Entirely synthetic properties. None of these paths or replies came from Windows. */
struct fixture { uint8_t buf[KR_COUNT][256]; struct kr_answer a[KR_COUNT]; struct names roles[2]; };
static unsigned cases;
static void expect(const char *label,int got,int want) {
    if (got!=want) { fprintf(stderr,"FAIL %s: got %d expected %d\n",label,got,want); exit(1); }
    cases++;
}
static void u16(uint8_t *p,unsigned v) { p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); }
static void u32(uint8_t *p,uint32_t v) { u16(p,v); u16(p+2,v>>16); }
static void alias(struct names *s,const char *text) {
    size_t i=0; for (;text[i];i++) s->path[s->count][i]=(uint8_t)text[i];
    s->path[s->count++][i]=0;
}
#define WAVE "ACPI#MOCH0002#0#{00000000-0000-0000-0000-000000000001}\\Wave"
#define TOPO "ACPI#MOCH0002#0#{00000000-0000-0000-0000-000000000002}\\Topology"
#define NT "\\??\\"
#define DOS "\\\\?\\"
static void link_reply(struct fixture *f,enum kr_item i,const char *text,uint32_t pin) {
    size_t chars=strlen(text), n=8+2*(chars+1);
    if (n>sizeof(f->buf[i])) abort();
    uint8_t *p=f->buf[i]; u32(p,(uint32_t)n); u32(p+4,pin);
    for (size_t j=0;j<=chars;j++) u16(p+8+2*j,(uint8_t)text[j]);
    f->a[i]=(struct kr_answer){p,n,0,1};
}
static void edges(struct fixture *f,enum kr_item i,const uint32_t (*rows)[4],unsigned count) {
    uint8_t *p=f->buf[i]; size_t n=8+16*count;
    u32(p,(uint32_t)n); u32(p+4,count);
    for (unsigned j=0;j<count;j++) for (unsigned k=0;k<4;k++) u32(p+8+16*j+4*k,rows[j][k]);
    f->a[i].bytes=n;
}
static void valid(struct fixture *f) {
    static const uint8_t audio_cat[]={0x04,0xad,0x94,0x69,0xef,0x93,0xd0,0x11,0xa3,0xcc,0x00,0xa0,0xc9,0x22,0x31,0x96};
    static const uint8_t spk_cat[]={0xe1,0x1c,0xf2,0xdf,0x0f,0xf7,0xd0,0x11,0xb9,0x17,0x00,0xa0,0xc9,0x22,0x31,0x96};
    static const uint8_t audio[]={0x61,0x75,0x64,0x73,0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71};
    static const uint8_t pcm[]={1,0,0,0,0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71};
    static const uint8_t spec[]={0x81,0x9f,0x58,0x05,0x56,0xc3,0xce,0x11,0xbf,1,0,0xaa,0,0x55,0x59,0x5a};
    static const uint32_t w[][4]={{0,0,UINT32_MAX,1},{UINT32_MAX,0,0,1}}, t[][4]={{UINT32_MAX,0,UINT32_MAX,1}};
    memset(f,0,sizeof(*f));
    for (unsigned i=0;i<KR_COUNT;i++) f->a[i]=(struct kr_answer){f->buf[i],4,0,1};
    alias(&f->roles[0],DOS "ACPI#alternate-render\\Wave"); alias(&f->roles[0],DOS WAVE);
    alias(&f->roles[1],DOS TOPO);
    link_reply(f,KR_WAVE_PEER,NT TOPO,0); link_reply(f,KR_TOPO_PEER,DOS WAVE,1);
    f->a[KR_SPEAKER_PEER]=(struct kr_answer){NULL,0,1168,0};
    memcpy(f->buf[KR_HOST_CATEGORY],audio_cat,16); f->a[KR_HOST_CATEGORY].bytes=16;
    memcpy(f->buf[KR_SPEAKER_CATEGORY],spk_cat,16); f->a[KR_SPEAKER_CATEGORY].bytes=16;
    u32(f->buf[KR_HOST_FLOW],1); u32(f->buf[KR_HOST_COMM],1); u32(f->buf[KR_SPEAKER_FLOW],2);
    u32(f->buf[KR_SPEAKER_COMM],0); edges(f,KR_WAVE_EDGES,w,2); edges(f,KR_TOPO_EDGES,t,1);
    uint8_t *p=f->buf[KR_INTERSECTION]; f->a[KR_INTERSECTION].bytes=104;
    u32(p,104); u32(p+8,4); memcpy(p+16,audio,16); memcpy(p+32,pcm,16); memcpy(p+48,spec,16);
    u16(p+64,0xfffe); u16(p+66,2); u32(p+68,48000); u32(p+72,192000); u16(p+76,4); u16(p+78,16);
    u16(p+80,22); u16(p+82,16); u32(p+84,3); memcpy(p+88,pcm,16);
}
static int run(const struct fixture *f) {
    int items[KR_COUNT];
    for (unsigned i=0;i<KR_COUNT;i++) items[i]=KR_UNKNOWN;
    for (enum kr_item i=0;i<KR_COUNT;i++) items[i]=kr_check(i,f->a[i],f->roles,items[KR_TOPO_PEER]);
    return kr_result(items);
}
static void routes(void) {
    struct fixture f;
    valid(&f); expect("complete reciprocal route",run(&f),20);
    f.buf[KR_WAVE_PEER][16]='a'; u32(f.buf[KR_HOST_COMM],3); expect("full alias, ASCII case fold and BOTH host",run(&f),20);
    link_reply(&f,KR_WAVE_PEER,NT "FOREIGN#same-label\\Topology",0); expect("foreign peer with same suffix",run(&f),24);
    valid(&f); u32(f.buf[KR_WAVE_PEER]+4,1); expect("wrong forward pin",run(&f),24);
    valid(&f); u32(f.buf[KR_TOPO_PEER]+4,0); expect("wrong return pin",run(&f),24);
    valid(&f); link_reply(&f,KR_TOPO_PEER,NT TOPO,1); expect("return path is not Wave",run(&f),24);
    valid(&f); f.a[KR_WAVE_PEER].bytes-=2; expect("truncated link",run(&f),21);
    valid(&f); u16(f.buf[KR_TOPO_PEER]+f.a[KR_TOPO_PEER].bytes-2,'!'); expect("unterminated link",run(&f),21);
    valid(&f); f.buf[KR_TOPO_PEER][16]=1; expect("unsupported link spelling",run(&f),21);
    valid(&f); f.roles[1].count=0; expect("no observed Topology alias",run(&f),21);
    valid(&f); f.a[KR_TOPO_PEER]=(struct kr_answer){NULL,0,50,0};
    expect("item-not-found needs a successful same-filter control",kr_check(KR_SPEAKER_PEER,f.a[KR_SPEAKER_PEER],f.roles,KR_UNKNOWN),KR_UNKNOWN);
    expect("unsupported reciprocal property",run(&f),21);
    f.a[KR_WAVE_PEER]=(struct kr_answer){NULL,0,1168,0}; expect("missing inner link does not confirm outer absence",run(&f),21);
    static const unsigned errors[]={0,1,2,5,50,87,122,234,1170};
    for (unsigned i=0;i<sizeof(errors)/sizeof(*errors);i++) {
        valid(&f); f.a[KR_SPEAKER_PEER].error=errors[i]; expect("outer: unsupported, unavailable or ambiguous",run(&f),21);
    }
    valid(&f); f.a[KR_SPEAKER_PEER].bytes=8; expect("outer item-not-found with contradictory byte count",run(&f),21);
    valid(&f); link_reply(&f,KR_SPEAKER_PEER,NT "External#other",0); expect("affirmative external speaker link",run(&f),24);
    valid(&f); f.a[KR_SPEAKER_PEER]=(struct kr_answer){f.buf[KR_SPEAKER_PEER],0,0,1}; expect("empty success is not absence",run(&f),21);
    valid(&f); f.a[KR_HOST_FLOW].bytes=3; expect("short flow",run(&f),21);
    valid(&f); u32(f.buf[KR_HOST_FLOW],99); expect("unknown enum",run(&f),21);
    valid(&f); u32(f.buf[KR_SPEAKER_FLOW],1); expect("speaker not output",run(&f),24);
    valid(&f); f.buf[KR_SPEAKER_CATEGORY][0]^=1; expect("speaker category mismatch",run(&f),24);
    valid(&f); f.a[KR_SPEAKER_CATEGORY].bytes=15; expect("truncated GUID",run(&f),21);
    valid(&f); f.a[KR_INTERSECTION]=(struct kr_answer){f.buf[KR_INTERSECTION],104,5,0}; expect("ignore output bytes on failed GET",run(&f),21);
    for (unsigned i=0;i<2;i++) {
        valid(&f); u32(f.buf[KR_WAVE_EDGES]+8+16*i+4,7); expect("both Wave segments are necessary",run(&f),24);
    }
    valid(&f); u32(f.buf[KR_TOPO_EDGES]+20,0); expect("Topology edge is necessary",run(&f),24);
    valid(&f); f.a[KR_WAVE_EDGES].bytes--; expect("truncated KS list",run(&f),21);
    valid(&f); u32(f.buf[KR_TOPO_EDGES]+4,8); expect("contradictory edge count",run(&f),21);
    valid(&f); f.a[KR_WAVE_EDGES].bytes=KR_LIMIT+1; expect("hostile reported length",run(&f),21);
    valid(&f); f.a[KR_INTERSECTION].bytes=0; u32(f.buf[KR_SPEAKER_COMM],1); expect("affirmative difference with other incomplete evidence",run(&f),24);
}
static void formats(void) {
    struct fixture f; valid(&f); uint8_t *p=f.buf[KR_INTERSECTION];
    for (size_t i=0;i<104;i++) {
        u32(p,(uint32_t)i); expect("every short extensible response",kr_pcm(p,i),KR_UNKNOWN);
    }
    static const unsigned different[]={8,16,32,48,66,68,72,76,78,82,84,88};
    for (unsigned i=0;i<sizeof(different)/sizeof(*different);i++) {
        valid(&f); p[different[i]]^=4; /* includes fixed-frame SampleSize 4 -> variable size 0 */
        expect("different GUID, frame size, channel count, PCM timing or subtype",run(&f),24);
    }
    valid(&f); u32(p+8,8); expect("fixed frame cannot be eight bytes",run(&f),24);
    valid(&f); u16(p+80,20); expect("cbSize contradicts extensible layout",run(&f),21);
    valid(&f); u32(p+4,2); expect("unparsed format attributes",run(&f),21);
    valid(&f); u32(p+12,1); expect("reserved header not zero",run(&f),21);
    valid(&f); f.a[KR_INTERSECTION].bytes=105; u32(p,105); expect("unparsed extensible trail",run(&f),21);
    valid(&f); u16(p+64,1); u32(p,80); expect("valid legacy PCM",kr_pcm(p,80),KR_MATCH);
    u32(p,82); u16(p+80,0); expect("valid WAVEFORMATEX PCM",kr_pcm(p,82),KR_MATCH);
    u16(p+80,22); expect("truncated legacy extra bytes",kr_pcm(p,82),KR_UNKNOWN);
    u16(p+80,0); u32(p,256); expect("unexpected PCM suffix",kr_pcm(p,256),KR_UNKNOWN);
}
static void logs(void) {
    static char fill[KR_LOG_CAP+3];
    memset(fill,'x',sizeof(fill)); fill[KR_LOG_CAP-3]=0;
    kr_log_reset(); note("%s",fill);
    expect("last complete record fits",(int)strlen(kr_log()),KR_LOG_CAP-1); expect("last byte is NUL",kr_log_clipped(),0);
    note("%s","next"); expect("guard before room subtraction",kr_log_clipped(),1);
    expect("full log preserved",(int)strlen(kr_log()),KR_LOG_CAP-1);
    kr_log_reset(); fill[KR_LOG_CAP-4]=0; note("%s",fill); note(""); expect("used equals cap minus two",kr_log_clipped(),1);
    kr_log_reset(); memset(fill,'x',sizeof(fill)-1); fill[sizeof(fill)-1]=0; note("prefix"); note("%s",fill);
    expect("incomplete line discarded",!strcmp(kr_log(),"prefix\r\n"),1); expect("truncation explicit",kr_log_clipped(),1);
}
int main(void) {
    routes(); formats(); logs();
    printf("PASS: %u host fixture assertions; synthetic replies and bounded logger, no Windows execution.\n",cases);
    return 0;
}
