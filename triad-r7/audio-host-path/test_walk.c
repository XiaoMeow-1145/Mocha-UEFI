/* Host fixtures for the exact traversal policy, not a DeviceTopology implementation. */
#include "walk.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct fixture {
    struct hp_part p[HP_LIMIT];
    unsigned incoming[HP_LIMIT], visits, formats, failed_describe, failed_list;
    enum hp_next bridge;
    int format_readable;
    char ops[64];
};
static unsigned cases;
static void op(struct fixture *f,char ch) {
    size_t n=strlen(f->ops); assert(n+1<sizeof(f->ops)); f->ops[n]=ch; f->ops[n+1]=0;
}
static int desc(void *ctx,unsigned i,struct hp_part *p) {
    struct fixture *f=ctx; assert(i==f->visits++ && i<HP_LIMIT); op(f,'D');
    if (i==f->failed_describe) return 0;
    *p=f->p[i]; return 1;
}
static enum hp_next cross(void *ctx,unsigned i) {
    struct fixture *f=ctx; assert(i==f->visits-1 && i+1<HP_LIMIT); op(f,'P'); return f->bridge;
}
static int incoming(void *ctx,unsigned i,unsigned *n) {
    struct fixture *f=ctx; assert(i==f->visits-1 && i+1<HP_LIMIT); op(f,'I');
    if (i==f->failed_list) return 0;
    *n=f->incoming[i]; return 1;
}
static int sample(void *ctx,unsigned i) {
    struct fixture *f=ctx; assert(i==f->visits-1 && i<HP_LIMIT && !f->formats++); op(f,'F');
    return f->format_readable; /* Both BOOLs readable; their values are not a path decision here. */
}
static struct fixture chain(void) {
    struct fixture f={.p={{1,1,1,0,0,1,0},{1,0,1,1,0,0,0},{2,1,1,0,0,0,0},
                          {2,0x10000,0,0,0,0,0},{2,0,1,1,1,0,1}},
            .failed_describe=HP_LIMIT,.failed_list=HP_LIMIT,.bridge=HP_OK,.format_readable=1};
    for (unsigned i=0;i<HP_LIMIT;++i) f.incoming[i]=1;
    return f;
}
static void run(struct fixture f,enum hp_result expected,unsigned format_calls,const char *trace) {
    static const struct hp_api a={desc,cross,incoming,sample};
    enum hp_result r=hp_walk(&a,&f);
    if (r!=expected || f.formats!=format_calls || (trace && strcmp(f.ops,trace))) {
        fprintf(stderr,"case %u: %s formats=%u ops=%s\n",cases,hp_result_names[r],f.formats,f.ops);
        assert(0);
    }
    ++cases;
}
int main(void) {
    struct fixture f=chain(); run(f,HP_SAMPLED,1,"DIDPDIDIDF");
    f=chain(); f.p[0].speaker=0; run(f,HP_WRONG_PART,0,"D");
    f=chain(); f.p[0].input=1; run(f,HP_WRONG_PART,0,"D");
    f=chain(); f.p[0].connector=0; run(f,HP_WRONG_PART,0,"D");
    f=chain(); f.bridge=HP_NO_PEER; run(f,HP_NO_EDGE,0,"DIDP");
    f=chain(); f.bridge=HP_ERROR; run(f,HP_UNKNOWN,0,"DIDP");
    f=chain(); f.p[2].input=1; run(f,HP_WRONG_PART,0,"DIDPD");
    f=chain(); f.p[2].connector=0; run(f,HP_WRONG_PART,0,"DIDPD");
    f=chain(); f.failed_list=3; run(f,HP_UNKNOWN,0,"DIDPDIDI");
    f=chain(); f.incoming[3]=0; run(f,HP_NO_EDGE,0,"DIDPDIDI");
    f=chain(); f.incoming[3]=2; run(f,HP_AMBIGUOUS,0,"DIDPDIDI");
    f=chain(); f.p[3]=f.p[2]; run(f,HP_CYCLE,0,"DIDPDID");
    f=chain(); f.p[4].input=0; run(f,HP_WRONG_PART,0,"DIDPDIDID");
    f=chain(); f.p[4].audio=0; run(f,HP_WRONG_PART,0,"DIDPDIDID");
    f=chain(); f.format_readable=0; run(f,HP_UNKNOWN,1,"DIDPDIDIDF");
    for (unsigned i=0;i<5;++i) {
        f=chain(); f.failed_describe=i; run(f,HP_UNKNOWN,0,NULL);
        f=chain(); f.p[i].topology=0; run(f,HP_UNKNOWN,0,NULL);
    }
    f=chain(); f.p[4].software_io=0; f.bridge=HP_NO_PEER; run(f,HP_NO_EDGE,0,"DIDP");
    f=chain(); f.p[4].software_io=0; f.p[5]=f.p[2]; run(f,HP_CYCLE,0,"DIDPDIDIDPD");
    f=chain(); for (unsigned i=3;i<HP_LIMIT;++i) f.p[i]=(struct hp_part){.topology=2,.local=100+i};
    run(f,HP_LIMIT_HIT,0,NULL);
    f.p[HP_LIMIT-1]=chain().p[4]; run(f,HP_SAMPLED,1,NULL);
    printf("%u upstream-walk fixtures passed; no device or Windows service.\n",cases);
    return 0;
}
