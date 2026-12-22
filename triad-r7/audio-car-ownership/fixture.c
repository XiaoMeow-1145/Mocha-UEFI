#include "model.h"
#include "car_private.h"

int StockAvailable(MOCHA_BOARD *); int StockOn(MOCHA_BOARD *); void StockOff(MOCHA_BOARD *);
int TestAvailable(MOCHA_BOARD *); int TestOn(MOCHA_BOARD *); void TestOff(MOCHA_BOARD *);
enum { ClockH=0x14, ResetH=8, SetH=0x328, ClearH=0x30c, Other=0x8000, Bit=4 };
enum { Cases,Checks,Compared,Denied,Pins,Drops,HReads,HAliases,Early,Late,Config,Success,Offs,Invalid,Count };
static unsigned stats[1+Count];
#define T(e) do { ++stats[1+Checks]; if(!(e))return __LINE__; } while(0)
struct event { unsigned op,r,o,v; };
struct rig {
    MOCHA_BOARD b; MOCHA_DMA_PORT port; unsigned owner,alt;
    unsigned isTest, held, pinrc,facts,pins,drops,bad,calls,events,viaR,viaW,early,late;
    unsigned initialC,initialR,car[0x560/4], reg[RegionCount][8];
    struct event trace[160];
};
static struct rig rigs[2], *active;
void *memset(void *d,int v,__SIZE_TYPE__ n) { unsigned char *p=d; while(n--) *p++=(unsigned char)v; return d; }
void *memcpy(void *d,const void *s,__SIZE_TYPE__ n) { unsigned char *p=d; const unsigned char *q=s; while(n--) *p++=*q++; return d; }
static unsigned hword(unsigned o) { return o==ClockH||o==ResetH||o==SetH||o==ClearH; }
static void logop(struct rig *s,unsigned op,unsigned r,unsigned o,unsigned v)
{
    unsigned i=s->events;
    if(i>=sizeof(s->trace)/sizeof(s->trace[0])) {s->bad=1;return;}
    s->trace[i]=(struct event){op,r,o,v}; ++s->events;
}
static unsigned access32(struct rig *s,unsigned via,unsigned write,unsigned r,unsigned o,unsigned v)
{
    unsigned *p, busy;
    if((o&3)||r>=RegionCount||(r==Car?o>=s->b.carBytes:o>=32)) {s->bad=2;return 0;}
    if(r==Car && hword(o)) {
        if(via!=s->isTest || (via&&!s->held)) s->bad=3;
        if(write ? ((o!=SetH && o!=ClearH)||v!=Bit) : (o!=ClockH && o!=ResetH)) s->bad=4;
        if(via) {if(write) ++s->viaW; else ++s->viaR;}
    } else if(via || (r==Car && (o==0x128||o==0x308||o==0x32c))) s->bad=5;
    p=r==Car ? &s->car[o/4] : &s->reg[r][o/4];
    if(!write) {
        v=*p; busy=s->b.socOn?s->late:s->early;
        if(!o && ((r==DmaChannel && (busy&1))||(r==Apbif && (busy&2))||(r==I2s && (busy&4)))) v|=0x80000000u;
    } else if(r==Car) {
        switch(o) {
        case SetH:s->car[ClockH/4]|=v;break; case ClearH:s->car[ResetH/4]&=~v;break;
        case 0x320:s->car[0x10/4]|=v;break; case 0x324:s->car[0x10/4]&=~v;break;
        case 0x304:s->car[4/4]&=~v;break; case 0x300:s->car[4/4]|=v;break;
        case 0x440:s->car[0x360/4]|=v;break; case 0x444:s->car[0x360/4]&=~v;break;
        case 0x434:s->car[0x358/4]&=~v;break; case 0x430:s->car[0x358/4]|=v;break;
        default:*p=v;break;
        }
    } else *p=v;
    logop(s,write,r,o,v); return v;
}
unsigned Reg(MOCHA_BOARD *b,enum MOCHA_REGION r,unsigned o) {return access32((struct rig *)b,0,0,r,o,0);}
void Put(MOCHA_BOARD *b,enum MOCHA_REGION r,unsigned o,unsigned v) {(void)access32((struct rig *)b,0,1,r,o,v);}
void KeStallExecutionProcessor(unsigned n) {logop(active,2,RegionCount,0,n);}
static unsigned rd(void *c,unsigned o) {return access32(c,1,0,Car,o,0);}
static void wr(void *c,unsigned o,unsigned v) {(void)access32(c,1,1,Car,o,v);}
static int pin(void *c,const void *client,const void *owner,unsigned lo,unsigned hi,unsigned *facts)
{
    struct rig *s=c; ++s->calls;
    if(client!=&s->b || owner!=&s->owner || lo!=0x02345678u || hi!=0x76543210u) return 0;
    if(s->pinrc!=1)return (int)s->pinrc;
    if(s->held) s->bad=6;
    s->held=1; ++s->pins; *facts=s->facts; return 1;
}
static void release(void *c) {struct rig *s=c; if(s->held!=1)s->bad=7; s->held=0; ++s->drops;}
static void setup(struct rig *s,unsigned test,unsigned h,unsigned code,unsigned ref,unsigned spare,unsigned size,unsigned early,unsigned late)
{
    unsigned i,j;
    memset(s,0,__builtin_offsetof(struct rig,car));
    for(i=0;i<sizeof(s->car)/sizeof(*s->car);++i) s->car[i]=0x6512a43u ^ (i*0xd678c9bu);
    for(i=0;i<RegionCount;++i) for(j=0;j<8;++j)s->reg[i][j]=0x02100011u ^ (i<<8) ^ j;
    s->port=(MOCHA_DMA_PORT){&s->b,&s->owner,s,pin,release,rd,wr};
    s->b.DmaRoute=(MOCHA_DMA_ROUTE){&s->port,&s->owner,0x02345678u,0x76543210u};
    s->facts=15; s->pinrc=1; s->isTest=test; s->early=early; s->late=late;
    s->initialC=s->car[ClockH/4]=(0xa55ad112u&~(Other|Bit)) | ((h&1)?Bit:0) | ((h&4)?Other:0);
    s->initialR=s->car[ResetH/4]=(0x58c3c0fcu&~(Other|Bit)) | ((h&2)?Bit:0) | ((h&8)?Other:0);
    s->car[0x10/4]|=1u<<30; s->car[4/4]&=~(1u<<30);
    s->car[0x360/4]|=1u<<11; s->car[0x358/4]&=~(1u<<11);
    s->b.carBytes=size; s->car[0x50/4]=(code<<28)|(ref<<26); s->car[0x55c/4]=spare<<2;
}
static int bytes_equal(const void *a,const void *b,unsigned n)
{const unsigned char *p=a,*q=b; while(n--) if(*p++!=*q++) return 0; return 1;}
static int words_equal(const unsigned *a,const unsigned *b,unsigned n)
{while(n--) if(*a++!=*b++) return 0; return 1;}
static int compare(unsigned mode,unsigned h,unsigned code,unsigned ref,unsigned spare,unsigned size,unsigned early,unsigned late,int clkOK)
{
    struct rig *a=rigs,*b=rigs+1; int r[2],ex; unsigned i,j,ne,writes=0,avail,lat,wasOn[2],saved[2];
    ++stats[1+Cases]; ++stats[1+Compared];
    avail=(early & 6) || ((early&1) && (h&3)==1); lat=mode && !avail && late;
    ex=!clkOK?STATUS_DEVICE_CONFIGURATION_ERROR : (avail||lat)?STATUS_DEVICE_BUSY:0;
    for(i=0;i<2;++i){struct rig *s=rigs+i;
        setup(s,i,h,code,ref,spare,size,early,late); active=s;
        r[i]=i?(mode?TestOn:TestAvailable)(&s->b):(mode?StockOn:StockAvailable)(&s->b);
        wasOn[i]=s->b.socOn; saved[i]=s->b.routeSaved;
        if(mode){ if(i)TestOff(&s->b); else StockOff(&s->b); }
    }
    T(r[0]==ex && r[1]==ex); T(a->events==b->events); T(!a->bad&&!b->bad);
    T(wasOn[0]==wasOn[1] && wasOn[1]==(mode && clkOK && !avail));
    T(saved[0]==saved[1] && saved[1]==(mode && !ex));
    T(!b->b.socOn && !b->b.routeSaved); T(!b->held && b->calls==1 && b->pins==1 && b->drops==1);
    T(b->viaR==(clkOK?2u:0u)); T(b->viaW==2u*wasOn[1]);
    ne=b->events;
    for(j=0;j<ne;++j){const struct event *x=a->trace+j,*y=b->trace+j;
        T(x->op==y->op && x->r==y->r && x->o==y->o && x->v==y->v);
        if(y->op==1){++writes;if(y->r==Car && hword(y->o)){T(y->v==4 && (y->o==SetH||y->o==ClearH));}}
    }
    T(!writes==!wasOn[1]);
    T((b->car[ClockH/4]^b->initialC)==(wasOn[1]?(~b->initialC & 4u):0));
    T((b->car[ResetH/4]^b->initialR)==(wasOn[1]?(b->initialR & 4u):0));
    T(bytes_equal(&a->b,&b->b,__builtin_offsetof(MOCHA_BOARD,DmaRoute)));
    T(words_equal(a->car,b->car,sizeof(a->car)/sizeof(*a->car)));
    for(i=0;i<RegionCount;++i) T(words_equal(a->reg[i],b->reg[i],sizeof(a->reg[i])/sizeof(unsigned)));
    stats[1+Pins]+=b->pins; stats[1+Drops]+=b->drops; stats[1+HReads]+=b->viaR; stats[1+HAliases]+=b->viaW;
    if(!clkOK)++stats[1+Config]; else if(avail)++stats[1+Early]; else if(lat)++stats[1+Late]; else ++stats[1+Success];
    stats[1+Offs]+=wasOn[1]; return 0;
}
static int deny(unsigned mode,unsigned kind,unsigned bit)
{
    struct rig *s=rigs+1; MOCHA_DMA_ROUTE *route; unsigned expectPin=0,expectDrop=0; int r;
    setup(s,1,15,0,0,0,0x500,0,0); active=s; route=&s->b.DmaRoute;
    switch(kind) {
    case 0:route->Port=0;break; case 1:route->CarOwner=0;break; case 2:route->EpochLow=route->EpochHigh=0;break;
    case 3:s->port.Client=&s->alt;break; case 4:s->port.CarOwner=&s->alt;break; case 5:s->port.Cookie=0;break;
    case 6:s->port.Pin=0;break; case 7:s->port.Release=0;break; case 8:s->port.Read32=0;break; case 9:s->port.WriteOne=0;break;
    case 10:route->EpochLow^=1u<<bit;expectPin=1;break; case 11:route->EpochHigh^=1u<<bit;expectPin=1;break;
    case 12:s->pinrc=bit;expectPin=1;break;case 13:s->facts=bit;expectPin=expectDrop=1;break;
    default:return __LINE__;
    }
    r=(mode?TestOn:TestAvailable)(&s->b); ++stats[1+Cases]; ++stats[1+Denied];
    T(r==STATUS_DEVICE_NOT_READY); T(!s->bad && !s->events && !s->b.socOn && !s->b.routeSaved);
    T(s->calls==expectPin && s->pins==expectDrop && s->drops==expectDrop && !s->held);
    stats[1+Pins]+=s->pins; stats[1+Drops]+=s->drops; return 0;
}
#define RUNCASE(expr) do{int x_=(expr);if(x_)return x_;}while(0)
unsigned Run(void)
{
    unsigned i,m,h,k; const unsigned osc[][5]={{0,0,0,0x500,1},{1,0,0,0x560,1},{4,0,0,0x560,1},{5,1,1,0x560,1},
        {8,0,0,0x560,1},{9,2,3,0x560,1},{12,0,0,0x560,1},{2,0,0,0x500,0},{5,0,1,0x560,0},{9,2,1,0x560,0},{9,2,1,0x500,1}};
    const unsigned busy[][2]={{0,0},{1,0},{2,0},{4,0},{0,1},{0,2},{0,4},{7,7}};
    for(i=0;i<=Count;++i)stats[i]=0;
    stats[0]=Count;
    for(m=0;m<2;++m) {
        for(h=0;h<16;++h)for(k=0;k<sizeof(busy)/sizeof(*busy);++k)
            RUNCASE(compare(m,h,0,0,0,0x500,busy[k][0],busy[k][1],1));
        for(i=0;i<sizeof(osc)/sizeof(*osc);++i) RUNCASE(compare(m,i,osc[i][0],osc[i][1],osc[i][2],osc[i][3],0,0,osc[i][4]));
        for(k=0;k<10;++k) RUNCASE(deny(m,k,0));
        for(k=0;k<32;++k){RUNCASE(deny(m,10,k));RUNCASE(deny(m,11,k));}
        RUNCASE(deny(m,12,0)); RUNCASE(deny(m,12,2)); RUNCASE(deny(m,12,~0u));
        for(k=0;k<15;++k)RUNCASE(deny(m,13,k));
        T((m?TestOn:TestAvailable)(0)==STATUS_DEVICE_NOT_READY);
        ++stats[1+Invalid]; ++stats[1+Denied]; ++stats[1+Cases];
    }
    T(stats[1+Pins]==stats[1+Drops]); T(stats[1+Early]&&stats[1+Late]&&stats[1+Offs]); return 0;
}
const unsigned *Results(void) {return stats;}
