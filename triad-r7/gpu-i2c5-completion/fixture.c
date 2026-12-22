#include "rx.h"
#include "../gpu-smps45-state/state.h"
#include "prepared.inc"
#include "captures.inc"

enum { Cases=1, Checks, Claims, Successes, Failures, CancelClaims, Info0, Info1, Info2,
       DuplicateClaimsDenied, InvalidProofsDenied, PacketMutations, Fenced, Samples, Views,
       Releases, FailedWithFullCount, OemTraces, End };
static unsigned stats[End];
static MOCHA_I2C5_ROUTE route = {stats,0x7000d000u,0x100,400000,0x58,7,1,TEST_TAG};
#define CK(e) do { ++stats[Checks]; if (!(e)) return __LINE__; } while (0)
#define TRY(e) do { int line_=(e); if (line_) return line_; } while (0)
#define SIG(e) MochaI2c5RxSignal(s,t,(e))
#define IRQ(st,n,w) MochaI2c5RxIrq(s,t,(st),(n),(w))

static int start(MOCHA_RX_STATE *s,unsigned t,unsigned index,int stage)
{
    CK(MochaI2c5RxBegin(s,t,&route,&prepared[index])==RxMark);
    CK(!MochaI2c5RxBegin(s,t+1,&route,&prepared[index]));
    CK(!MochaI2c5RxSignal(s,t-1,RxCancelCallback));
    if (!stage) return 0;
    CK(SIG(RxMarkOk)==RxCheckStart && !s->Submitted);
    if (stage==1) return 0;
    CK(SIG(RxCommit)==RxLaunch && s->Submitted);
    CK(SIG(RxCommit)==RxNone);
    return 0;
}

static int poison(const MOCHA_RX_RESULT_VIEW *o)
{
    return o->Reason==11 && o->Owner==22 && o->Information==33 && o->HasByte==44 && o->Byte==55;
}
static int finish(MOCHA_RX_STATE *s,unsigned t,unsigned owner,unsigned reason,unsigned count,
                  unsigned value,int tail,unsigned transport)
{
    MOCHA_RX_RESULT_VIEW o={11,22,33,44,55};
    MOCHA_RX_FINAL f={0,transport,count,(unsigned)tail,0xc0ffee00u|value};
    CK(!MochaI2c5RxTake(s,t,owner,&f,&o) && poison(&o));
    f.Quiesced=1; f.Transport=RxTransportUnknown;
    CK(!MochaI2c5RxTake(s,t,owner,&f,&o) && poison(&o));
    f.Transport=transport; f.Information=3;
    CK(!MochaI2c5RxTake(s,t,owner,&f,&o) && poison(&o));
    f.Information=count;
    CK(!MochaI2c5RxTake(s,t,RxNoOwner,&f,&o) && poison(&o));
    CK(!MochaI2c5RxTake(s,t-1,owner,&f,&o) && poison(&o));
    CK(!MochaI2c5RxReleased(s,t,owner));
    stats[InvalidProofsDenied]+=5;
    CK(MochaI2c5RxTake(s,t,owner,&f,&o));
    CK(o.Owner==owner && o.Reason==reason && o.Information==count);
    CK(o.HasByte==(count==2) && o.Byte==(count==2?value:0));
    ++stats[Claims]; ++stats[reason==RxSuccess?Successes:Failures]; ++stats[Info0+count];
    if (owner==RxCancelOwner) ++stats[CancelClaims];
    if (reason!=RxSuccess && count==2) ++stats[FailedWithFullCount];
    CK(!MochaI2c5RxTake(s,t,owner,&f,&o)); ++stats[DuplicateClaimsDenied];
    CK(!IRQ(0x41,1,0xaa) && !SIG(RxCancelCallback));
    CK(!MochaI2c5RxBegin(s,t+1,&route,&prepared[0]));
    CK(!MochaI2c5RxReleased(s,t,RxNoOwner) && !MochaI2c5RxReleased(s,t-1,owner));
    CK(MochaI2c5RxReleased(s,t,owner) && !MochaI2c5RxReleased(s,t,owner));
    CK(!MochaI2c5RxBegin(s,t,&route,&prepared[0]) && s->Phase==RxIdle);
    return 0;
}

static int irq_case(unsigned status,unsigned words,unsigned value)
{
    MOCHA_RX_STATE state={0},*s=&state;
    unsigned t=9,reason,got,has=0;
    ++stats[Cases]; TRY(start(s,t,0,2));
    CK(!MochaI2c5RxIrq(s,t-1,0x41,1,0x42) && !s->HaveByte);
    got=IRQ(status,words,0xaaaa0000u|value);
    if (status & 0x3c) reason=RxBusError;
    else if (!status || (status & ~0xc1u) || (!(status & 1) && words) || words>1) reason=RxMalformed;
    else {
        has=(status & 1) && words==1;
        reason=status & 0x40 ? (has?RxSuccess:RxMalformed) : RxPending;
    }
    CK(s->HaveByte==has && s->Byte==(has?value:0));
    if (reason==RxPending) {
        CK(got==RxNone && s->Phase==RxActive);
        CK(!IRQ(0x80,0,0)); /* packet-only does not finish even after data */
        if (has) { CK(IRQ(0x40,0,0)==RxUnmark); reason=RxSuccess; }
        else { CK(SIG(RxTimeout)==RxUnmark); reason=RxTimedOut; }
    } else CK(got==RxUnmark);
    CK(SIG(RxUnmarkOk)==RxDrain);
    TRY(finish(s,t,RxNormalOwner,reason,has?2:status%2,has?value:0,0,RxTransportOk));
    return 0;
}

static int races(void)
{
    unsigned stage,mode,t=31;
    for (stage=0;stage<=2;++stage) for (mode=0;mode<5;++mode) {
        MOCHA_RX_STATE state={0},*s=&state;
        unsigned submitted=stage==2,act=submitted?RxDrain:RxFinish,reason=RxCancelled,owner=RxCancelOwner;
        ++stats[Cases]; TRY(start(s,t,1,(int)stage));
        if (!mode) {
            if (!stage) { CK(SIG(RxCancelCallback)==RxNone); CK(SIG(RxMarkOk)==act); }
            else CK(SIG(RxCancelCallback)==act);
        } else {
            unsigned event=mode==1?RxTimeout:RxStop;
            if (!stage) { CK(SIG(event)==RxNone); CK(SIG(RxMarkOk)==RxUnmark); }
            else CK(SIG(event)==RxUnmark);
            CK(!SIG(RxCommit));
            if (mode<3) { CK(SIG(RxUnmarkOk)==act); owner=RxNormalOwner; reason=mode==1?RxTimedOut:RxStopped; }
            else if (mode==3) { CK(!SIG(RxCancelCallback)); CK(SIG(RxUnmarkCancelled)==act); }
            else { CK(!SIG(RxUnmarkCancelled)); CK(!SIG(RxTimeout)); CK(SIG(RxCancelCallback)==act); }
        }
        CK(!SIG(RxCommit)); TRY(finish(s,t,owner,reason,submitted?2:0,submitted?0x65:0,(int)submitted,RxTransportOk));
    }
    for (mode=0;mode<10;++mode) {
        MOCHA_RX_STATE state={0},*s=&state;
        ++stats[Cases]; TRY(start(s,t,0,mode<3?0:2));
        if (mode==0) { CK(SIG(RxMarkCancelled)==RxFinish); TRY(finish(s,t,RxOriginator,RxCancelled,0,0,0,RxTransportOk)); continue; }
        if (mode==1) CK(SIG(RxMarkOther)==RxFence);
        if (mode==2) { CK(!SIG(RxCancelCallback)); CK(SIG(RxMarkCancelled)==RxFence); }
        if (mode>=3) {
            if (mode==9) {
                CK(!IRQ(1,1,0x76)); CK(IRQ(1,1,0xf2)==RxUnmark); CK(SIG(RxUnmarkOk)==RxDrain);
                TRY(finish(s,t,RxNormalOwner,RxMalformed,2,0x76,0,RxTransportOk)); continue;
            }
            CK(IRQ(0x41,1,0x135700ac)==RxUnmark);
            if (mode==3) CK(SIG(RxUnmarkOther)==RxFence);
            if (mode==4) { CK(!SIG(RxCancelCallback)); CK(SIG(RxUnmarkOk)==RxFence); }
            if (mode==5||mode==6) {
                if (mode==5) CK(!SIG(RxStop));
                CK(SIG(RxUnmarkOk)==RxDrain);
                if (mode==6) CK(!SIG(RxStop));
                TRY(finish(s,t,RxNormalOwner,RxStopped,2,0xac,0,RxTransportOk)); continue;
            }
            if (mode==7) { CK(SIG(RxUnmarkOk)==RxDrain); TRY(finish(s,t,RxNormalOwner,RxBusError,2,0xac,0,RxTransportFailed)); continue; }
            if (mode==8) { CK(!SIG(RxUnmarkCancelled)); CK(SIG(RxCancelCallback)==RxDrain); TRY(finish(s,t,RxCancelOwner,RxCancelled,2,0xac,0,RxTransportOk)); continue; }
        }
        CK(s->Phase==RxFenced && !SIG(RxCancelCallback) && !MochaI2c5RxBegin(s,t+1,&route,&prepared[0])); ++stats[Fenced];
    }
    return 0;
}

static int inputs(void)
{
    MOCHA_RX_STATE state={0},*s=&state;
    unsigned i,j,t=~0u;
    MOCHA_I2C5_ROUTE bad=route;
    for(i=0;i<7;++i) for(j=0;j<32;++j) {
        MOCHA_I2C5_PACKET_PAIR pkt=prepared[0]; ++stats[Cases];
        if(i<4) pkt.Pointer[i]^=1u<<j; else pkt.Read[i-4]^=1u<<j;
        CK(!MochaI2c5RxBegin(s,1,&route,&pkt) && s->Phase==RxIdle && !s->Ticket); ++stats[PacketMutations];
    }
    ++stats[Cases]; bad.TagKnown=0;
    CK(!MochaI2c5RxBegin(s,1,&bad,&prepared[0]) && !MochaI2c5RxBegin(s,0,&route,&prepared[0]));
    CK(!MochaI2c5RxBegin(0,1,&route,&prepared[0]) && !MochaI2c5RxBegin(s,1,&route,0));
    TRY(start(s,t,0,0)); CK(SIG(RxMarkCancelled)==RxFinish); TRY(finish(s,t,RxOriginator,RxCancelled,0,0,0,RxTransportOk));
    CK(!MochaI2c5RxBegin(s,0,&route,&prepared[0]) && !MochaI2c5RxBegin(s,1,&route,&prepared[0]));
    return 0;
}

struct sample { MOCHA_RX_STATE s; unsigned at,mode,calls,held,releases; int fail; };
static int reserve(void *ctx,MOCHA_SMPS45_TARGET *id)
{
    struct sample *c=ctx;
    if(c->held) return 0;
    id->Base=0x7000d000; id->Address=0x58; id->AddressBits=7; id->RegisterBytes=1; c->held=1;
    return 1;
}
static void release(void *ctx) { struct sample *c=ctx; c->held=0; ++c->releases; ++stats[Releases]; }
static int drive(struct sample *c,unsigned reg,unsigned char *out,int *ok)
{
    MOCHA_RX_STATE *s=&c->s; unsigned i=c->calls++,t=i+1,owner=RxNormalOwner,reason=RxSuccess;
    unsigned value=reg==0x44?0:reg==0x28?0x11:0x38, count=2, tail=0;
    MOCHA_RX_FINAL f={1,RxTransportOk,2,0,0}; MOCHA_RX_RESULT_VIEW o;
    CK(c->held && i<6 && reg==prepared[i].Pointer[3]);
    TRY(start(s,t,i,2));
    if (i==c->at && c->mode==1) {
        CK(IRQ(8|65,1,0x11)==RxUnmark); reason=RxBusError; count=0;
    } else if(i==c->at && c->mode==2) {
        CK(SIG(RxTimeout)==RxUnmark); reason=RxTimedOut; count=1;
    } else if(i==c->at && c->mode==3) {
        CK(SIG(RxCancelCallback)==RxDrain); reason=RxCancelled; owner=RxCancelOwner; tail=1;
    } else {
        CK(!IRQ(1,1,value|0xbbaacc00u)); CK(!IRQ(128,0,0)); CK(IRQ(64,0,0)==RxUnmark);
    }
    if(owner==RxNormalOwner) CK(SIG(RxUnmarkOk)==RxDrain);
    f.Information=count; f.TailValid=tail; f.TailWord=value;
    CK(MochaI2c5RxTake(s,t,owner,&f,&o)); CK(o.Reason==reason && o.Information==count && o.HasByte==(count==2));
    /* Matches the R54 client predicate; the transport and completion sink here are fixtures. */
    if(o.Reason==RxSuccess && o.Information==2 && o.HasByte) { *out=(unsigned char)o.Byte; *ok=1; }
    else *ok=0;
    CK(MochaI2c5RxReleased(s,t,owner)); return 0;
}
static int read_byte(void *ctx,unsigned reg,unsigned char *out)
{
    struct sample *c=ctx; int ok=0; c->fail=drive(c,reg,out,&ok); return !c->fail && ok;
}
static int samples(void)
{
    const MOCHA_SMPS45_OPS ops={reserve,read_byte,release}; unsigned mode,at;
    for(mode=0;mode<4;++mode) for(at=0;at<(mode?6u:1u);++at) {
        struct sample c; MOCHA_SMPS45_VIEW v;
        unsigned i;
        /* Keep this no-CRT ARMNT fixture independent of a compiler-emitted memset. */
        for(i=0;i<sizeof c;++i) ((volatile unsigned char *)&c)[i]=0;
        c.at=at; c.mode=mode;
        int rc; ++stats[Cases]; ++stats[Samples]; rc=MochaSmps45Observe(&ops,&c,&v);
        if(c.fail) return c.fail;
        CK(!c.held && c.releases==1 && c.s.Phase==RxIdle && c.calls==(mode?at+1:6));
        if(!mode) { CK(rc==SmpsObserved && v.ActiveMode==1 && v.StatusField==1 && v.Selector==0x38 && v.NominalUv==1000000); ++stats[Views]; }
        else CK(rc==SmpsReadFailed && !(v.ActiveMode|v.StatusField|v.SleepMode|v.RoofFloor|v.Selector|v.DoubleRange|v.NominalUv));
    }
    return 0;
}
static int captured_pairs(void)
{
    unsigned i,j;
    for(i=0;i<sizeof traces/sizeof traces[0];++i) {
        const struct trace *r=&traces[i]; MOCHA_RX_STATE state={0},*s=&state;
        unsigned t=i+1;
        ++stats[Cases]; ++stats[OemTraces]; TRY(start(s,t,r->packet,2));
        for(j=0;j<r->length;++j) {
            const struct observation *v=&observations[r->first+j];
            unsigned action=IRQ(v->status,v->words,v->word);
            CK(action==(j+1<r->length || r->reason==RxPending ? RxNone : RxUnmark));
        }
        CK(s->Reason==r->reason && s->HaveByte==r->have && s->Byte==r->byte);
    }
    return 0;
}

int Run(void)
{
    unsigned st,w,b;
    for(b=0;b<End;++b) stats[b]=0;
    stats[0]=End-1;
    for(st=0;st<256;++st) for(w=0;w<3;++w) TRY(irq_case(st,w,(st*3+w)&255u));
    for(b=0;b<256;++b) { TRY(irq_case(65,1,b)); TRY(irq_case(1,1,b)); }
    TRY(irq_case(2048,0,0)); TRY(irq_case(0x80000041u,1,0)); TRY(irq_case(1,~0u,0));
    TRY(races()); TRY(inputs()); TRY(samples()); TRY(captured_pairs()); return 0;
}
const unsigned *Results(void) { return stats; }
