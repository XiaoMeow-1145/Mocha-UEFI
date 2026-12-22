#include "gate.h"
#include "stock.inc"

enum { Cases=1, Checks, Issued, Refused, Pins, Drops, Joins, Pauses, SealDenials,
       CurrentBytes, Canceled, Stopped, Timed, StickyDenials, StalePurged, IoFaults,
       FailedReads, RegisterCases, BindingCases, ClockCases, RacingCases, StockCases, StockIssued, End };
static unsigned stats[End], bad;
enum { Ticket=17, Depth=8, BaseCtrl=0xe0, NoGo=0xffffffffu };
typedef struct MOCK {
    MOCHA_GATE g;
    MOCHA_GATE_BINDING expect,grant;
    MOCHA_I2C5_PACKET_PAIR pair;
    unsigned pinned,locked,closes,joined,join_result,pin_result,seal_result;
    unsigned mask,posted,bits,ctrl,dirty_ctrl,mask_at,mask_n,status_at,status_n,bus_at,bus_n;
    unsigned reads,writes,fault_io,io,flushes,polls,delay,pauses,pause_result,clock_calls,clock_mode;
    unsigned fifo,stale,keep_stale,cleaned,issue,locks,race_at,race_event,raced;
    unsigned entry_busy,stuck_bits,dirty_bit,tail_mask,budget,stock,tx_clear,rx_clear;
    unsigned long long now;
} MOCK;
static MOCK m;
#define CK(expr) do { ++stats[Checks]; if (!(expr)) return __LINE__; } while(0)
#define OBS(expr) do { ++stats[Checks]; if (!(expr) && !bad) bad=__LINE__; } while(0)
#define TRY(expr) do { int err_=(expr); if (err_) return err_; } while(0)
static void clear(void *v,unsigned n) { volatile unsigned char *p=v; while (n--) *p++=0; }
static void race(MOCK *x,unsigned at) {
    if (at!=x->race_at || x->raced) return;
    OBS(!x->locked); x->raced=1;
    OBS(MochaI2c5RxSignal(&x->g.Rx,Ticket,x->race_event)==(x->race_event==RxCancelCallback?RxFinish:RxUnmark));
}
static int pin(void *v,MOCHA_GATE_BINDING *b) {
    MOCK *x=v; OBS(!x->locked && !x->pinned); if(x->pin_result!=1) return (int)x->pin_result;
    x->pinned=1; *b=x->grant; ++stats[Pins]; return 1;
}
static void drop(void *v) { MOCK *x=v; OBS(!x->locked && x->pinned); x->pinned=0; ++stats[Drops]; }
static void lock(void *v) { MOCK *x=v; OBS(!x->locked && x->pinned); race(x,++x->locks); x->locked=1; }
static void unlock(void *v) { MOCK *x=v; OBS(x->locked && x->pinned); x->locked=0; }
static int seal(void *v,unsigned t) {
    MOCK *x=v; OBS(t==Ticket && x->locked && x->pinned && x->g.Sealed && !x->closes); ++x->closes;
    if (x->seal_result!=1) ++stats[SealDenials];
    return (int)x->seal_result;
}
static int join(void *v,unsigned t) {
    MOCK *x=v; OBS(t==Ticket && !x->locked && x->pinned && x->closes==1 && x->mask==0 && x->mask_n==1);
    ++stats[Joins]; race(x,10000); if(x->join_result==1) x->joined=1; return (int)x->join_result;
}
static int io(MOCK *x) { OBS(x->pinned && x->locked && x->closes==1); if (++x->io!=x->fault_io) return 1; ++stats[IoFaults]; return 0; }
static int rd(void *v,unsigned off,unsigned *val) {
    MOCK *x=v; unsigned a=0; ++x->reads; if(!io(x)){++stats[FailedReads];return 0;}
    if (off==GateIntMask) { a=x->mask; if (++x->mask_n==x->mask_at) a=x->dirty_bit; }
    else if (off==GateIntStatus) { OBS(x->joined); if (++x->status_n==x->status_at) a=x->dirty_bit; }
    else if (off==GateBusStatus) { OBS(x->joined); ++x->bus_n; a=x->bus_n==x->bus_at?0x100:0x22; }
    else if (off==GateFifoControl) {
        OBS(x->joined);
        if (!x->flushes) a=x->ctrl|x->entry_busy;
        else if (!x->posted) { x->posted=1; a=x->ctrl|x->tail_mask; }
        else {
            ++x->polls;
            unsigned tick=x->polls-1;
            unsigned bits=x->stock ? (tick<x->tx_clear?2u:0u)|(tick<x->rx_clear?1u:0u) :
                (x->polls<=x->delay?x->stuck_bits:0u);
            if (bits) a=x->ctrl|bits;
            else { a=x->ctrl^x->dirty_ctrl; if (!x->keep_stale && x->stale) {x->stale=0; ++x->cleaned;} }
        }
    } else if (off==GateFifoStatus) { OBS(x->posted && x->polls>x->delay); a=x->fifo|x->stale; }
    else OBS(0);
    *val=a; return 1;
}
static int wr(void *v,unsigned off,unsigned value) {
    MOCK *x=v; ++x->writes; if(!io(x)) return 0;
    if(off==GateIntMask) { OBS(!value && x->writes==1); x->mask=value; }
    else if(off==GateFifoControl) { OBS(x->joined && x->writes==2 && value==(x->ctrl|3u) && !x->flushes); ++x->flushes; }
    else OBS(0);
    return 1;
}
static unsigned long long now(void *v) {
    MOCK *x=v; unsigned n=++x->clock_calls; OBS(x->pinned);
    if (x->clock_mode==1 && n==2) return x->now-1;
    if (x->clock_mode==2 && n==2) return x->now+x->budget;
    if (x->clock_mode==3 && n==4) return x->now+x->budget;
    return x->now;
}
static int pause_poll(void *v) {
    MOCK *x=v; OBS(!x->locked && x->pinned && x->joined && x->posted && !x->issue);
    ++stats[Pauses]; ++x->pauses; if (x->clock_mode!=4) ++x->now; race(x,20000); return (int)x->pause_result;
}
static void issue(void *v,unsigned t,const MOCHA_I2C5_PACKET_PAIR *p) {
    MOCK *x=v; unsigned i; OBS(x->locked && x->pinned && x->joined && x->g.Sealed && !x->stale && x->cleaned==1);
    OBS(t==Ticket && x->g.Rx.Ticket==t && x->g.Rx.Submitted && x->g.Rx.Phase==RxActive && p==&x->g.Pair);
    for(i=0;i<4;++i) OBS(p->Pointer[i]==x->pair.Pointer[i]);
    for(i=0;i<3;++i) OBS(p->Read[i]==x->pair.Read[i]);
    ++x->issue;
}
static const MOCHA_GATE_OPS ops={pin,drop,lock,unlock,seal,join,rd,wr,now,pause_poll,issue};
static int setup(unsigned reg) {
    MOCHA_I2C5_PACKET_PAIR p;
    clear(&m,(unsigned)sizeof(m)); m.expect.Controller=&m; m.expect.Route.Target=&m.pair;
    m.expect.Route.ControllerBase=0x7000d000; m.expect.Route.ControllerBytes=0x100;
    m.expect.Route.SpeedHz=400000; m.expect.Route.Address=0x58; m.expect.Route.AddressBits=7;
    m.expect.Route.TagKnown=1; m.expect.Route.PacketTag=3; m.expect.EpochLow=0x124;
    m.expect.EpochHigh=0xabcdef01u; m.expect.TxDepth=Depth; m.grant=m.expect;
    m.pin_result=m.seal_result=m.join_result=m.pause_result=1;
    m.ctrl=BaseCtrl; m.stuck_bits=m.tail_mask=3; m.mask=0xed; m.fifo=Depth<<4; m.stale=1;
    m.now=0x1fffffffcULL; m.budget=19; m.dirty_bit=1;
    CK(MochaI2c5PlanRegRead(&m.expect.Route,reg,&p)); m.pair=p;
    CK(MochaI2c5GateBegin(&m.g,Ticket,&m.expect,&p)==RxMark);
    /* Blink the caller's packet/target: the private copy must not follow it. */
    p.Pointer[0]^=1; m.expect.Route.Target=0;
    CK(MochaI2c5RxSignal(&m.g.Rx,Ticket,RxMarkOk)==RxCheckStart);
    return 0;
}
static int check_run(unsigned code) {
    unsigned r,t=Ticket,count=0,owner=RxNormalOwner,reason=RxStopped;
    MOCHA_RX_FINAL f={1,RxTransportFailed,0,0,0}; MOCHA_RX_RESULT_VIEW out;
    ++stats[Cases]; r=MochaI2c5GateRun(&m.g,t,&ops,&m,m.budget);
    CK(!bad && r==code && !m.locked && !m.pinned && m.issue==(r==GateIssued));
    CK(m.g.Rx.Submitted==m.issue && m.g.Sealed==((m.closes && !m.issue)?1u:0u));
    if (r==GateIssued) {
        ++stats[Issued]; stats[StalePurged]+=m.cleaned; count=2; reason=RxSuccess; f.Information=2; f.Transport=RxTransportOk;
        CK(!MochaI2c5RxIrq(&m.g.Rx,t-1,0x41,1,0x37) && !m.g.Rx.HaveByte);
        CK(MochaI2c5RxIrq(&m.g.Rx,t,0x41,1,0xa5)==RxUnmark);
        CK(MochaI2c5RxSignal(&m.g.Rx,t,RxUnmarkOk)==RxDrain);
    } else {
        ++stats[Refused];
        if (!m.closes) CK(!m.io && !m.joined && !m.flushes);
        if (m.g.Rx.Phase==RxReady) CK(MochaI2c5RxSignal(&m.g.Rx,t,RxStop)==RxUnmark);
        if (m.g.Rx.Phase==RxUnmarking) CK(MochaI2c5RxSignal(&m.g.Rx,t,RxUnmarkOk)==RxFinish);
        if (m.raced && m.race_event==RxCancelCallback) {owner=RxCancelOwner; reason=RxCancelled; ++stats[Canceled];}
        else if (m.raced && m.race_event==RxTimeout) {reason=RxTimedOut; ++stats[Timed];}
        else ++stats[Stopped];
    }
    CK(MochaI2c5RxTake(&m.g.Rx,t,owner,&f,&out));
    CK(out.Owner==owner && out.Reason==reason && out.Information==count && out.HasByte==(count==2));
    if (count) { CK(out.Byte==0xa5); ++stats[CurrentBytes]; }
    CK(!MochaI2c5RxTake(&m.g.Rx,t,owner,&f,&out));
    CK(MochaI2c5RxReleased(&m.g.Rx,t,owner));
    if (m.g.Sealed) {
        unsigned before=m.io;
        CK(!MochaI2c5GateBegin(&m.g,t+1,&m.grant,&m.pair));
        CK(MochaI2c5GateRun(&m.g,t,&ops,&m,10)==GateNotReady && m.io==before);
        ++stats[StickyDenials];
    }
    return bad?(int)bad:0;
}
static int fields(void) {
    unsigned i,n;
    for(i=0;i<256;++i) { TRY(setup(0x44)); m.fifo=i|0xbeef0000u; TRY(check_run(i==0x80?GateIssued:GateDirty)); ++stats[RegisterCases]; }
    for(n=1;n<=3;++n) for(i=0;i<32;++i) {TRY(setup(0x28));m.mask_at=n;m.dirty_bit=1u<<i;TRY(check_run(GateDirty));++stats[RegisterCases];}
    for(n=1;n<=2;++n) for(i=0;i<32;++i) {TRY(setup(0x2b));m.status_at=n;m.dirty_bit=1u<<i;TRY(check_run(GateDirty));++stats[RegisterCases];}
    for(n=1;n<=2;++n) {TRY(setup(0x44));m.bus_at=n;TRY(check_run(GateDirty));++stats[RegisterCases];}
    for(i=2;i<32;++i) {TRY(setup(0x44));m.dirty_ctrl=1u<<i;TRY(check_run(GateDirty));++stats[RegisterCases];}
    for(i=1;i<=3;++i) {TRY(setup(0x44));m.entry_busy=i;TRY(check_run(GateDirty));++stats[RegisterCases];}
    TRY(setup(0x2b));m.keep_stale=1;TRY(check_run(GateDirty));++stats[RegisterCases];
    return 0;
}
static int paths(void) {
    unsigned io_count,i,j; static const unsigned events[]={RxCancelCallback,RxStop,RxTimeout};
    static const unsigned edges[]={1,2,3,4,10000,20000};
    TRY(setup(0x44));m.delay=2;TRY(check_run(GateIssued));io_count=m.io;CK(io_count==15);
    for (i=1;i<=io_count;++i) {TRY(setup(0x44));m.delay=2;m.fault_io=i;TRY(check_run(GateIoFailed));}
    for(i=0;i<3;++i) for(j=0;j<sizeof(edges)/sizeof(edges[0]);++j) {
        TRY(setup(0x28));m.race_at=edges[j];m.race_event=events[i];m.delay=2;
        TRY(check_run(GateNotReady));CK(m.raced==1);++stats[RacingCases];
    }
    for(i=0;i<3;++i) {unsigned v=i==0?0:i==1?2:NoGo;
        TRY(setup(0x2b));m.pin_result=v;TRY(check_run(GateNoGrant));
        TRY(setup(0x2b));m.seal_result=v;TRY(check_run(GateSealFailed));
        TRY(setup(0x2b));m.join_result=v;TRY(check_run(GateJoinFailed));
        TRY(setup(0x2b));m.pause_result=v;m.delay=1;TRY(check_run(GateDeadline));
    }
    for(i=0;i<32;++i) for(j=0;j<2;++j) {TRY(setup(0x28));if (j) m.grant.EpochHigh^=1u<<i;else m.grant.EpochLow^=1u<<i;TRY(check_run(GateMismatch));++stats[BindingCases];}
    for(i=0;i<14;++i) {TRY(setup(0x2b));switch(i) {
        case 0:m.grant.Controller=0;break; case 1:m.grant.Controller=&m.pair;break;
        case 2:m.grant.Route.Target=0;break;case 3:m.grant.Route.Target=&m;break;
        case 4:++m.grant.Route.ControllerBase;break; case 5:--m.grant.Route.ControllerBytes;break;
        case 6:++m.grant.Route.SpeedHz;break; case 7:++m.grant.Route.Address;break;
        case 8:m.grant.Route.AddressBits=10;break;case 9:m.grant.Route.TagKnown=0;break;
        case 10:++m.grant.Route.PacketTag;break;case 11:m.grant.TxDepth=7;break;
        case 12:m.grant.TxDepth=6;break;default:m.grant.TxDepth=16;break;}
        TRY(check_run(GateMismatch));++stats[BindingCases];
    }
    for(i=1;i<=3;++i) {TRY(setup(0x28));m.clock_mode=i;TRY(check_run(GateDeadline));++stats[ClockCases];}
    TRY(setup(0x28));m.delay=1020;m.clock_mode=4;TRY(check_run(GateDeadline));CK(m.pauses==1001);++stats[ClockCases];
    for(i=1;i<=3;++i){TRY(setup(0x44));m.delay=1020;m.stuck_bits=i;m.budget=5;TRY(check_run(GateDeadline));CK(m.pauses==5 && !m.issue);++stats[ClockCases];}
    for(i=0;i<4;++i){TRY(setup(0x44));m.tail_mask=i;m.delay=4;TRY(check_run(GateIssued));CK(m.pauses==4);++stats[ClockCases];}
    return 0;
}
static int replay_stock(void) {
    unsigned i;
    for (i=0;i<sizeof(stock_cases)/sizeof(stock_cases[0]);++i) {
        const struct stock_case *s=stock_cases+i;
        TRY(setup(0x44)); m.stock=1; m.tx_clear=s->tx; m.rx_clear=s->rx; m.budget=1000;
        m.now=s->start; m.ctrl=0xe4;
        if(s->latent==1) m.bus_at=1;
        if(s->latent==2) {m.status_at=1;m.dirty_bit=RxAll;}
        if(s->latent==3) m.join_result=0; /* this synthetic producer cannot be joined */
        TRY(check_run(s->result)); CK(m.issue==(s->result==GateIssued));
        ++stats[StockCases]; stats[StockIssued]+=m.issue;
    }
    return 0;
}
int Run(void) {
    int line; clear(stats,(unsigned)sizeof(stats));bad=0;stats[0]=End-1;
    line=fields();if(line)return line;line=paths();if(line)return line;line=replay_stock();if(line)return line;
    CK(stats[Issued]+stats[Refused]==stats[Cases] && stats[Issued]==stats[CurrentBytes] &&
       stats[Issued]==stats[StalePurged] && stats[Pins]==stats[Drops]);
    return bad?(int)bad:0;
}
const unsigned *Results(void) {return stats;}
