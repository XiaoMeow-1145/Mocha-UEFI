#!/usr/bin/env python3
"""Measure the original Mocha audio CAR clients, offline. No target access.

measure(workdir) uses a private temporary child of workdir; it returns plain JSON
values and leaves no compiler products behind. Run directly to check, or pass
--json for the evidence and the key to the native event traces.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SP = 'audio-speaker/'
WIN = 'audio-windows/'
K = '.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/'
U = '.deps/sources/u-boot-2025.10/'
TG, BD, CD, HD = (SP + s for s in ('tegra.c', 'board.c', 'codec.c', 'mocha_speaker.h'))
CLK, DVFS, PINS = (K + s for s in ('tegra12_clocks.c', 'tegra_cl_dvfs.c', 'gpio-names.h'))
UG = U + 'arch/arm/include/asm/arch-tegra124/gpio.h'
UC = U + 'arch/arm/include/asm/arch-tegra124/clock-tables.h'
CPU = U + 'arch/arm/mach-tegra/tegra124/cpu.c'
DT = U + 'dts/upstream/src/arm/nvidia/tegra124.dtsi'
MUX = U + 'drivers/pinctrl/tegra/pinmux-tegra124.c'
BIND = U + 'dts/upstream/include/dt-bindings/clock/tegra124-car-common.h'
GPCTL = U + 'drivers/gpio/tegra_gpio.c'
PMCTL = U + 'drivers/pinctrl/tegra/pinmux-common.c'
PINS_SHA = {
    BIND: '09b2fac779d92fedf021607537e820a1802fd93d26e8e44402c053eb33e63e07',
    GPCTL: 'd7267f0ed6eaee5c4406651a81fc27dbf4aa08df86e9c27362bc80b4b0a05aad',
    PMCTL: 'fdbc386c43178ce07a16c8a7e3691270c19cd0f429b6fba390541c136f7abf75',
    TG: 'f20b8a6065b7d64d1ec661bb6b1eed8819174ab4eefb971a31bdf42357fc1f8c',
    BD: '448a1e64501ecc7dbba9105bd7a0dab34421e9e1cf0717f689f4cd5a0acbe3af',
    CD: 'd8c1a99e36745bd9e9d9921fc64aa8bb93d7cd070ac54d096216a55a57d82155',
    HD: '2d6df821e8ca7a3438c0c292349144116dac3d5e56e1a73c320134eb6b1523ce',
    SP+'ring.h': 'a377db8cc1a28703772ec6b854c51e7ca62fc8d161c59dcbee17796946576f92',
    SP+'AUD0.asl': 'b57791b68e8f5148c2f7a108f17d15ecccfd275f9be4e17174a531974acd406b',
    SP+'verify.py': '4c3af3dbc304dd76e4f35eff2865e743cb9c2e8c93353b8b39d7a99228a65429',
    WIN+'adapter.cpp': '8a0ab4616ad1b838c25a431b07d865fa844635fb8c42b67dda80287adaf651ae',
    WIN+'stream.cpp': 'db5e5ea78333cf597c126b6b5905f09f61b38ec28570987017a08af7a188165d',
    WIN+'board.h': 'aae405c12371fe3a4d2169d50f354d4983ac7ba72a12f6e57b6b2fca9bdb043a',
    CLK: 'd1b34ea0df2bc1f2c97be1411226c6129c4218b9cf21db5dfeda509c67c47a51',
    DVFS: '9f89836b62ec0a8f11f16c9577afdc21e44a9a42e444bc7daa1ef1f40a244890',
    PINS: 'ea9a5d68502e9b260cc17fcc5a1d935c2f44735875de5b29c15f09a47f212f6c',
    UG: 'f18595bb25925d5dd0f688d9fb6532febf67e1aa286c64e961aeac1fdf8a34cb',
    UC: 'cd9c4066824e611d0ef136ce53436c1ee1adacea261fd4d5b7e7e51d646de22a',
    CPU: '173cbf879887ca86aa36926ad83ccfa48fa20c4474b69a657bfe3012057d20cb',
    DT: 'dce7bcf18a6b784a72f49c8dcf92deaa0a16420d0099d23bb9400668f68ea25d',
    MUX: '0a98ecff9a4e2f8b3f1c8e1a22d53a157eb7d7d91e0d71b0b208c739e4d2ded8',
}
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
BLOBS = {CLK: 'd528f2c519ca45cb44ca4d0522fb89ca8f605c71',
         DVFS: '32117f440f2dc197c75ff1f6eeb531c0c59146bb', PINS: 'e5890b7e7643a4fe00315db59dfe3e07ed6d6e01'}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def inputs():
    text, info = {}, {}
    for name, pin in PINS_SHA.items():
        raw = (ROOT / name).read_bytes()
        got = hashlib.sha256(raw).hexdigest()
        need(got == pin, 'Input does not match audited revision: ' + name)
        text[name] = raw.decode('utf-8')
        info[name] = {'sha256': got, 'bytes': len(raw)}
        if name in BLOBS:
            blob = hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest()
            need(blob == BLOBS[name], 'Wrong pinned OEM blob: '+name)
            info[name].update(git_revision=REV, git_blob=blob)
    return text, info


def definitions(text):
    """Top-level, brace-at-column-zero functions in these three pinned C files."""
    funcs = {}
    for path in (TG, BD, CD):
        src = text[path]
        for d in re.finditer(r'^(?:static\s+)?(?:ULONG|VOID|NTSTATUS|BOOLEAN)\s+(\w+)\([^;{]*?\)\s*^\{.*?^\}', src, re.M | re.S):
            name = d[1]
            need(name not in funcs, 'duplicate function: '+name)
            n = src.count('\n', 0, d.start()) + 1
            funcs[name] = (path, n, n+d[0].count('\n'), d[0])
    return funcs


def line_src(path, a, b=None):
    return path + ':' + str(a) + ('-'+str(b) if b is not None and a != b else '')


def oem(text):
    clk = text[CLK]
    def number(name):
        return int(re.search(r'^#define\s+'+name+r'\s+(0x[\da-fA-F]+)\s*$', clk, re.M)[1], 16)
    def row(name):
        m = re.search(r'^\s*(?:PERIPH_CLK|D_AUDIO_CLK)\("'+name+r'",\s*[^,]+,\s*[^,]+,\s*(\d+),\s*(0x\w+|0),', clk, re.M)
        need(m, 'missing clock row '+name)
        return int(m[1]), int(m[2],0), clk.count('\n',0,m.start(1))+1
    def bank(id_):
        group, bit = divmod(id_,32)
        first, step = ('L',group) if group < 3 else ('V',group-3) if group < 5 else ('X',0)
        return {'bank': 'LHUVWX'[group], 'bit':bit, 'mask':1<<bit, 'registers': {
            key: number(prefix+'_'+first) + step*stride for key,prefix,stride in (
                ('reset_status','RST_DEVICES',4),('reset_set','RST_DEVICES_SET',8),('reset_clear','RST_DEVICES_CLR',8),
                ('gate_status','CLK_OUT_ENB',4),('gate_set','CLK_OUT_ENB_SET',8),('gate_clear','CLK_OUT_ENB_CLR',8))}}
    clocks = {}
    for name in ('i2s0','i2s1','i2c1','apbdma','d_audio','apbif','extern1','i2c5','cl_dvfs_ref','cl_dvfs_soc'):
        ident, src, n = row(name)
        clocks[name] = dict(id=ident, source_offset=src or None, evidence=line_src(CLK,n), **bank(ident))
    doubler = re.search(r'\.clk_num = (\d+) \+ \(_index\)', clk)
    need(doubler and 'AUDIO_SYNC_2X_CLK(audio0, tegra30-i2s.0, 0)' in clk, 'missing doubler index')
    ident = int(doubler[1]); clocks['audio0_2x'] = dict(id=ident, source_offset=number('AUDIO_DLY_CLK'),
        no_reset=True, evidence=line_src(CLK,6905,6923), **bank(ident))
    div = clocks['audio0_2x']
    div['registers'] = {k:v for k,v in div['registers'].items() if not k.startswith('reset_')}
    need([clocks[n]['id'] for n in clocks] == [30,11,12,34,106,107,120,47,155,155,113], 'T124 clock ID disagreement')
    return clocks


# Semantic masks, not the width of the 32-bit physical read. Save/restore RMWs
# read full words. Status reads are *never* full-bank ownership assertions.
SOURCE_MASK = {0x3ec:0xe00000ff,0x3d0:0xe01f00ff,0x1d8:0xe00000ff,
               0x49c:1<<24,0x4a0:0x1f,0x124:0xe000ffff,0x50:0xfc000000,0x55c:0xc}


def inventory(funcs, clocks):
    bits = {k:v['mask'] for k,v in clocks.items()}
    vbits = bits['d_audio'] | bits['apbif'] | bits['audio0_2x'] | bits['extern1']
    vreset = vbits & ~bits['audio0_2x']
    sites = []
    for fn,(path,start,end,body) in funcs.items():
        for i,line in enumerate(body.splitlines(), start):
            for m in re.finditer(r'\b(Reg|Put|Bits)\(\s*b,\s*Car,\s*(\w+)',line):
                op, off = m[1], int(m[2],0)
                if off in SOURCE_MASK:
                    mask = SOURCE_MASK[off]
                    access = 'masked RMW' if op=='Bits' else ('snapshot (read word)' if fn=='MochaSocOn' else 'read')
                else:
                    ac = {(v,n) for c in clocks.values() for n,v in c['registers'].items()}
                    access = dict(ac)[off]
                    mask = {'H':bits['apbdma'], 'V':(vreset if 'reset' in access else vbits),
                            'L':bits['i2c1'] if fn in ('BusSetup','Transfer') else bits['i2s0']}[
                                next(c['bank'] for c in clocks.values() if off in c['registers'].values())]
                    if fn=='MochaSocAvailable' and off in (0x360,0x358): mask = bits['apbif']
                    access = 'read '+access if op=='Reg' else 'W1 '+access
                sites.append(dict(path=path,line=i,function=fn,helper=op,offset=off,target_mask=mask,
                                  operation=access,source=line.strip()))
    direct = {s['function'] for s in sites}
    need(direct == {'ClockM','MochaSocAvailable','MochaSocOn','MochaSocOff','BusSetup','Transfer','StartEngine','Quiesce'}, 'unclassified direct CAR path')
    callees = {}
    for f,(path,a,z,body) in funcs.items():
        edges = []
        for i,line in enumerate(body.splitlines(), a):
            for m in re.finditer(r'\b(\w+)\s*\(',line.split('/*',1)[0]):
                if m[1] in funcs and m[1] != f: edges.append((m[1], i))
        callees[f] = edges
    active = set(direct)
    while True:
        expanded = active | {f for f,edges in callees.items() if any(g in active for g,_ in edges)}
        if active==expanded: break
        active=expanded
    graph = {f: {'definition': line_src(funcs[f][0],funcs[f][1],funcs[f][2]),
                 'calls': [[g,i] for g,i in callees[f] if g in active]} for f in sorted(active)}
    return sites, graph


# Compile verbatim slices of pinned production C. Stubs below model an ordinary
# host process, not Windows, target clock hardware, real codec state or timing.
ABI = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t UCHAR, *PUCHAR, BOOLEAN; typedef uint32_t ULONG, *PULONG;
typedef uint64_t ULONGLONG; typedef int NTSTATUS, KIRQL, KDPC, KMUTEX, KEVENT;
typedef void VOID, *PVOID, *PKEVENT, *HANDLE, *PKINTERRUPT, *PMDL, *PDMA_ADAPTER;
typedef struct { ULONG LowPart,HighPart; } PHYSICAL_ADDRESS;
typedef struct { int64_t QuadPart; } LARGE_INTEGER;
typedef void (*MOCHA_PERIOD_ELAPSED)(PVOID);
#define TRUE 1
#define FALSE 0
#define NT_SUCCESS(x) ((x)>=0)
#define Executive 0
#define KernelMode 0
#define IO_NO_INCREMENT 0
#define STATUS_SUCCESS 0
#define STATUS_DEVICE_CONFIGURATION_ERROR -1
#define STATUS_DEVICE_BUSY -2
#define STATUS_IO_TIMEOUT -3
#define STATUS_IO_DEVICE_ERROR -4
#define STATUS_NO_SUCH_DEVICE -5
#define STATUS_DATA_ERROR -6
#define STATUS_INVALID_BUFFER_SIZE -7
#define STATUS_DEVICE_NOT_READY -8
#define STATUS_DEVICE_PROTOCOL_ERROR -9
#define STATUS_INVALID_PARAMETER -10
#define STATUS_INVALID_DEVICE_STATE -11
#define STATUS_TIMEOUT 1
#define MOCHA_BOARD_SUSPEND 4
static ULONG read32(PULONG p);
static void write32(PULONG p, ULONG v);
#define READ_REGISTER_ULONG(p) read32(p)
#define WRITE_REGISTER_ULONG(p,v) write32(p,v)
'''
MOCK = r'''
static MOCHA_BOARD board;
static ULONG mem[RegionCount][512];
static int cnf[RegionCount], report, line_no, wakes, lock_count, fail_bus_lock;
static const char *file_name; static char action; static ULONG field, requested;
static int irq_error, bad_fifo, rx, pending_rx, transfer, bus_busy, config_timeout, flush_timeout;
static int post_busy, oscillator_calls, first_bad_clock, stall_fifo, fifo_empty, amp_off_error, codec_off_error, health_error, pace_error;
static void check(int ok, const char *why) { if (!ok) { fprintf(stderr,"fixture: %s\n",why); exit(2); } }
static void address(PULONG p, int *r, ULONG *o) {
    uintptr_t delta = (uintptr_t)p-(uintptr_t)mem;
    check(delta<sizeof(mem) && delta%4==0,"MMIO range");
    *r=delta/sizeof(mem[0]); *o=delta%sizeof(mem[0]);
    check(*r!=Car || *o+4<=board.carBytes,"read/write outside mapped CAR");
}
static void event(int r, ULONG o, char rw, ULONG v) {
    if (report && (r==Car || r==GpioC || r==GpioN || r==GpioW))
        printf("E %s %d %c %d %u %c %u %u %u\n",file_name,line_no,action,r,o,rw,v,field,requested);
}
static ULONG read32(PULONG p) {
    int r; ULONG o,v=*p; address(p,&r,&o);
    if (r==Car && o==0x50 && first_bad_clock && !oscillator_calls++) v=0xf0000000;
    if (r==Bus) {
        if (o==0x1c) v=bus_busy ? 0x100:0;
        if (o==0x60) v=bad_fifo==1 ? 0 : bad_fifo==2 && transfer ? 0x90 : 0x80+(rx && pending_rx);
        if (o==0x54) { pending_rx=0; v=0x12345678; }
        if (o==0x68) v=irq_error<0 ? 0 : irq_error ? (ULONG)irq_error : 0x80;
        if (o==0x8c) v=config_timeout;
        if (o==0x5c) v=flush_timeout ? 3:0;
    }
    if (r==Apbif && o==4) v=stall_fifo ? 0x80000000u:0;
    if (r==Apbif && o==8) v=fifo_empty ? 0:0x08000000;
    event(r,o,'R',v); return v;
}
static void write32(PULONG p,ULONG v) {
    int r; ULONG o; address(p,&r,&o); event(r,o,'W',v);
    if (r==GpioN || r==GpioW || r==GpioC) { ULONG m=(v>>8)&0xff; cnf[r]=(cnf[r]&~m)|(v&m); }
    if (r==Bus && o==0x50) { transfer=1; pending_rx=rx; }
    if (r==Car) {
        if (post_busy && o==0x434) mem[DmaChannel][0]=0x80000000;
        switch(o) {
ALIAS_CASES
        }
    }
    if (r==DmaChannel && o==4) { *p &= ~v; return; }
    *p=v;
}
static void site(char a,const char *f,int l,ULONG m,ULONG v) { action=a; file_name=f; line_no=l; field=m; requested=v; }
static ULONG treg(MOCHA_BOARD *b, enum MOCHA_REGION r,ULONG o,const char *f,int l) {
    site('r',f,l,0,0); return Reg(b,r,o);
}
static void tput(MOCHA_BOARD *b,enum MOCHA_REGION r,ULONG o,ULONG v,const char *f,int l) {
    site('w',f,l,0,v); Put(b,r,o,v);
}
static void tbits(MOCHA_BOARD *b,enum MOCHA_REGION r,ULONG o,ULONG m,ULONG v,const char *f,int l) {
    site('b',f,l,m,v); Bits(b,r,o,m,v);
}
#define Reg(b,r,o) treg(b,r,o,__FILE__,__LINE__)
#define Put(b,r,o,v) tput(b,r,o,v,__FILE__,__LINE__)
#define Bits(b,r,o,m,v) tbits(b,r,o,m,v,__FILE__,__LINE__)
#define KeStallExecutionProcessor(us) ((void)(us))
#define KeAcquireInterruptSpinLock(irq) (0)
#define KeReleaseInterruptSpinLock(irq,irql) ((void)(irql))
#define KeReleaseMutex(...) ((void)0)
#define KeRemoveQueueDpc(...) ((void)0)
#define KeFlushQueuedDpcs() ((void)0)
#define KeInsertQueueDpc(...) ((void)0)
#define PsTerminateSystemThread(...) ((void)0)
static NTSTATUS KeWaitForSingleObject(void *p,int a,int b,int c,LARGE_INTEGER *t) {
    if (p==board.busLock) { if (fail_bus_lock) return STATUS_TIMEOUT; check(!lock_count,"double acquire"); lock_count=1; }
    if (p==&board.monitorWake) { if (wakes++) board.closing=1; return STATUS_TIMEOUT; }
    return STATUS_SUCCESS;
}
static void KeSetEvent(void *p,int a,int b) { if (p==board.busLock) { check(lock_count,"unlock without lock"); lock_count=0; } }
void MochaBusLeave(MOCHA_BOARD *b);
static NTSTATUS MochaParkPair(MOCHA_BOARD *b) { return STATUS_SUCCESS; }
static NTSTATUS MochaCodecOn(MOCHA_BOARD *b) { b->codecOn=1; b->touchedAmps=3; return STATUS_SUCCESS; }
static NTSTATUS MochaAmpsOff(MOCHA_BOARD *b) { if (amp_off_error) return STATUS_IO_DEVICE_ERROR; b->touchedAmps=0; return 0; }
static NTSTATUS MochaCodecOff(MOCHA_BOARD *b) { if (codec_off_error) return STATUS_IO_DEVICE_ERROR; b->codecOn=0; return 0; }
static NTSTATUS MochaAmpsMute(MOCHA_BOARD *b,BOOLEAN mute) { return 0; }
static NTSTATUS MochaAmpsCheck(MOCHA_BOARD *b) { return health_error ? STATUS_IO_DEVICE_ERROR:0; }
static NTSTATUS VerifyProgress(MOCHA_BOARD *b) { return pace_error ? STATUS_IO_TIMEOUT:0; }
static NTSTATUS MonitorProgress(MOCHA_BOARD *b) { return pace_error ? STATUS_IO_TIMEOUT:0; }
'''

DRIVER = r'''
#define C(o) mem[Car][(o)/4]
static const ULONG source_off[] = {0x1d8,0x3ec,0x3d0,0x49c,0x4a0};
static void reset(void) {
    memset(&board,0,sizeof(board)); memset(mem,0,sizeof(mem)); memset(cnf,0,sizeof(cnf));
    lock_count=wakes=fail_bus_lock=irq_error=bad_fifo=rx=pending_rx=transfer=bus_busy=0;
    config_timeout=flush_timeout=post_busy=oscillator_calls=first_bad_clock=0;
    stall_fifo=fifo_empty=amp_off_error=codec_off_error=health_error=pace_error=report=0;
    for (int r=0;r<RegionCount;r++) board.regs[r]=(PUCHAR)mem[r];
    for (int i=0;i<5;i++) C(source_off[i])=0x5a5a00a0u+i;
    for (int i=0;i<6;i++) mem[PinDap][i]=0x78900018u+i;
    mem[PmcOut][0]=0x90908000; C(0x124)=0xa5a61111; C(0x128)=0xa5a7000b;
    C(0x008)=0x8004; C(0x014)=0x8000; C(0x004)=0x40001000; C(0x010)=0x100;
    C(0x358)=0x1000400; C(0x360)=0x1000400;
    C(0x35c)=0x8000000; C(0x364)=0x8000000; C(0x62c)=0xcafe0020; C(0x630)=0xbabe000a;
    cnf[GpioN]=cnf[GpioW]=cnf[GpioC]=0xff;
    board.carBytes=0x560; board.busLock=&mem[Bus][0]; board.mdl=&board;
    board.period=192; board.bytes=384; board.notifyStride=1;
}
static void begin(const char *name) { printf("B %s\n",name); report=1; }
static void end(int got,int expected) {
    check(got==expected,"unexpected return code");
    check((C(0x008)&0x8000) && (C(0x014)&0x8000) && C(0x128)==0xa5a7000b,"I2C5 affected");
    check(C(0x35c)==0x8000000 && C(0x364)==0x8000000 && C(0x62c)==0xcafe0020 && C(0x630)==0xbabe000a && !C(0x2f4),"DFLL affected");
    check((C(0x010)&0x100) && !(C(4)&0x100),"GPIO gate/reset affected");
    printf("Z %d %u %u %u %u %u %u %u %u %u %d %d %d\n",got,board.state,board.started,
           board.running,board.socOn,board.codecOn,board.touchedAmps,board.routeSaved,board.fault,
           board.mclk,cnf[GpioC],cnf[GpioN],cnf[GpioW]); report=0;
}
static void running(void) { check(MochaBoardState(&board,3)==0 && board.running && !lock_count,"could not seed RUN"); }
static void finished(void) {
    check(!board.socOn && !board.codecOn && !board.touchedAmps && !board.started && !lock_count,"incomplete normal stop");
    for (int i=0;i<5;i++) check(C(source_off[i])==0x5a5a00a0u+(ULONG)i,"audio source restore");
    for (int i=0;i<6;i++) check(mem[PinDap][i]==0x78900018u+(ULONG)i,"DAP pad restore");
    check(mem[PmcOut][0]==0x90908000 && C(0x358)==0x1000400 && C(0x360)==0x1000400,"V/PMC restore");
    check((C(4)&I2S_BIT) && !(C(0x10)&I2S_BIT),"I2S0 restore");
    check((C(0x10)&0x1000) && !(C(4)&0x1000) && (C(0x14)&4) && !(C(8)&4),"I2C1 and APBDMA deliberately left up");
    check(C(0x124)==((0xa5a61111&~0xe000ffffu)|4) && cnf[GpioC]==0xcf && cnf[GpioN]==0xf0 && cnf[GpioW]==0xef,"residual I2C1/CNF configuration");
}
static void osc(void) {
    static const ULONG hz[16]={13000000,16800000,0,0,19200000,19200000,0,0,12000000,12000000,0,0,26000000,0,0,0};
    unsigned accepted[2]={0}, seen=0;
    reset();
    for (int wide=0;wide<2;wide++) for (int sel=0;sel<16;sel++) for (int ref=0;ref<4;ref++) for(int spare=0;spare<4;spare++) {
        ULONG expect=hz[sel]; int rf=sel==5?1:sel==9?2:0, sp=sel==5?1:sel==9?3:0;
        if (ref!=rf || (wide && spare!=sp)) expect=0;
        board.carBytes=wide ? 0x560:0x500; C(0x50)=((ULONG)sel<<28)|((ULONG)ref<<26); C(0x55c)=(ULONG)spare<<2;
        check(ClockM(&board)==expect,"ClockM truth table"); accepted[wide]+=(expect!=0); seen++;
    }
    printf("O %u %u %u\n",seen,accepted[0],accepted[1]);
}
int main(void) {
    UCHAR buf[4]={3}; int s;
    osc();
    reset(); begin("ks_acquire_pause_before_run"); s=MochaBoardState(&board,1); check(!s,"ACQUIRE"); end(MochaBoardState(&board,2),0);
    begin("run_cold_13mhz"); end(MochaBoardState(&board,3),0); check(board.running && !lock_count,"RUN");
    begin("run_duplicate"); end(MochaBoardState(&board,3),0);
    begin("pause_running"); end(MochaBoardState(&board,2),0); check(board.started && !board.running,"PAUSE");
    begin("resume_paused"); end(MochaBoardState(&board,3),0); check(board.running,"RESUME");
    begin("monitor_healthy"); Monitor(&board); end(0,0); check(!board.fault && !lock_count,"monitor");
    board.closing=0; begin("suspend_d3"); end(MochaBoardState(&board,4),0); finished();
    begin("d0_replay_to_run"); check(!MochaBoardState(&board,1) && !MochaBoardState(&board,2),"adapter replay"); end(MochaBoardState(&board,3),0);
    begin("stop"); end(MochaBoardState(&board,0),0); finished();
    reset(); begin("soc_off_already_off"); MochaSocOff(&board); end(0,0);
    reset(); board.carBytes=0x500; C(0x50)=0xc0000000; C(0x55c)=0xc; begin("run_26mhz_narrow_unverified_spare"); end(MochaBoardState(&board,3),0); check(board.mclk==13000000,"extern1 divider");
    reset(); C(0x50)=0x54000000; C(0x55c)=4; begin("run_38m4_div2"); end(MochaBoardState(&board,3),0); check(board.mclk==19200000,"38.4");
    reset(); C(0x50)=0x98000000; C(0x55c)=12; begin("run_48mhz_div4"); end(MochaBoardState(&board,3),0); check(board.mclk==12000000,"48");
    reset(); C(0x55c)=12; begin("bad_spare"); end(MochaSocAvailable(&board),-1);
    reset(); first_bad_clock=1; begin("changed_osc_across_soc_on_samples"); end(MochaSocOn(&board),-1);
    reset(); C(0x14)|=4; C(8)&=~4u; mem[DmaChannel][0]=0x80000000; begin("apbdma_active"); end(MochaSocAvailable(&board),-2);
    reset(); C(0x360)|=1<<11; C(0x358)&=~(1u<<11); mem[Apbif][0]=0x40000000; begin("apbif_active"); end(MochaSocAvailable(&board),-2);
    reset(); C(0x10)|=I2S_BIT; C(4)&=~I2S_BIT; mem[I2s][0]=0x80000000; begin("i2s_active"); end(MochaSocAvailable(&board),-2);
    reset(); mem[I2s][0]=mem[DmaChannel][0]=mem[Apbif][0]=0x80000000; begin("busy_bits_behind_gates"); end(MochaSocAvailable(&board),0);
    reset(); post_busy=1; begin("soc_on_late_busy_rollback"); end(MochaBoardState(&board,3),-2); finished();
    reset(); fail_bus_lock=1; begin("run_bus_lock_timeout"); end(MochaBoardState(&board,3),-2); check(!lock_count,"busy lock");
    reset(); bus_busy=1; begin("bus_busy_after_pins_and_alias_writes"); end(MochaBusEnter(&board),-2); check(!lock_count && cnf[GpioC]==0xcf,"bus not released");
    reset(); config_timeout=1; begin("bus_config_timeout"); end(MochaBusEnter(&board),-3); check(!lock_count,"bus config unlock");
    reset(); flush_timeout=1; begin("bus_flush_timeout"); end(MochaBusEnter(&board),-3); check(!lock_count,"bus flush unlock");
    reset(); lock_count=1; begin("packet_write_ok"); end(MochaBusPut(&board,0x34,1,buf,2),0);
    reset(); rx=lock_count=1; begin("packet_read_ok"); end(MochaBusGet(&board,0x34,1,buf,2),0); check(buf[0]==0x78 && buf[1]==0x56,"read return");
    reset(); lock_count=1; begin("packet_invalid_len"); end(MochaBusPut(&board,0x34,1,buf,0),-7);
    reset(); lock_count=1; bus_busy=1; begin("packet_already_busy"); end(MochaBusPut(&board,0x34,1,buf,2),-2);
    reset(); lock_count=1; bad_fifo=1; begin("packet_fifo_not_ready"); end(MochaBusPut(&board,0x34,1,buf,2),-8);
    reset(); lock_count=1; irq_error=8; begin("packet_nack_recover"); end(MochaBusPut(&board,0x34,1,buf,2),-5);
    reset(); lock_count=1; irq_error=4; begin("packet_other_irq_recover"); end(MochaBusGet(&board,0x34,1,buf,2),-4);
    reset(); lock_count=1; bad_fifo=2; begin("packet_bad_count_recover"); end(MochaBusPut(&board,0x34,1,buf,2),-6);
    reset(); lock_count=1; irq_error=-1; begin("packet_timeout_recover"); end(MochaBusPut(&board,0x34,1,buf,2),-3);
    reset(); lock_count=1; irq_error=8; config_timeout=1; begin("packet_recovery_setup_failure_ignored"); end(MochaBusPut(&board,0x34,1,buf,2),-5);
    reset(); stall_fifo=1; begin("engine_reset_timeout"); end(MochaBoardState(&board,3),-3); finished();
    reset(); fifo_empty=1; begin("engine_missing_fifo"); end(MochaBoardState(&board,3),-9); finished();
    reset(); pace_error=1; begin("run_bad_pacing"); end(MochaBoardState(&board,3),-3); finished();
    reset(); running(); health_error=1; begin("monitor_amp_fault"); Monitor(&board); end(0,0); check(board.fault,"monitor health latch"); finished();
    reset(); running(); pace_error=1; begin("monitor_bad_pacing"); Monitor(&board); end(0,0); check(board.fault,"monitor pacing latch"); finished();
    reset(); running(); amp_off_error=1; begin("cannot_verify_amp_off"); end(MochaBoardState(&board,4),-4); check(board.socOn && board.codecOn && board.touchedAmps && !board.started,"retained uncertain amp clocks");
    reset(); running(); codec_off_error=1; begin("cannot_verify_codec_off"); end(MochaBoardState(&board,4),-4); check(board.socOn && board.codecOn && !board.touchedAmps && !board.started,"retained codec clocks");
    reset(); running(); fail_bus_lock=1; begin("stop_no_bus_lock"); end(MochaBoardState(&board,0),-2); check(board.socOn && !board.started,"failed lock retention");
    reset(); board.mdl=NULL; begin("no_mdl"); end(MochaBoardState(&board,3),-11);
    reset(); board.fault=1; begin("latched_run"); end(MochaBoardState(&board,3),-4);
    reset(); board.fault=1; begin("latched_suspend"); end(MochaBoardState(&board,4),-4); check(board.fault,"D3 latch");
    return 0;
}
'''


def native(work,text,funcs,clocks,sites):
    def section(path, a, z):
        return '#line %d "%s"\n' % (a,path) + '\n'.join(text[path].splitlines()[a-1:z]) + '\n'
    aliases = {}
    for clk in clocks.values():
        regs = clk['registers']
        for k,v in regs.items():
            bank,op = k.split('_')
            if op != 'status':
                aliases[v] = (regs[bank+'_status'], op)
    switch = '\n'.join('case %d: mem[Car][%d] %s; return;' % (a,b//4,'|= v' if op=='set' else '&= ~v')
                       for a,(b,op) in sorted(aliases.items()))
    selected = ('ProgramNext','Advance','Drain','Sample','StartEngine','PauseEngine','ResumeEngine','StopEngine','Quiesce','Latch','Monitor','MochaBoardState')
    code = ABI + section(HD,5,49) + section(HD,56,56) + MOCK.replace('ALIAS_CASES',switch)
    code += section(TG,3,len(text[TG].splitlines())) + section(SP+'ring.h',2,33) + section(BD,6,10)
    for f in selected:
        path,a,z,_=funcs[f]; code += section(path,a,z)
    code += '\n#line 1 "fixture.c"\n' + DRIVER
    (work/'trace.c').write_text(code,encoding='utf-8')
    cmd = ['cc','-std=c11','-O0','-Wall','-Wextra','-Werror','-Wno-unused-parameter','trace.c','-o','trace']
    def run(argv):
        proc = subprocess.run(argv,cwd=work,capture_output=True,text=True,timeout=45)
        need(proc.returncode==0, 'Native command failed: '+argv[0]+'\n'+proc.stderr+'\n'+proc.stdout[-500:])
        return proc.stdout
    run(cmd)
    output = run(['./trace']); cases = {}; osc = None; case = None; matched=set()
    index = {(s['path'],s['line'],s['offset']):s for s in sites}
    for ln in output.splitlines():
        words=ln.split(); tag=words.pop(0)
        if tag=='B':
            name=words[0]; need(name not in cases,'duplicate native case'); case=cases[name]={'events':[]}
        elif tag=='Z':
            case['result']=dict(zip(('status','ks_state','started','running','soc_on','codec_on','amp_mask','route_saved','fault','mclk_hz','cnf_pc','cnf_pn','cnf_pw'),map(int,words)))
        elif tag=='O':
            osc=dict(zip(('cases','accepted_without_spare_read','accepted_with_spare_read'),map(int,words)))
        elif tag=='E':
            path,line,op,region,off,rw,value,mask,request=words
            n,region,off,value,mask,request=map(int,(line,region,off,value,mask,request))
            if region==0:
                key=(path,n,off); need(key in index, 'unclassified native CAR access at '+str(key)); matched.add(key)
                s=index[key]; need(op=={'Reg':'r','Put':'w','Bits':'b'}[s['helper']],'MMIO primitive disagreement')
                if op=='b': need(mask==s['target_mask'],'wrong native RMW field')
                if op=='w': need(rw=='W' and not value & ~s['target_mask'], 'alias wrote outside OEM mask')
            case['events'].append([path,n,op,region,off,rw,value,mask,request])
        else: raise ValueError('Unknown native output: '+tag)
    need(matched==set(index),'unexercised original CAR sites: '+str(sorted(set(index)-matched)))
    need(osc=={'cases':512,'accepted_without_spare_read':28,'accepted_with_spare_read':7}, 'oscillator coverage')
    return {'compile':cmd,'memory':'synthetic 32-bit ULONG registers, T124 W1 alias side effects and masked CNF; no hardware reads',
            'verbatim_extracted': [line_src(HD,5,49),line_src(HD,56),line_src(TG,3,225),line_src(SP+'ring.h',2,33),line_src(BD,6,10)] +
                 [line_src(*funcs[f][:3]) for f in selected],
            'stubbed':'WDK synchronization/time/interrupts, codec/amp calls, pacing and monitor clock; D0 replay inputs reproduce the adapter loop, not a compiled Windows callback',
            'event_columns':['original_path','line','call r=Reg/w=Put/b=Bits','region 0=CAR 4=GpioN 5=GpioW 6=GpioC','byte_offset','32-bit R/W','word_on_bus','RMW field or 0','requested value or 0 for Reg'],
            'status':'fixture integers, not Windows NTSTATUS numbers; zero is success',
            'clock_m_truth_table':osc,'traced_car_sites':len(matched),'cases':cases}


def ownership(text, clocks, sites):
    base = 0x60006000
    words = sorted({s['offset'] for s in sites})
    used = {w:[s for s in sites if s['offset']==w] for w in words}
    def against(regs):
        rows=[]
        for w,(name,mask) in sorted(regs.items()):
            refs=used.get(w,[]); m=0
            for s in refs: m|=s['target_mask']
            rows.append({'offset':w,'physical':base+w,'field':name,'reference_mask':mask,
                         'in_audio_0x500':w+4<=0x500,'in_optional_0x560':w+4<=0x560,
                         'same_word':bool(refs),'audio_target_mask':m,'same_bits':m&mask,
                         'audio_operations':sorted({s['operation'] for s in refs})})
        return rows
    def controls(clkname):
        d=clocks[clkname]
        return {off:(kind,d['mask']) for kind,off in d['registers'].items()}
    i2c=controls('i2c5')
    i2c[clocks['i2c5']['source_offset']]=('i2c5 mux / U16 divider',0xe000ffff)
    i2c_rows=against(i2c)
    shared=[r for r in i2c_rows if r['same_word']]
    need([r['offset'] for r in shared]==[8,0x14,0x30c,0x328] and
         all(r['audio_target_mask']==4 and r['reference_mask']==0x8000 and not r['same_bits'] for r in shared), 'I2C5 address vs bit collision')
    need(all(r['in_audio_0x500'] for r in i2c_rows),'I2C5 mapping overlap')
    dfll=controls('cl_dvfs_ref')
    for name in ('cl_dvfs_ref','cl_dvfs_soc'):
        dfll[clocks[name]['source_offset']]=(name+' mux / U7.1 divider',0xe00000ff)
    dfll[0x2f4]=('DVCO reset',1)
    dfll_rows=against(dfll)
    need(not any(r['same_word'] for r in dfll_rows),'direct DFLL address alias')
    # GPIO id 8 in the T124 boot enum; first eight entries are ids 0..7.
    need(re.search(r'/\* 8 \*/\s*PERIPH_ID_GPIO,',text[UC]),'T124 GPIO enum changed')
    gpio_regs={off:(kind,1<<8) for kind,off in clocks['i2c1']['registers'].items()}
    gpio_rows=against(gpio_regs)
    need(not any(r['same_bits'] for r in gpio_rows),'GPIO CAR bit was touched')
    return {'car_base':base,'audio_offsets':words,'i2c5':i2c_rows,'dfll_dedicated':dfll_rows,
            'dfll_i2c_dependency':'The OEM tegra_cl_dvfs/i2c lookup aliases i2c5. For that dependency reuse the i2c5 rows, not cl_dvfs_ref or cl_dvfs_soc. The host controller aperture and the integrated DFLL I2C aperture are not synonyms.',
            'gpio_l_bit8':gpio_rows,'whole_word_vs_bits':'Normal reads fetch all 32 bits (including I2C5 on H status); only the displayed masks enter predicates. W1 set/clear aliases take a mask without a read; masked source updates are full-word, non-atomic read/modify/write. An overlapping aperture is not a write to each included register.',
            'oem_evidence':[line_src(CLK,51,106),line_src(CLK,713,725),line_src(CLK,163,165),line_src(CLK,4320,4346),
                 line_src(CLK,590,591),line_src(CLK,4051,4055),line_src(CLK,6643,6648),line_src(CLK,7982),line_src(CLK,8032,8033),line_src(CLK,8325),
                 line_src(DVFS,1433,1449),line_src(DVFS,1457,1464),line_src(DVFS,1875,1879)],
            'corroboration':[line_src(BIND,6,15),line_src(BIND,180),line_src(BIND,294,295),line_src(DT,526,538),line_src(DT,981,993),line_src(UC,53,68),line_src(CPU,187,200),line_src(CPU,219,226)]}


def pads_and_resources(text):
    enum=re.search(r'enum MOCHA_REGION\s*\{([^}]+)\}',text[HD],re.S)[1]
    regions=[x.strip() for x in enum.strip().split(',')][:-1]
    arr=re.search(r'\bresources\[RegionCount\]\s*=\s*\{(.*?)\};',text[BD],re.S)[1]
    values=[(int(a,0),int(n,0)) for a,n in re.findall(r'\{(0x\w+),(0x\w+|\d+)\}',arr)]
    asl=[(int(a,0),int(n,0)) for a,n in re.findall(r'Memory32Fixed \(ReadWrite, (0x\w+), (0x\w+)\)',text[SP+'AUD0.asl'])]
    need(len(regions)==len(values)==13 and values==asl,'resource list vs original AUD0 ASL')
    regs=dict(zip(regions,values))
    bank=re.search(r'struct gpio_ctlr_bank\s*\{([^}]+)\}',text[UG],re.S)[1]
    members=re.findall(r'uint (\w+)\[TEGRA_GPIO_PORTS\]',bank)
    stride=len(members)*4*4; masked=members.index('gpio_masked_config')*4*4
    gpio_base=int(re.search(r'gpio: gpio@(\w+)',text[DT])[1],16)
    gout={}
    for reg,tag in [('GpioC','PC'),('GpioN','PN'),('GpioW','PW')]:
        bits=[4,5] if tag=='PC' else [0,1,2,3] if tag=='PN' else [4]
        nums=[int(re.search(r'^#define\s+TEGRA_GPIO_'+tag+str(n)+r'\s+(\d+)',text[PINS],re.M)[1]) for n in bits]
        addrs={gpio_base+(n//32)*stride+((n//8)%4)*4+masked for n in nums}
        addr,size=regs[reg]; val=int(re.search(r'Put\(b, '+reg+r', 0, (0x\w+)\)',text[TG])[1],16)
        mask=sum(1<<(n%8) for n in nums)
        need(addrs=={addr} and size==4 and val==mask<<8,'masked GPIO address/value '+reg)
        gout[reg]=dict(names=[tag+str(n) for n in bits],gpio_numbers=nums,masked_cnf_address=addr,
                       write=val,affected_bits=mask,mode='SFIO (data 0 for selected bits)',
                       saved_by_driver=False,restored_by_driver=False)
    return {'memory':{name:{'raw_base':a,'min_bytes':n} for name,(a,n) in regs.items()},'gpio_writes':gout,
            'gpio_layout':{'bank_bytes':stride,'masked_cnf_offset':masked,'ports_per_bank':4,'pins_per_port':8},
            'resource_contract':'MapResources matches raw bases and validates paired translated memory descriptor type/length before mapping that translated base. Both lengths must reach 0x560 for the extra 0x55c clock read, else it maps 0x500. The original ASL publishes 0x500. Memory32Fixed(ReadWrite) is not a lease on the clock/reset bits. Exclusive in this ASL applies to IRQ 136. MapResources does not test ShareDisposition, D0/aliveness beyond PnP, or firmware handoff.',
            'gpio_clock':'T124 boot code enables GPIO and takes it out of reset (CAR L bit 8). The audio code checks/changes neither bit; CNF writes rely on inherited live GPIO. These GPIO MMIO addresses are not CAR. The local DT GPIO node naming no clocks does not prove the hardware lacks one.',
            'pad_check':'The original RMWs select func 0 on DAP1 FS/DIN/DOUT/SCLK = I2S0; MCLK1 = EXTPERIPH1; GEN1 I2C = I2C1. The quartet writes input enabled except DOUT, and clears tristate even on DAP1 inputs. The existing factory-DTB verifier expects tristate=1 on all four DAP1 pads; do not describe live configuration as restoring/replaying factory pin policy. DAP pad fields are saved/restored on SocOff; I2C pads and all three masked CNF words are not. No electrical behavior measured.',
            'evidence':[line_src(HD,5,8),line_src(BD,14,46),line_src(SP+'AUD0.asl',12,27),line_src(TG,50,60),line_src(TG,111,116),line_src(TG,129,141),
                        line_src(UG,11,40),line_src(GPCTL,25,26),line_src(GPCTL,42,56),line_src(PINS,46,47),line_src(PINS,130,133),line_src(PINS,206),line_src(DT,328,344),
                        line_src(MUX,131,132),line_src(MUX,235,240),line_src(PMCTL,104),line_src(PMCTL,130),line_src(PMCTL,212,217),line_src(SP+'verify.py',67,79)]}


def lifecycle(text):
    path=WIN+'adapter.cpp'; cpp=text[path].splitlines(); stream=WIN+'stream.cpp'
    external={}
    for src in (path,stream):
        edges={}
        for i,line in enumerate(text[src].splitlines(),1):
            body=line.split('{',1)[-1] if '{' in line else line
            m=re.search(r'\b(MochaBoard(?:Open|State|Alloc|Free|Close)|(?:adapter->)(?:State|Free|Disconnect)|CloseIfIdle|FreeAudioBuffer)\(',body)
            if m: edges.setdefault(m[1],[]).append(i)
        external[src]=edges
    need(any('PsCreateSystemThread' in x and 'Monitor,b' in x for x in text[BD].splitlines()),'monitor registration')
    need('PowerDeviceD0' in cpp[48] and 'desired' in cpp[57],'adapter D0 replay changed')
    return {'external_call_sites':external,'backend_monitor_callback':line_src(BD,477),'path_notes':[
        [line_src(path,156,183),'PnP StartDevice -> BoardOpen, map+connect IRQ and start monitor. Successful open alone is not RUN and does not call SocOn. Open/install failure, STOP/REMOVE/SURPRISE, adapter destructor and close-if-idle may enter cleanup.'],
        [line_src(path,37,61),'Disconnect -> STOP when powered. Suspend -> Quiesce; D0 replays ACQUIRE through desired, fresh RUN only if desired RUN and allowed. Failures can suspend again.'],
        [line_src(stream,40,73),'Stream state, destruction, and both free-buffer APIs reach adapter State/Free. Allocate failure after an invalid returned MDL also invokes BoardFree (adapter.cpp:74).'],
        [line_src(BD,338,383),'STOP/SUSPEND -> Quiesce; latched, duplicate, missing-MDL and idle non-RUN branches. Fresh RUN: bus -> preflight -> park amps -> SocOn/recheck -> codec -> StartEngine -> pace -> unmute. PAUSE with active engine and resumed RUN both enter bus setup; ResumeEngine itself has no CAR access.'],
        [line_src(BD,277,337),'Monitor (500ms while RUN) periodically enters I2C1, checks amps, quiesces on faults. Quiesce may acquire bus; retargets I2S0 to CLK_M only when SoC on, amps verified off, codec on, bus held. SocOff only once codec off. Failures may intentionally keep audio clocks running; no unconditional rollback.'],
        [line_src(BD,420,436),'Matching MDL free quiesces. Open failure invokes Close, and Close can call Free and/or Quiesce if connected (board.c:480-508).'],
        [line_src(CD,8,29),'Codec/amp helpers can reach Transfer via Get/Put wrappers, including DSP Patch and RPC directly. Transfer errors after starting a packet assert I2C1 reset then call BusSetup under the I2C1 lock; result of recovery setup discarded. Invalid length, preexisting busy or non-ready FIFO return before reset. See transitive graph for every original backend callsite.']]}


def measure(workdir: Path) -> dict:
    """Offline, deterministic report for the pinned ORIGINAL (not candidate) driver."""
    text,info=inputs(); funcs=definitions(text); clocks=oem(text); sites,graph=inventory(funcs,clocks)
    coll=ownership(text,clocks,sites); pads=pads_and_resources(text)
    workdir=Path(workdir); workdir.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='audio-car-',dir=workdir) as temp:
        trace=native(Path(temp),text,funcs,clocks,sites)
    # Assert CAR write subsequences independently of the mocks' final state.
    def writes(name):
        return [(e[4],e[6]) for e in trace['cases'][name]['events'] if e[3]==0 and e[5]=='W']
    sig=lambda name:[off for off,_ in writes(name)]
    need(sig('run_cold_13mhz')==[0x320,0x304,0x124,0x3ec,0x3d0,0x1d8,0x320,0x328,0x440,0x304,0x30c,0x434,0x4a0,0x49c,0x1d8], 'cold RUN order')
    for n in ('pause_running','resume_paused','monitor_healthy','cannot_verify_amp_off'):
        need(sig(n)==[0x320,0x304,0x124], 'I2C1-only CAR writes: '+n)
    for n in ('packet_nack_recover','packet_other_irq_recover','packet_bad_count_recover','packet_timeout_recover','packet_recovery_setup_failure_ignored'):
        need(sig(n)==[0x300,0x320,0x304,0x124] and writes(n)[0][1]==1<<12,'packet recovery: '+n)
    need(sig('bus_busy_after_pins_and_alias_writes')==[0x320,0x304] and not writes('run_bus_lock_timeout'), 'bus ownership guard order')
    need(sig('stop')==[0x320,0x304,0x124,0x1d8,0x1d8,0x300,0x430,0x1d8,0x49c,0x4a0,0x3d0,0x3ec,0x324,0x444], 'stop order')
    return {'schema':'mocha.audio.original-car-source.v1','scope':'Offline pinned source plus native host fixture only. Not proof of compiled/shipped binary equivalence, translated mappings at runtime, exclusive ownership, synchronization with other consumers, real clock rates, electrical safety, power sequencing, or a working speaker. No target or VM execution.',
        'paths_relative_to':'mocha-uefi','inputs':info,'oem_clocks':clocks,'car_sites':sites,'backend_transitive_callers':graph,
        'lifecycle':lifecycle(text),'collisions':coll,'pins_and_resources':pads,'native':trace,
        'interpretation':[
            [line_src(TG,6,33),'OSC_CTRL 31:28 selects crystal, 27:26 selects PLL reference divider. CLK_M divide at SPARE_REG 3:2 is checked only if both resources extend to 0x560. No OSC/SPARE writes. A narrow mapping cannot verify this divisor. Busy preflight gates peripheral reads on clock enabled/reset clear: CH0, APBIF0, I2S0 only; not a global owner reservation.'],
            [line_src(TG,38,86),'SOC startup programs EXTERN1=CLK_M, divides 26MHz by 2; PMC CLK_OUT1 uses bits 7:6 and 2 (outside CAR). D_AUDIO selects CLK_M (OEM 0xc000 shifted 16), /2 only when CLK_M >13MHz. I2S0 initially selects CLK_M (6). Enables I2S0 L30, APBDMA H2, D_AUDIO/APBIF/AUDIO0_2X/EXTERN1 V10/11/17/24, then deasserts corresponding resets except no-reset AUDIO0_2X. No enable/clear of GPIO L8.'],
            [line_src(BD,138,146),'DAP1 is peripheral I2S0 at 0x70301000, CAR source 0x1d8 id30; I2S1 source 0x100 id11 is a different instance. At StartEngine, AUDIO0 sync mux 0x4a0[3:0]=1 I2S0_SYNC and [4]=0 enables it. AUDIO0_2X 0x49c[24]=1 selects 1x, not a clock gate. Its separate gate is V17; V24 is EXTERN1. I2S0 switches to mux selector 2=AUDIO0_2X. D_AUDIO is the shared AHUB clock id106, not AUDIO0_SYNC or AUDIO0_2X; APBIF is separate id107.'],
            [line_src(TG,88,118),'SocOff restores only selected saved fields (including PmcOut/pads, optional route); gate-clear masks exclude inherited-on L/V bits and reset-set masks include only initial resets. APBDMA H2 is never reasserted or disabled. The CH0 idle check does not cover other DMA channels. D_AUDIO, shared doubler, PMC and DAP snapshots/RMWs do not pin those resources against other consumers.'],
            [line_src(TG,129,169),'I2C1 gate on and reset clear precede the controller busy test; bus pads/CNF change first. Source 0x124 selects PLLP (0), U16 divider 4, not I2C5 at 0x128. No I2C1 clock/pin snapshot/restore; the named synchronization event in BoardOpen is a convention among cooperating I2C1 clients, not a common CAR lock or other-OS-client grant.'],
            [line_src(CLK,8325),'I2C5 is both the Tegra12 I2C host clock id47 and an OEM clock-framework alias for the DFLL I2C interface, not proof of runtime PMIC traffic. Dedicated DFLL SOC/REF share hardware id155 W27 with distinct 0x630/0x62c sources. Logical binding IDs 265/264 are NOT bank bit numbers.'],
            [line_src(CLK,4420,4470),'The OEM clock layer serializes and refcounts shared gates; direct driver SET/CLR bypass that protocol. W1 aliases avoid read-modify-write of unrelated bank bits, not concurrent changes to the same bits. A board owner/handoff and lifetime/power serialization are separate requirements.'],
        ],'selector_evidence':[line_src(CLK,108,125),line_src(CLK,140,147),line_src(CLK,174,175),line_src(CLK,5212,5255),line_src(CLK,5269,5294),line_src(CLK,6846,6897),line_src(CLK,6905,6939),line_src(CLK,7337,7341),line_src(CLK,7359,7365),line_src(CLK,7815,7832)]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json',action='store_true',help='print the complete deterministic report')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-original-') as temp:
        result=measure(Path(temp))
    if args.json:
        print(json.dumps(result,sort_keys=True,indent=2))
    else:
        n=result['native']; shared=[hex(r['offset']) for r in result['collisions']['i2c5'] if r['same_word']]
        print('PASS: %d native CAR sites, %d lifecycle/fault cases, %d oscillator inputs. I2C5 shared words %s; no targeted bit overlap.' %
              (n['traced_car_sites'],len(n['cases']),n['clock_m_truth_table']['cases'],', '.join(shared)))


if __name__=='__main__':
    main()


