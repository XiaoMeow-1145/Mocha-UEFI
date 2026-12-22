#!/usr/bin/env python3
"""Transient, diskless, three-vCPU QEMU virt regression of the pinned .park section."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FW = ROOT/'build/windows-triad-r7/cpu-handoff'
TOOLS = ROOT/'.deps/sysroot/usr'
QROOT = ROOT/'.deps/qemu/sysroot/usr'
QEMU = QROOT/'bin/qemu-system-arm'
PAGE, SHARED = 0x41001000, 0x41000000
ARM1, RDY1, GONE = 0x314d5241, 0x31594452, 0x454e4f47
WAIT, ROM_BASE = 0x8cc, 0


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def environment(w, lib):
    return {'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(w),'TMPDIR':str(w),
            'XDG_RUNTIME_DIR':str(w),'XDG_CACHE_HOME':str(w),'XDG_CONFIG_HOME':str(w),
            'LD_LIBRARY_PATH':str(lib/'lib/x86_64-linux-gnu')}


def build(w):
    env=environment(w,TOOLS)
    def tool(name,*args):
        cmd=[str(TOOLS/('bin/arm-linux-gnueabihf-'+name)),*map(str,args)]
        r=subprocess.run(cmd,cwd=w,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
        check(r.returncode==0,str(cmd)+': '+r.stdout)
        return r.stdout
    elf=FW/'resident.elf'
    check(digest(elf)=='114698a168cc2980818ec6f5719535da94468c231090bbc177276e67e30cbd92','resident ELF changed')
    check(digest(FW/'resident.bin')=='5baedc5ef1cb9936978b4d3bd18ca07e52c12d1a34ec0325af8b3999fca42f95','resident binary changed')
    tool('objcopy','-O','binary','-j','.park',elf,'park.bin')
    park=(w/'park.bin').read_bytes()
    check(0 < len(park) <= 0x300 and len(park)%4==0 and (FW/'resident.bin').read_bytes().startswith(park),'bad .park extraction')
    check(len(park)==508 and hashlib.sha256(park).hexdigest()=='043bd70a825d914706e9d4636fa6ec2e597aca6e8633c2009229969f71dc5534','unexpected linked .park')
    check(park[WAIT-0x800:WAIT-0x800+4]==bytes.fromhex('03f020e3'),'expected ARM WFI')
    tool('as','-mcpu=cortex-a15','-o','fixture.o',HERE/'fixture.S')
    tool('ld.bfd','--fatal-warnings','-Ttext',hex(ROM_BASE),'--no-undefined','-e','_start','-o','fixture.elf','fixture.o')
    nm={n:int(a,16) for a,_,n in [s.split() for s in tool('nm','--defined-only','-n','fixture.elf').splitlines() if len(s.split())==3]}
    tool('objcopy','-O','binary','-j','.text','fixture.elf','fixture.bin')
    check(nm['_start']==0 and nm['park_size']==len(park) and (w/'fixture.bin').read_bytes()[nm['park_copy']:]==park,'fixture code not exact')
    print('resident .park bytes=%d sha256=%s; WFI at page+%#x'%(len(park),hashlib.sha256(park).hexdigest(),WAIT))
    return nm


class Qmp:
    def __init__(self, proc, control):
        self.control=control
        self.p=proc
        self.buf=b''
        self.seq=0
        check('QMP' in self.read(),'QMP greeting missing')
        self.cmd('qmp_capabilities')

    def read(self):
        until=time.monotonic()+5
        while b'\n' not in self.buf:
            ready=select.select([self.p.stdout],[],[],max(0,until-time.monotonic()))[0]
            check(ready,'QMP response timed out')
            chunk=os.read(self.p.stdout.fileno(),65536)
            check(chunk,'end of QMP stream')
            self.buf+=chunk
        line,self.buf=self.buf.split(b'\n',1)
        return json.loads(line)

    def cmd(self, name, **args):
        self.seq+=1
        self.p.stdin.write((json.dumps({'execute':name,'arguments':args,'id':self.seq})+'\n').encode())
        self.p.stdin.flush()
        while True:
            msg=self.read()
            if msg.get('id')!=self.seq:
                continue
            check('error' not in msg,str(msg))
            return msg['return']

    def hmp(self,text,cpu=None):
        args={'command-line':text}
        if cpu is not None: args['cpu-index']=cpu
        return self.cmd('human-monitor-command',**args)

    def words(self,addr,n):
        dump=self.hmp('xp /%dwx %#x'%(n,addr))
        words=[int(x,16) for line in dump.splitlines() if ':' in line for x in re.findall(r'0x([0-9a-fA-F]+)',line.split(':',1)[1])]
        check(len(words)==n,'bad memory snapshot: '+dump)
        return words

    def pc(self,cpu):
        regs=self.hmp('info registers',cpu)
        m=re.search(r'\bR15=([0-9a-fA-F]+)',regs)
        check(m,'no A32 PC: '+regs)
        return int(m[1],16)

    def get(self):
        return {'state':self.words(PAGE+0xf20,6),'shared':self.words(SHARED,9),
                'slot':self.words(PAGE,4),'pc':self.pc(1)}

    def await_state(self, pred, why):
        until=time.monotonic()+4
        while True:
            s=self.get()
            if pred(s): return s
            if time.monotonic()>=until:
                raise RuntimeError('%s; last snapshot=%s; vCPU PCs=%s'%(why,s,[hex(self.pc(i)) for i in range(3)]))
            time.sleep(.01)

    def uart(self,ch):
        count=self.words(SHARED+16,1)[0]
        check(os.write(self.control,ch.encode())==1,'guest control FIFO write')
        self.await_state(lambda s:s['shared'][4]==count+1 and s['shared'][5]==ord(ch),'BSP did not complete '+ch)


@contextlib.contextmanager
def guest(w,name):
    trace=w/(name+'.trace')
    err=w/(name+'.console')
    env=environment(w,QROOT)
    fifo=w/(name+'.control')
    for ext in ('.in','.out'):
        os.mkfifo(str(fifo)+ext,0o600)
    args=[QEMU,'-no-user-config','-nodefaults','-machine','virt,gic-version=2,secure=on,virtualization=off,highmem=off',
          '-accel','tcg,thread=multi','-cpu','cortex-a15','-smp','3','-m','32M','-display','none',
          '-monitor','none','-nic','none','-chardev','pipe,id=control,path='+str(fifo),'-serial','chardev:control',
          '-bios',w/'fixture.bin','-S','-qmp','stdio','-no-reboot','-D',trace,'-trace','events='+str(w/'events')]
    with err.open('wb') as log, os.fdopen(os.open(str(fifo)+'.in',os.O_RDWR|os.O_NONBLOCK),'wb',buffering=0) as writer:
        p=subprocess.Popen(list(map(str,args)),cwd=w,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,bufsize=0)
        q=None
        try:
            q=Qmp(p,writer.fileno())
            devices=q.cmd('query-block')
            check(not devices,'unexpected guest block device: '+str(devices))
            check(len(q.cmd('query-cpus-fast'))==3,'fixture requires three vCPUs')
            check(q.words(SHARED,9)==[0]*9 and q.words(PAGE,4)==[0]*4,'control RAM not cold')
            q.cmd('cont')
            yield q,trace
            q.cmd('quit')
            check(p.wait(timeout=3)==0,'QEMU exit code '+str(p.returncode))
        except BaseException:
            log.flush()
            tail=trace.read_text(errors='replace')[-3200:] if trace.exists() else ''
            print('QEMU diagnostics:',err.read_text(errors='replace')[-1800:],tail,flush=True)
            raise
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=5)
            p.stdin.close()
            p.stdout.close()
            check(p.poll() is not None,'child not reaped')


def trace_events(text):
    events=[]
    for line in text.rpartition('\n')[0].splitlines():
        m=re.fullmatch(r'gic_dist_write dist write at 0x00000f00 size 4: (0x[0-9a-f]+)',line)
        if m: events.append(('SGIR',int(m[1],16))); continue
        m=re.fullmatch(r'gic_acknowledge_irq cpu 1 acknowledged irq (\d+)',line)
        if m: events.append(('ACK',int(m[1]))); continue
        m=re.fullmatch(r'gic_cpu_(read|write) cpu 1 iface (?:read|write) at (0x[0-9a-f]+):? (0x[0-9a-f]+)',line)
        if m:
            key={('read',0x18):'HPPIR',('read',0xc):'IAR',('write',0x10):'EOIR'}.get((m[1],int(m[2],16)))
            if key: events.append((key,int(m[3],16)))
    return events


def expect_irqs(path,tokens):
    # Independent GIC device trace. Never send the next command until the previous EOI.
    expected=[]
    for tok in tokens:
        n=tok&15
        expected.extend([('SGIR',0x20000|n),('HPPIR',n),('ACK',n),('IAR',tok),('EOIR',tok)])
    deadline=time.monotonic()+3
    while True:
        seen=trace_events(path.read_text())
        check(seen==expected[:len(seen)],'out-of-order GICv2 trace: '+repr(seen))
        if seen==expected: return
        check(time.monotonic()<deadline,'incomplete GICv2 trace; saw '+repr(seen)+' expected '+repr(expected))
        time.sleep(.005)


def one_run(w,name,nm,premature=False):
    during=[]
    tokens=[]
    with guest(w,name) as (q,trace):
        def command(ch,token=None):
            q.uart(ch)
            if token is not None: tokens.append(token)
            expect_irqs(trace,tokens)
        def parked(s,state):
            return s['state'][0]==state and s['pc']==PAGE+WAIT+4
        def observe(state,desc):
            s=q.await_state(lambda x:parked(x,state),desc)
            check(s['state'][1]==0x3242 and s['state'][2]&0xffffff==1 and s['state'][3:]==[1,PAGE,PAGE+WAIT],desc+': receipt identity')
            during.append((desc,hex(s['state'][0]),hex(s['pc'])))
            return s
        s=observe(ARM1,'cold')
        s=q.await_state(lambda x:parked(x,ARM1) and x['shared'][1:3]==[0x02020202,0x04040404],'both banked interfaces')
        check(s['slot']==[0xffffffff,0,0,0],'initial slot')
        ref=(w/'park.bin').read_bytes()
        check(struct.pack('<%dI'%(len(ref)//4),*q.words(PAGE+0x800,len(ref)//4))==ref,'guest RAM .park != pinned bytes')
        command('s',0x005)
        observe(ARM1,'wrong sender')
        command('n',0x806)
        observe(ARM1,'wrong number')
        if premature:
            command('a')
            observe(ARM1,'prefilled without interrupt')
            command('q',0x805)
            s=q.await_state(lambda x:x['state'][0]==0x4c494146,'early mailbox must invalidate qualification')
            check(not s['shared'][6] and s['slot'][2]!=0,'FAIL jumped or acknowledged')
            during.append(('prefilled, expected SGI','FAIL','no target'))
        else:
            command('q',0x805)
            observe(RDY1,'qualified')
            command('i',0x009)
            s=observe(RDY1,'wrong processor ID')
            check(s['slot']==[2,0,nm['arm_target'],0] and not s['shared'][6],'wrong ID consumed')
            command('t' if name=='thumb' else 'a')
            s=observe(RDY1,'valid address, no interrupt')
            target=nm['thumb_target']|1 if name=='thumb' else nm['arm_target']
            check(s['slot']==[1,0,target,0] and not s['shared'][6],'write itself woke AP')
            command('p')
            observe(RDY1,'BSP progressed, AP still asleep')
            # The source token qualifies ARM1; after RDY1, other SGIs also poll the OS slot.
            if name=='bsp-final': command('s',0x005)
            else: command('q',0x805)
            expected=ord('T' if name=='thumb' else 'A')
            s=q.await_state(lambda x:x['state'][0]==GONE and x['shared'][6]==expected,'second SGI did not reach target')
            check(s['slot']==[1,0,0,0] and s['shared'][7]==PAGE and s['shared'][8]&0xffffff==1,'target r0, MPIDR or 64-bit clear')
            during.append(('jump and slot clear',hex(s['state'][0]),chr(expected)))
    expect_irqs(trace,tokens)
    return tokens,during


def main():
    tmp=Path('/tmp')
    check(tmp.resolve()==tmp and tmp.is_dir(),'not /tmp')
    w=None
    def terminate(*_): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,terminate)
    try:
        with tempfile.TemporaryDirectory(dir=tmp,prefix='mocha-cpu-wake-') as d:
            w=Path(d)
            info=w.lstat()
            check(w.resolve()==w and w.parent==tmp and w.name.startswith('mocha-cpu-wake-') and stat.S_ISDIR(info.st_mode)
                  and stat.S_IMODE(info.st_mode)==0o700 and info.st_uid==os.getuid(),'bad scratch directory')
            print('scratch',w,flush=True)
            nm=build(w)
            (w/'events').write_text('gic_dist_write\ngic_cpu_read\ngic_cpu_write\ngic_acknowledge_irq\n')
            for name in ('arm','thumb','bsp-final','prefilled'):
                tokens,states=one_run(w,name,nm,name=='prefilled')
                print('%s PASS: %s; IAR=EOIR %s; %s'%(name,' -> '.join(x[0] for x in states),
                      ' '.join('%03x'%tok for tok in tokens),states[-1][2]),flush=True)
    finally:
        if w is not None:
            check(not w.exists(),'scratch cleanup incomplete: '+str(w))
            print('cleaned',w,flush=True)


if __name__=='__main__': main()
