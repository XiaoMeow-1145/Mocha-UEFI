"""Compare the original and narrow-authority audio bodies, in ordinary memory only."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess as sp
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
import overlay

HERE = Path(__file__).resolve().parent
RUNNER = HERE.parent/'gpu-clock-owner/check.py'
RUNNER_SHA = 'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d'
API = {'MochaWithAudioDma','MochaAudioDmaOutOfReset','MochaAudioDmaClockOn','MochaAudioDmaResetOut'}
NAMES = ('cases','assertions','paired','denied','pins','releases','h_word_reads','h_alias_writes',
         'early_busy','late_busy','bad_clock','ok','powered_down','null_board')
COMMON = ['-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin','-fno-stack-protector','-I',str(HERE)]
THUMB = ['--target=thumbv7-pc-windows-msvc','-mcpu=cortex-a15','-mfpu=none','-mno-unaligned-access',
         '-mno-incremental-linker-compatible','-fno-vectorize','-fno-slp-vectorize']


def need(ok, why):
    if not ok: raise ValueError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prefix(src, stem):
    # No edited C body here. Substitute the test platform header, namespace the
    # three entry points and omit unrelated I2C helpers after their boundary.
    anchor='/* I2C1 is also wired'
    need(src.count(anchor)==1,'audio prefix boundary')
    src=overlay.once(src.split(anchor)[0], '#include "mocha_speaker.h"', '#include "model.h"')
    for suf in ('Available','On','Off'):
        need('MochaSoc'+suf in src,'missing '+suf)
        src=src.replace('MochaSoc'+suf, stem+suf)
    return src


def arm_counts(h,d):
    # Keep section permissions and the Thumb call boundary, including the stack
    # and callee-saved registers. This suite compares complete register arrays.
    page,base,stack,stop=h.PAGE,h.BASE,h.STACK,h.STOP
    u,arm=h.uc,h.arm
    with h.pefile.PE(str(d/'owner.dll')) as pe:
        h.image(pe,API)
        need(not any(s.Characteristics & 0x80000000 for s in pe.sections),'shared state in adapter')
    with h.pefile.PE(str(d/'fixture.dll')) as pe:
        exports=h.image(pe,{'Run','Results'}); size=pe.OPTIONAL_HEADER.SizeOfImage
        need(0<size<=0x100000 and size%page==0,'fixture size')
        m=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB | u.UC_MODE_LITTLE_ENDIAN)
        m.mem_map(base,size,u.UC_PROT_READ); m.mem_write(base,pe.get_memory_mapped_image(max_virtual_address=size))
        for s in pe.sections:
            extent=(max(s.Misc_VirtualSize,s.SizeOfRawData)+page-1) & -page
            need(not s.VirtualAddress%page and 0<extent<=size-s.VirtualAddress,'invalid section extent')
            perm=sum(flag for mask,flag in [(0x40000000,u.UC_PROT_READ),(0x80000000,u.UC_PROT_WRITE),
                       (0x20000000,u.UC_PROT_EXEC)] if s.Characteristics & mask)
            m.mem_protect(base+s.VirtualAddress,extent,perm)
        m.mem_map(stack,16*page,u.UC_PROT_READ | u.UC_PROT_WRITE); m.mem_map(stop,page,u.UC_PROT_READ | u.UC_PROT_EXEC)
        sp0=stack+16*page-16
        regs={getattr(arm,'UC_ARM_REG_R'+str(i)):0xcda00000+i for i in range(4,12)}
        def call(name,limit):
            m.reg_write(arm.UC_ARM_REG_SP,sp0); m.reg_write(arm.UC_ARM_REG_LR,stop|1)
            for reg,value in regs.items(): m.reg_write(reg,value)
            m.emu_start(exports[name],stop,count=limit)
            need(m.reg_read(arm.UC_ARM_REG_PC)==stop,name+' exhausted its instruction budget')
            need(m.reg_read(arm.UC_ARM_REG_SP)==sp0 and all(m.reg_read(r)==v for r,v in regs.items()),name+' violated ARM ABI')
            return m.reg_read(arm.UC_ARM_REG_R0)
        rc=call('Run',16000000); need(not rc,'ARM comparison failed at fixture.c line '+str(rc))
        ptr=call('Results',256); length=4*(1+len(NAMES))
        need(base<=ptr<=base+size-length and not ptr%4,'stats bounds')
        words=h.struct.unpack('<'+'I'*(1+len(NAMES)),m.mem_read(ptr,length))
        need(words[0]==len(NAMES),'ARM stats layout'); return list(words[1:])


def study(work):
    need(digest(RUNNER)==RUNNER_SHA,'common ARM runner changed')
    spec=importlib.util.spec_from_file_location('audio_car_arm',RUNNER)
    h=importlib.util.module_from_spec(spec); spec.loader.exec_module(h); h.API=API
    old,new,header=overlay.project()
    versions={'stock':prefix(old,'Stock'),'test':prefix(new,'Test')}
    def sources(d): return [d/'stock.c',d/'test.c',HERE/'apbdma.c',HERE/'fixture.c']
    def build(d):
        d.mkdir()
        for stem,src in versions.items(): (d/(stem+'.c')).write_text(src,encoding='ascii')
        for s in sources(d):
            sp.run([h.CC,*THUMB,*COMMON,'-c',s,'-o',s.stem+'.obj'],check=True,cwd=d)
        base=[h.LD,'/dll','/noentry','/nodefaultlib','/machine:arm','/subsystem:console,10.00','/nxcompat',
              '/dynamicbase','/timestamp:0','/base:'+hex(h.BASE),'apbdma.obj']
        sp.run([*base,'/out:owner.dll',*('/export:'+n for n in sorted(API))],check=True,cwd=d)
        sp.run([*base,'stock.obj','test.obj','fixture.obj','/out:fixture.dll','/export:Run','/export:Results'],check=True,cwd=d)
        return {n:{'bytes':(d/n).stat().st_size,'sha256':digest(d/n)} for n in
                [s.stem+'.obj' for s in sources(d)]+['owner.dll','fixture.dll']}
    a,b=work/'arm1',work/'arm2'; arts=build(a); need(arts==build(b),'two ARM builds differ')
    sp.run(['/usr/bin/cc',*COMMON,'-fPIC','-shared','-nostdlib','-Wl,-z,defs,-Bsymbolic',*sources(a),
            '-o','fixture.so'],check=True,cwd=a)
    lib=ctypes.CDLL(str(a/'fixture.so')); lib.Run.restype=ctypes.c_uint
    lib.Results.restype=ctypes.POINTER(ctypes.c_uint)
    rc=lib.Run(); need(not rc,'host comparison failed at fixture.c line '+str(rc))
    words=lib.Results(); need(words[0]==len(NAMES),'unexpected fixture result layout')
    counts=dict(zip(NAMES,words[1:1+len(NAMES)],strict=True))
    need(arm_counts(h,a)==list(counts.values()),'ARM32 trace comparison / host counts disagree')
    c=counts
    need(c['cases']==c['paired']+c['denied'] and c['paired']==sum(c[k] for k in ('early_busy','late_busy','bad_clock','ok'))
         and c['pins']==c['releases'] and c['h_alias_writes']==2*c['powered_down'] and c['null_board']==2 and all(c.values()),
         'coverage: '+str(c))
    return {'schema':'mocha-audio-apbdma-overlay/1','counts':counts,'source_pins':overlay.INPUTS,'arm_runner_sha256':RUNNER_SHA,
            'generated_full_source_sha256':{'tegra.c':overlay.sha(new.encode()),'mocha_speaker.h':overlay.sha(header.encode())},
            'comparison_sources_sha256':{n:overlay.sha(s.encode()) for n,s in versions.items()},'twice_built_armnt':arts,
            'host_matches_arm':True,'offline_scope':'Three source entry points in a synchronous register model with injected grants. No driver binary, PnP binding, MMIO, elapsed hardware time or audio.'}


def measure(workdir: Path) -> dict:
    with TemporaryDirectory(prefix='dma-compare-',dir=workdir) as d: return study(Path(d))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--check',action='store_true'); p.add_argument('--json',action='store_true'); a=p.parse_args()
    with TemporaryDirectory(prefix='mocha-audio-dma-') as d: r=measure(Path(d))
    print(json.dumps(r if a.json else r['counts'],indent=2,sort_keys=True))
