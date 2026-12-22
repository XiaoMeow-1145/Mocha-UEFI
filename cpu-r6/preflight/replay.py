#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native ARM code replay in an isolated in-process model. No device interface."""
import json
import os
import re
import struct
import subprocess

import PIL
from PIL import Image, ImageDraw, PngImagePlugin
import unicorn as uc
from unicorn import arm_const as arm

import build as B

W,H=1536,2048
N=W*H*4
FRAME=0xe1000000                 # synthetic model allocation only; firmware has no such address
DTEND=0x81000000
CAP=0x80000000
OLD_DT_SHA='319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063'
PNG='portrait-svc-model.png'

def u32(x): return struct.pack('>I',x)
def asc(s): return s.encode()+bytes(1)
def pad4(b): return b+bytes(-len(b)%4)

def fixture(*, base=FRAME, width=W, height=H, stride=W*4, size=N, fmt='x8r8g8b8',
            board='nvidia,mocha', status='okay', reserve=None, no_fb=False, dup_fb=False,
            extra_fb=(), chosen_more=(), root_more=(), memory_size=CAP, identity=True):
    """Serialize a tiny synthetic DT for the model only, never append to the Android header/payload."""
    strings=bytearray(); keys={}
    def prop(k,v):
        if k not in keys: keys[k]=len(strings); strings.extend(asc(k))
        return u32(3)+u32(len(v))+u32(keys[k])+pad4(v)
    def node(name,props,kids=()):
        return u32(1)+pad4(asc(name))+b''.join(prop(*p) for p in props)+b''.join(kids)+u32(2)
    cells=[('#address-cells',u32(1)),('#size-cells',u32(1))]
    fb_props=[('reg',u32(base)+u32(size)),('compatible',asc('simple-framebuffer')),
              ('width',u32(width)),('height',u32(height)),('stride',u32(stride)),('format',asc(fmt))]
    if status is not None: fb_props.append(('status',asc(status)))
    framebuffer=node('framebuffer@%x'%base,fb_props+list(extra_fb))
    fbs=[] if no_fb else [framebuffer]*(2 if dup_fb else 1)
    chosen=node('chosen',cells+([('ranges',b'')] if identity else [])+list(chosen_more),fbs)
    mem=node('memory@80000000',[('device_type',asc('memory')),('reg',u32(CAP)+u32(memory_size))])
    rt=node('',cells+[('compatible',asc(board)+asc('nvidia,tegra124'))],[mem,chosen]+[node(n,[]) for n in root_more])+u32(9)
    rs=b''.join(struct.pack('>QQ',a,z) for a,z in ([(base,size)] if reserve is None else reserve))+bytes(16)
    st=40+len(rs); so=st+len(rt); total=so+len(strings)
    return struct.pack('>10I',0xd00dfeed,total,st,so,40,17,16,0,len(strings),len(rt))+rs+rt+strings

def old_dtb():
    src=B.DESKTOP.read_bytes(); cur=0; matches=[]
    while (i:=src.find(u32(0xd00dfeed),cur))>=0:
        cur=i+4
        if i+40>len(src): continue
        n=struct.unpack_from('>I',src,i+4)[0]
        if not 40<=n<=len(src)-i: continue
        dt=src[i:i+n]
        if B.sha(dt)==OLD_DT_SHA: matches.append(dt)
    B.check(len(matches)==1,'R6 desktop does not contain its recorded DTB exactly once')
    return matches[0]

def audit():
    env=dict(os.environ,LC_ALL='C',LD_LIBRARY_PATH=f'{B.USR}/lib/x86_64-linux-gnu:{B.USR}/lib')
    elf=B.OUT/B.ELF
    syms={s[2]:int(s[0],16) for l in subprocess.check_output([B.CROSS+'nm','-n',elf],env=env,text=True).splitlines()
          if len(s:=l.split())==3 and re.fullmatch('[0-9a-fA-F]+',s[0])}
    dis=subprocess.check_output([B.CROSS+'objdump','-d',elf],env=env,text=True)
    rows=[m.groups() for line in dis.splitlines() if (m:=re.match(r'^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)',line))]
    # GNU mapping symbols mark literal pools as .word. Every other row must be
    # an ordinary integer/control-flow/memory op or an exact audited privileged instruction below.
    ordinary='adc adcs add addhi addls addne adds and andcc andcs andeq ands b bcc bcs beq bge bgt bhi bic bl ble bls blt bne bpl bx bxeq clz cmn cmneq cmp cmpcs cmpeq cmpne eor ldm ldr ldrb ldrd ldrls ldrne lsl lsr lsreq mla mov movcc movcs moveq movhi movls movne movt movw mvn mvneq mvnge mvnhi mvnlt mvnne orr orrcs orrhi orrne orrs pop poplt push rev rsb sbcs stm str strb strd strne sub subeq subne subs tst ubfx uxtb .word'.split()
    other=[(int(a,16),int(w,16),mn) for a,w,mn in rows if mn not in ordinary]
    want=[(syms['_start'],0xe10f3000,'mrs'),(syms['sctl_read'],0xee111f10,'mrc'),
          (syms['sample_midr'],0xee101f10,'mrc'),(syms['sample_mpidr'],0xee102fb0,'mrc'),
          (syms['painted']-4,0xf57ff04f,'dsb')]
    B.check(other==want and len(rows)>1000, 'unexpected instruction surface')
    words={int(a,16):int(w,16) for a,w,_ in rows}
    B.check(words[syms['painted']]==words[syms['stopped']]==0xeafffffe,'not a terminal self branch')
    return syms,dict(text_rows=len(rows),literal_pool_words=sum(m=='.word' for _,_,m in rows),
                     privileged_or_barrier=[dict(addr=hex(a),word=hex(w),kind=m) for a,w,m in other])

def expected(font,midr,mpidr,mode):
    # Pillow mask rasters are independent of the firmware's glyph/rectangle loops.
    bg='#101517'; fg='#f7f6ee'; label='#afd8c8'; rule='#42655c'; left=112
    im=Image.new('RGB',(W,H),bg); pen=ImageDraw.Draw(im)
    for y in (484,900,1308,1764): pen.rectangle((left,y,W-left-1,y+3),fill=rule)
    pen.rectangle((left,136,left+95,147),fill=label)
    fields=[(left,204,3,fg,'MOCHA CPU PREFLIGHT'),(left,336,2,label,'CURRENT CORE ONLY'),
            (left,576,2,label,'MIDR'),(left,684,4,fg,f'0x{midr:08X}'),
            (left,984,2,label,'MPIDR'),(left,1092,4,fg,f'0x{mpidr:08X}'),
            (left,1392,2,label,'CPSR MODE'),(left,1500,4,fg,f'0x{mode:02X}'),
            (left+384,1500,4,fg,{0x13:'SVC',0x1f:'SYS'}[mode])]
    for x,y,k,ink,text in fields:
        B.check(x+len(text)*16*k<=W-left and y+32*k<H,'layout clipped')
        for i,ch in enumerate(text):
            idx=(ord(ch)-32)*64; mask=Image.frombytes('1',(16,32),font[idx:idx+64])
            mask=mask.resize((16*k,32*k),Image.Resampling.NEAREST)
            im.paste(ink,(x+i*16*k,y,x+(i+1)*16*k,y+32*k),mask)
    return im

def emulate(syms,raw,dt,*,label,success=False,base=B.BASE,ptr=None,r0=0,mode=0xd3,
            control_or=0,inject_control=0,inject_mode=0,early=False,fb=FRAME,cpu=arm.UC_CPU_ARM_CORTEX_A15):
    u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM); u.ctl_set_cpu_model(cpu)
    got=[]; state={}; delta=base-B.BASE; stack=syms['_stack_bottom']+delta
    u.mem_map(base,stack-base,uc.UC_PROT_READ|uc.UC_PROT_EXEC); u.mem_write(base,raw[:stack-base])
    if not early:
        u.mem_map(stack,len(raw)-(stack-base),uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        aligned=(len(dt)+7)&~7; daddr=DTEND-aligned
        dpage=daddr&~4095
        u.mem_map(dpage,DTEND-dpage,uc.UC_PROT_READ); u.mem_write(daddr,dt)
        if ptr is None: ptr=daddr
    if ptr is None: ptr=0
    if success:
        u.mem_map(fb,N,uc.UC_PROT_WRITE); u.mem_write(fb,b'\xa7'*N)
    u.reg_write(arm.UC_ARM_REG_CPSR,mode)
    B.check(u.reg_read(arm.UC_ARM_REG_CPSR)&0x3ff==mode&0x3ff,label+': unsupported real CPSR fixture')
    if control_or:
        args=(15,0,1,0,0,0,False); v=u.cpr_read(*args); u.cpr_write(*args,v|control_or)
    u.reg_write(arm.UC_ARM_REG_R0,r0); u.reg_write(arm.UC_ARM_REG_R2,ptr)
    def at(address,fn): u.hook_add(uc.UC_HOOK_CODE,fn,begin=address+delta,end=address+delta)
    if inject_control: # guard-logic test, NOT an MMU-enabled machine or actual CP15 state
        at(syms['sctl_read']+4,lambda m,a,s,d:m.reg_write(arm.UC_ARM_REG_R1,inject_control))
    if inject_mode: # HYP/MON not entered by this CPU model; test the selector only
        at(syms['_start']+4,lambda m,a,s,d:m.reg_write(arm.UC_ARM_REG_R3,inject_mode))
    def trace(name):
        def cb(m,a,s,d):
            got.append(name)
            if name=='draw_screen': state['args']=[m.reg_read(r) for r in (arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,arm.UC_ARM_REG_R2,arm.UC_ARM_REG_R3)]
            if name in ('painted','stopped'): m.emu_stop()
        return cb
    for name in ('sctl_read','sample_midr','sample_mpidr','draw_screen','painted','stopped'):
        at(syms[name],trace(name))
    # ARM gets no emulation service, intercept or replacement for any successful register read/draw operation.
    u.emu_start(base,0,timeout=25_000_000)
    B.check(got and got[-1]==('painted' if success else 'stopped'),f'{label}: unexpected path {got}')
    result=dict(name=label,terminal=got[-1],sctl_read='sctl_read' in got,uid_reads=got.count('sample_midr')+got.count('sample_mpidr'),
                any_fb_mapped=success,stack_mapped=not early)
    if not success:
        B.check(not any(x in got for x in ('sample_midr','sample_mpidr','draw_screen')),label+': sampled before validation')
        return result,None
    args=state['args']; midr=u.cpr_read(15,0,0,0,0,0,False); mpidr=u.cpr_read(15,0,0,0,5,0,False)
    B.check(got==['sctl_read','sample_midr','sample_mpidr','draw_screen','painted'] and args==[fb,midr,mpidr,mode&31],label+': CPU arguments differ')
    frame=bytes(u.mem_read(fb,N)); ref=expected(B.font(),midr,mpidr,mode&31)
    B.check(frame==ref.tobytes('raw','BGRX'),label+': captured ARM frame differs from independent reference')
    screen=Image.frombytes('RGB',(W,H),frame,'raw','BGRX')
    result.update(frame_sha256=B.sha(frame),pixel_equal_count=W*H,frame_bytes=N,
                  source='Unicorn model; not board readings',midr=hex(midr),mpidr=hex(mpidr),cpsr_mode=hex(mode&31))
    return result,screen

def main():
    record=json.loads((B.OUT/'build.json').read_bytes()); elf=(B.OUT/B.ELF).read_bytes()
    B.check(B.sha(elf)==record['elf_sha256'] and 0<record['kernel_bytes']<=65536,'unrecognized ELF')
    phoff=struct.unpack_from('<I',elf,28)[0]; phsz,nph=struct.unpack_from('<HH',elf,42)
    B.check((phsz,nph)==(32,2),'wrong program header table')
    raw=bytearray(record['kernel_bytes'])
    for i in range(nph):
        typ,off,va,pa,fs,ms,flags,_=struct.unpack_from('<8I',elf,phoff+i*phsz)
        B.check(typ==1 and va==pa and fs==ms and off+fs<=len(elf) and B.BASE<=va and
                va+fs<=B.BASE+len(raw) and flags==(5,6)[i],'invalid replay LOAD segment')
        raw[va-B.BASE:va-B.BASE+fs]=elf[off:off+fs]
    raw=bytes(raw); header=bytearray(B.TEMPLATE.read_bytes()); struct.pack_into('<I',header,8,len(raw))
    transport_sha=B.sha(header+raw+bytes(-len(raw)%B.PAGE))
    B.check(B.sha(raw)==record['kernel_sha256'] and transport_sha==record['android_v0_sha256'],
            'ELF reconstruction does not match Android-unpacked kernel from build')
    syms,inst=audit(); good=fixture(); old=old_dtb(); runs=[]; primary=None
    def case(label,dt=good,**kw):
        nonlocal primary
        r,im=emulate(syms,raw,dt,label=label,**kw); runs.append(r)
        if im is not None and primary is None: primary=im
    case('synthetic handoff / actual A15 SVC MRC',success=True)
    case('synthetic handoff / actual A7 SYS MRC / second FB address',fixture(base=0xda000000,board='xiaomi,mocha'),
         success=True,fb=0xda000000,mode=0xdf,cpu=arm.UC_CPU_ARM_CORTEX_A7)
    case('real R6 desktop embedded DTB is not a live framebuffer handoff',old)
    case('ATAGS are not an FDT',struct.pack('<4I',5,0x54410001,0,0)+bytes(24))
    case('r2=0',ptr=0); case('unaligned r2',ptr=DTEND-41); case('r2 in MMIO address range',ptr=0x50000000)
    case('r2 inside payload',ptr=B.BASE); case('r2 would cross low SDRAM bound',ptr=0x88000000-32)
    case('wrong load address',base=0x80800000,early=True); case('address from frozen Android header',base=0x10008000,early=True)
    case('nonzero ABI r0',r0=1,early=True); case('USR entry',mode=0xd0,early=True); case('IRQ entry',mode=0xd2,early=True)
    case('interrupt unmasked',mode=0x53,early=True); case('big endian entry',mode=0x2d3,early=True)
    case('D-cache enabled',control_or=4,early=True); case('synthetic MMU-on guard value',inject_control=1,early=True)
    case('synthetic HYP mode selector',inject_mode=0xda,early=True); case('synthetic MON mode selector',inject_mode=0xd6,early=True)
    cases={
      'no framebuffer':dict(no_fb=True), 'two framebuffer nodes':dict(dup_fb=True), 'wrong board':dict(board='test,other'),
      'memory size mismatch':dict(memory_size=0x40000000),'disabled framebuffer':dict(status='disabled'),
      'absent explicit status':dict(status=None),'nonidentity chosen':dict(identity=False),'wrong format':dict(fmt='a8r8g8b8'),
      'landscape dimensions':dict(width=H,height=W),'wrong pitch':dict(stride=8192),'short frame':dict(size=N-4096),
      'no framebuffer reservation':dict(reserve=[]), 'duplicate reservation':dict(reserve=[(FRAME,N)]*2),
      'overlapping reservation':dict(reserve=[(FRAME,N),(FRAME+4096,4096)]),'secondary reservation scheme':dict(root_more=['reserved-memory']),
      'initrd present':dict(chosen_more=[('linux,initrd-start',u32(FRAME))]),'duplicate width property':dict(extra_fb=[('width',u32(W))]),
      'memory-region overrides reg':dict(extra_fb=[('memory-region',u32(1))]),'unaligned FB base':dict(base=FRAME+4),
      'low RAM handoff overlap':dict(base=0x81000000),'protected top memory':dict(base=0xf1e00000),'non-SDRAM FB base':dict(base=0x50000000),
    }
    for label,kw in cases.items(): case(label,fixture(**kw))
    case('oversized handoff',good[:4]+u32(262145)+good[8:]); case('bad DT version',good[:20]+u32(18)+good[24:])
    B.check(all(B.sha_file(p)==v for p,v in B.SHA.items()),'R6 inputs changed during replay')
    png=B.OUT/PNG; B.check(not png.is_symlink(),'symlink output')
    md=PngImagePlugin.PngInfo(); md.add_text('Evidence','Actual ARM-written pixel buffer in a synthetic Cortex-A15 SVC replay. Not a hardware photo.')
    primary.save(png,format='PNG',pnginfo=md)
    summary=dict(status='HOST_REPLAY_PASS_BOARD_BOOT_NOT_VERIFIED',uc_version=uc.__version__,pillow_version=PIL.__version__,
                 registers_in_main_frame='model-only, native MRC (no positive-path hooks replace instructions)',
                 independent_reference='Pillow expands R6 16x32 monochrome glyphs; all 3145728 pixels and X bytes compared per pass',
                 memory='only RX payload, isolated RW stack, RO DT; success-only WO synthetic framebuffer; no mapped MMIO',
                 width=W,height=H,stride=W*4,modeled_r6_dtb_sha256=OLD_DT_SHA,build_image_sha256=transport_sha,
                 elf_sha256=record['elf_sha256'],verifier_sha256=B.sha_file(B.HERE/'replay.py'),portrait_png_sha256=B.sha_file(png),
                 static_instruction_audit=inst,pass_count=len(runs),painted_count=sum(r['terminal']=='painted' for r in runs),runs=runs,
                 negative_limit='HYP/MON selectors and MMU-enabled control are synthetic guard-only cases; no hardware validation')
    out=B.OUT/'replay.json'; B.check(not out.is_symlink(),'symlink output'); out.write_text(json.dumps(summary,indent=2)+'\n')
    sums=B.OUT/'SHA256SUMS'; B.check(not sums.is_symlink(),'symlink output'); sums.write_text(''.join(f'{B.sha_file(B.OUT/n)}  {n}\n' for n in sorted([B.ELF,'build.json','replay.json',PNG])))
    print(f"{len(runs)} cases, {summary['painted_count']} complete frame comparisons, PNG={summary['portrait_png_sha256']}")

if __name__=='__main__': main()
