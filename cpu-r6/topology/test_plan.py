#!/usr/bin/python3
"""Run the offline ARM composer and ACPICA; never install a table or open a device."""
import copy
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FW = HERE.parent / 'firmware'
DESK = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/desktop'
USR = ROOT / '.deps/sysroot/usr'
ACP = ROOT / '.deps/acpica/usr/bin'
ENV = dict(os.environ, LC_ALL='C', PATH=str(USR/'bin')+':'+os.environ['PATH'],
           LD_LIBRARY_PATH=str(USR/'lib/x86_64-linux-gnu')+':'+str(USR/'lib'))
IMGH = 'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c'
DTBH = '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063'
MADTH = '0fee1b37d823d2b66321bbf59129d49cf68d3a3a2b1d448d69684d4cb0fbc6df'
AMLS = {'wifi_ready':('dsdt.aml','a1e32c1e1f0f79be966418c4104c22c1a59d7ad0165fad1ae7cd07fedb97a2d9'),
        'wifi_failed':('dsdt-no-wifi.aml','1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2')}
KEYS = ('aff0','gicc_interface','target_mask','mpidr','midr','entry_cpsr','entry_sctlr','gicc_ctlr',
        'wait_attempts','sgis_acknowledged','last_intack','ack_lo','ack_hi','retained_id',
        'os_entry_marker','page','fw_entry','model_os_entry')

def sha(b): return hashlib.sha256(b).hexdigest()
def u32(b, n): return struct.unpack_from('<I', b, n)[0]
def u64(b, n): return struct.unpack_from('<Q', b, n)[0]
def words(v): return struct.pack('<'+'I'*len(v), *v)
def check(v, why):
    if not v: raise ValueError(why)

def run(work, exe, *args):
    p = subprocess.run([exe,*args],cwd=work,env=ENV,capture_output=True,text=True,timeout=40)
    check(p.returncode==0, str(exe)+': '+p.stdout+' '+p.stderr)
    return p.stdout

def routing(work):
    img = (DESK/'mocha-tf-r6.img').read_bytes()
    check(sha(img)==IMGH and img[:8]==b'ANDROID!', 'wrong R6')
    off=1291528; size=struct.unpack_from('>I',img,off+4)[0]; dtb=img[off:off+size]
    check(sha(dtb)==DTBH and off+size==u32(img,36)+u32(img,8), 'wrong embedded DTB')
    path=work/'r6.dtb'; path.write_bytes(dtb)
    def prop(node, key, fmt): return run(work, USR/'bin/fdtget','-t',fmt,path,node,key).strip()
    def cells(node,key): return [int(v,16) for v in prop(node,key,'x').split()]
    ic='/interrupt-controller@60004000'; gi='/interrupt-controller@50041000'
    check('nvidia,tegra124-ictlr' in prop(ic,'compatible','s').split() and prop(gi,'compatible','s')=='arm,cortex-a15-gic', 'LIC/GIC types')
    check(cells('/','interrupt-parent')==cells(ic,'phandle') and cells(ic,'interrupt-parent')==cells(gi,'phandle'), 'LIC/GIC parent chain')
    check('interrupt-parent' not in run(work,USR/'bin/fdtget','-p',path,'/pmu').split() and prop('/pmu','compatible','s')=='arm,cortex-a15-pmu','unexpected PMU parent or compatible')
    affinity=cells('/pmu','interrupt-affinity'); irqs=cells('/pmu','interrupts'); pairs={}
    check(len(affinity)==len(set(affinity))==4 and len(irqs)==12,'PMU layout')
    for i in range(4):
        node='/cpus/cpu@'+str(i); h,=cells(node,'phandle'); cpu,=cells(node,'reg')
        check(prop(node,'compatible','s')=='arm,cortex-a15' and cpu==i,'unexpected CPU')
        j=affinity.index(h); kind,num,polarity=irqs[3*j:3*j+3]
        check(kind==0 and polarity==4 and num<988,'not the expected SPI')
        pairs[cpu]=32+num
    check(list(pairs.values())==[176,177,178,179], 'wrong PMU wiring')
    return list(pairs.values())

def build(work):
    prefix=str(USR/'bin/arm-linux-gnueabihf-')
    run(work,prefix+'gcc-13','-mcpu=cortex-a15','-marm','-mfloat-abi=soft','-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-pie','-fno-pic','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-c',HERE/'model_madt.c','-o','plan.o')
    run(work,prefix+'ld','--build-id=none','-Ttext=0x10000','-e','mocha_model_madt','plan.o','-o','plan.elf')
    run(work,prefix+'objcopy','-O','binary','-j','.text','-j','.rodata','plan.elf','plan.bin')
    entry=int(re.search(r'^([a-fA-F0-9]+) T mocha_model_madt$',run(work,prefix+'nm','plan.elf'),re.M)[1],16)
    code=(work/'plan.bin').read_bytes(); check(len(code)<8192,'unexpected code size')
    run(work,ACP/'iasl','-we','-p',work/'ap',HERE/'ap_model.asl')
    return code,entry

def call(code, entry, base, rows, pmu, *, count=3, cap=372, size=144, null_ap=False, null_out=False, null_cfg=False, null_base=False):
    vm=Uc(UC_ARCH_ARM,UC_MODE_ARM); dst=0x30010; src=0x20000; ap=src+512; cfg=src+1024; stop=0x14000
    vm.mem_map(0x10000,0x5000); vm.mem_write(0x10000,code); vm.mem_protect(0x10000,0x5000,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_map(src,4096); vm.mem_write(src,base); vm.mem_write(ap,b''.join(words([r[k] for k in KEYS]) for r in rows)); vm.mem_write(cfg,words([size,cap,count]+pmu)); vm.mem_protect(src,4096,UC_PROT_READ)
    vm.mem_map(0x30000,4096); vm.mem_write(0x30000,b'\xa5'*4096); vm.mem_map(0x40000,0x2000)
    for reg,val in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR),(0 if null_out else dst,0 if null_base else src,0 if null_ap else ap,0 if null_cfg else cfg,0x41ff0,stop)):
        vm.reg_write(reg,val)
    vm.emu_start(entry,stop,count=30000)
    n=vm.reg_read(UC_ARM_REG_R0); check(vm.reg_read(UC_ARM_REG_PC)==stop and n in (0,144,372),'ARM return')
    mem=bytes(vm.mem_read(0x30000,4096)); check(mem[:16]==b'\xa5'*16 and mem[16+n:]==b'\xa5'*(4080-n),'output bounds')
    return mem[16:16+n]

def validate(b,base,rows,pmu):
    check(len(b)==u32(b,4)==372 and sum(b)%256==0 and b[:4]==b'APIC' and b[8]==3,'expanded header/checksum')
    check(b[10:120]==base[10:120] and b[-24:]==base[-24:],'BSP/header/GICD not preserved')
    for i,r in enumerate(rows,1):
        g=b[44+i*76:44+(i+1)*76]; ref=bytearray(base[44:120]);
        for n,v in ((4,r['gicc_interface']),(8,i),(20,pmu[i]),(24,r['page']),(68,r['mpidr']&0xffffff)):
            struct.pack_into('<I',ref,n,v)
        check(g==ref and u64(g,24)==r['page'] and u64(g,68)==i,'wrong GICC '+str(i))

def namespace(work,dsdt,expanded):
    commands=';'.join('evaluate '+chr(92)+'_SB.CPU'+str(i)+'.'+k for i in range(4) for k in ('_HID','_UID'))
    aml=([work/'ap.aml'] if expanded else [])
    text=run(work,ACP/'acpiexec','-di','-r','-b',commands,dsdt,*aml)
    blocks=re.split(r'(?m)^Evaluating ',text)[1:]; check(len(blocks)==8,'incomplete ACPICA evaluations')
    for i in range(4):
        h,u=blocks[2*i:2*i+2]; n=i==0 or expanded
        if n:
            check('[String] Length 08 = "ACPI0007"' in h and re.search(r'\[Integer\] = 0*'+str(i)+r'\b',u),'missing HID/UID '+str(i))
        else: check('AE_NOT_FOUND' in h and 'AE_NOT_FOUND' in u,'unexpected processor '+str(i))
    return list(range(4 if expanded else 1))

def main():
    origins=json.loads((FW/'r6-final-cpu.json').read_text()); witness=json.loads((FW/'virt-protocol.json').read_text()); rows=witness['rows']
    check(origins['image_sha256']==IMGH and origins['dtb_sha256']==DTBH and len(rows)==3 and witness['vcpu_count']==4,'input identity')
    check(witness['source_sha256']['parking_v1.S']==sha((FW/'parking_v1.S').read_bytes()),'parking stub source')
    with tempfile.TemporaryDirectory(prefix='mocha-topology-') as d:
        work=Path(d); pmu=routing(work); code,entry=build(work); ns={}; baseline=None
        for mode,(name,expected) in AMLS.items():
            dsdt=DESK/name; m=origins['modes'][mode]; base=bytes.fromhex(m['madt_hex'])
            check(sha(base)==MADTH and sha(dsdt.read_bytes())==m['final_dsdt_sha256']==expected,'baseline hash')
            b=call(code,entry,base,rows,pmu); validate(b,base,rows,pmu)
            single=call(code,entry,base,rows,pmu,count=2); check(single==base,'fallback bytes'); ns[mode]={}
            for label,data in [('all_witnesses',b),('incomplete',single)]: ns[mode][label]=namespace(work,dsdt,len(data)==372)
            baseline=base
        tests={'expanded':[], 'original_r6':[], 'no_write':[]}; base=baseline
        def case(label, n, rs=None, pins=None, data=None, **kw):
            rs=rows if rs is None else rs; pins=pmu if pins is None else pins; data=base if data is None else data
            out=call(code,entry,data,rs,pins,**kw); check(len(out)==n,label+': got '+str(len(out)))
            if n==372: validate(out,data,rs,pins)
            if n==144: check(out==base,label+': not original')
            tests[{372:'expanded',144:'original_r6',0:'no_write'}[n]].append(label)
        for perm in itertools.permutations((1,2,3)):
            rr=copy.deepcopy(rows)
            for r,v in zip(rr,perm): r.update(gicc_interface=v,retained_id=v,target_mask=1<<v)
            case('interface permutation '+str(perm),372,rs=rr)
        for n in (0,1,2,4): case('record count '+str(n),144,count=n)
        case('no records',144,null_ap=True); case('short output',144,cap=371); case('record order swapped',144,rs=[rows[1],rows[0],rows[2]])
        for i in range(3):
            bad={'aff0':0,'gicc_interface':4,'target_mask':0,'mpidr':0x80000100+i+1,'midr':0x411fc090,'entry_cpsr':0x1d2,'entry_sctlr':1,'gicc_ctlr':0,'wait_attempts':3,'sgis_acknowledged':3,'last_intack':6,'ack_lo':1,'ack_hi':1,'retained_id':0,'os_entry_marker':0,'page':0,'fw_entry':rows[i]['fw_entry']-4,'model_os_entry':rows[(i+1)%3]['page']}
            for field,v in bad.items():
                rr=copy.deepcopy(rows); rr[i][field]=v; case('AP'+str(i+1)+' '+field,144,rs=rr)
        for label,page in [('BSP page alias',u64(base,68)),('AP page alias',rows[2]['page']),('unaligned mailbox',rows[1]['page']+4)]:
            rr=copy.deepcopy(rows); rr[1].update(page=page,fw_entry=page+2048); case(label,144,rs=rr)
        rr=copy.deepcopy(rows); rr[1].update(gicc_interface=1,target_mask=2,retained_id=1); case('interface alias',144,rs=rr)
        for i in range(4):
            pins=pmu[:]; pins[i]+=1; case('wrong PMU for UID '+str(i),144,pins=pins)
        for arg in ('null_out','null_base','null_cfg'): case(arg,0,**{arg:True})
        case('undersized original',0,size=143); case('no room for original',0,cap=143)
        for idx in (0,4,8,44,45,52,56,60,64,68,76,112,120,121,128,140):
            x=bytearray(base); x[idx]^=1; x[9]=0; x[9]=(-sum(x))&255; case('bad base '+str(idx),0,data=bytes(x))
        x=bytearray(base); x[9]^=1; case('bad checksum',0,data=bytes(x))
        check(sha((DESK/'mocha-tf-r6.img').read_bytes())==IMGH,'R6 changed')
        print(json.dumps(dict(scope='Offline composer only; AP samples from independent QEMU virt, six interface permutations include synthetic assignments. Not R6 physical pages, not ongoing ready state. No firmware, root table or disk modified.',r6_sha256=IMGH,madt_baseline_sha256=MADTH,dtb_sha256=DTBH,model_a32_bytes=len(code),model_a32_sha256=sha(code),model_ssdt_sha256=sha((work/'ap.aml').read_bytes()),model_madt_sha256=sha(b),madt_sizes=[len(base),len(b)],pmu_gsiv_by_uid=pmu,namespace=ns,case_counts={k:len(v) for k,v in tests.items()},cases=tests),indent=2))
if __name__=='__main__': main()
