#!/usr/bin/python3
"""Build an isolated QEMU virt test in scratch, execute it, and check three AP witnesses."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
USR = ROOT/'.deps/sysroot/usr'
QUSR = ROOT/'.deps/qemu/sysroot/usr'
QEMU = QUSR/'bin/qemu-system-arm'
PFX = str(USR/'bin/arm-linux-gnueabihf-')
BUILDER = dict(os.environ, LC_ALL='C', PATH=str(USR/'bin')+':'+os.environ['PATH'],
               LD_LIBRARY_PATH=str(USR/'lib/x86_64-linux-gnu')+':'+str(USR/'lib'))
EMULATOR = dict(os.environ, LC_ALL='C', LD_LIBRARY_PATH=str(QUSR/'lib/x86_64-linux-gnu'))
SRC = ('virt_entry.S','parking_v1.S','virt_lab.c','virt.ld')
COLS = ('aff0','gicc_interface','target_mask','mpidr','midr','entry_cpsr','entry_sctlr','gicc_ctlr',
        'wait_attempts','sgis_acknowledged','last_intack','ack_lo','ack_hi','retained_id','os_entry_marker',
        'page','fw_entry','model_os_entry')

def require(condition, msg):
    if not condition: raise ValueError(msg)

def sha(data): return hashlib.sha256(data).hexdigest()

def test(work):
    def tool(name,*args):
        return subprocess.run([PFX+name,*args],cwd=work,env=BUILDER,check=True,text=True,stdout=subprocess.PIPE).stdout
    for src,out in (('virt_entry.S','entry.o'),('parking_v1.S','park.o')):
        tool('as','-mcpu=cortex-a15','-o',out,HERE/src)
    rel=tool('readelf','-rW','park.o'); require('There are no relocations' in rel,rel)
    tool('objcopy','-O','binary','--only-section=.text.park','park.o','park.bin')
    park=(work/'park.bin').read_bytes()
    require(0<len(park)<=2048 and len(park)%4==0,'parking stub size')
    tool('gcc-13','-mcpu=cortex-a15','-marm','-mfloat-abi=soft','-O2','-fno-pic','-fno-pie',
         '-ffreestanding','-fno-stack-protector','-fno-builtin','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
         '-Wall','-Wextra','-Werror','-c',HERE/'virt_lab.c','-o','lab.o')
    tool('ld','--build-id=none','-T',HERE/'virt.ld','-o','lab.elf','entry.o','park.o','lab.o')
    elf=work/'lab.elf'
    args=['-nodefaults','-machine','virt,gic-version=2,secure=off,virtualization=off','-accel','tcg,thread=multi',
          '-cpu','cortex-a15','-smp','4','-m','128M','-display','none','-monitor','none','-serial','stdio',
          '-nic','none','-no-reboot','-kernel',str(elf)]
    try:
        completed=subprocess.run([QEMU,*args],cwd=work,env=EMULATOR,timeout=28,capture_output=True,text=True)
    except subprocess.TimeoutExpired as ex:
        raise RuntimeError(f'no successful QEMU exit in 28s; UART={ex.stdout!r}, stderr={ex.stderr!r}') from ex
    out=completed.stdout
    require(completed.returncode==0 and 'PASS 3 APs; OS/fw guards; BSP mailbox unchanged' in out,repr((completed.returncode,out,completed.stderr)))
    rows=[]
    for line in out.splitlines():
        if not line.startswith('ROW '): continue
        cols=line.split()[1:]; require(len(cols)==len(COLS) and all(re.fullmatch('[0-9a-f]{8}',c) for c in cols),line)
        v=dict(zip(COLS,[int(c,16) for c in cols])); rows.append(v)
        require(v['fw_entry']==v['page']+0x800 and v['page']%4096==0 and v['ack_lo']==v['ack_hi']==0,'page/ack')
        require(v['retained_id']==v['gicc_interface'] and v['target_mask']==1<<v['gicc_interface'],'id mapping')
        require(v['wait_attempts']==v['sgis_acknowledged']==4 and v['last_intack']==7,'wait and SGI trace')
        require((v['entry_cpsr']&0x3ff)==0x1d3 and not(v['entry_sctlr']&0x1005) and (v['gicc_ctlr']&1),'OS handoff state')
        require(((v['midr']>>4)&0xfff)==0xc0f and (v['mpidr']&0xffffff)==v['aff0'] and v['os_entry_marker']==0x4b4f534f,'actual A15 core and mock OS execution')
    require([r['aff0'] for r in rows]==[1,2,3] and all(len({r[k] for r in rows})==3 for k in ['page','target_mask','mpidr']),'three distinct AP witnesses')
    return dict(scope='QEMU virt only: PSCI HVC starts APs; copied A32 parking code and GICv2 SGIs execute on three AP vCPUs. Mock OS, no Windows, no Tegra boot/reset/power, no attached storage.',
                qemu=subprocess.check_output([QEMU,'--version'],env=EMULATOR,text=True).splitlines()[0],
                cpu='cortex-a15', machine=args[2],vcpu_count=4,spi_ppi_not_enabled=True,
                stub_bytes=len(park),stub_sha256=sha(park),stub_relocations=0,elf_sha256=sha(elf.read_bytes()),
                source_sha256={n:sha((HERE/n).read_bytes()) for n in SRC},
                tested=['wrong interface with valid entry','matching interface with zero entry','64-bit entry above 4GiB',
                        'valid target SGI and 64-bit acknowledgement before BX','untargeted AP remains parked','OS and firmware guards, including BSP'],
                uart=out.splitlines(),rows=rows)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scratch',type=Path,help='new PRIVATE directory; default temporary, destroyed on exit')
    args=parser.parse_args()
    if args.scratch:
        args.scratch.mkdir(mode=0o700,exist_ok=False); result=test(args.scratch.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='mocha-cpu-protocol-') as d: result=test(Path(d))
    print(json.dumps(result,indent=2))
if __name__=='__main__': main()
