#!/usr/bin/python3
"""Read and execute the pinned R6 desktop's ACPI publisher. No media or devices."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
BOARD = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/desktop'
sys.path[:0] = [str(ROOT/'windows-desktop/touch-board'), str(ROOT/'windows-desktop')]
import handoff_check as replay
from build_sd_diagnostic import ENV, USR, require

IMAGE = 'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c'
NM = 'a03de8430e772dd4134a69377b3d338a5d13c06abc5de809035f2de8ea4ddb18'
DTB = '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063'
AML = {True:'a1e32c1e1f0f79be966418c4104c22c1a59d7ad0165fad1ae7cd07fedb97a2d9',
       False:'1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2'}
RAM = replay.R

def sha(b): return hashlib.sha256(b).hexdigest()
def u32(b, n): return struct.unpack_from('<I', b, n)[0]
def u64(b, n): return struct.unpack_from('<Q', b, n)[0]

def capture(binary, symbols, dtb, good):
    vm = replay.board.Replay(binary, symbols)
    # WLAN is unrelated to CPU. Exercise both return paths without modeling registers.
    vm.intercept('mocha_wifi_prepare', lambda *_: 0 if good else -1)
    flushes = []
    # Observe the clean before the existing published() harness intercepts the call.
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1
    vm.uc.hook_add(UC_HOOK_CODE, lambda uc,*_: flushes.append((uc.reg_read(UC_ARM_REG_R0),uc.reg_read(UC_ARM_REG_R1))),
                   begin=vm.s['flush_dcache_range'],end=vm.s['flush_dcache_range'])
    aml = (BOARD / ('dsdt.aml' if good else 'dsdt-no-wifi.aml')).read_bytes()
    require(sha(aml) == AML[good], 'release AML sha')
    dsdt, summary = replay.published(vm, dtb, aml, 'desktop')
    # The allocator is a test double and poisons memory with 0xa5, not zero.
    # Read the last-published root, then follow XSDT -> MADT/FADT/GTDT by signature.
    rsdp = bytes(vm.uc.mem_read(RAM+0x8000, 36))
    def sdt(pa):
        length = vm.get(pa+4)
        require(36 <= length <= 4096, 'SDT length')
        data = bytes(vm.uc.mem_read(pa, length))
        require(not sum(data)%256, 'SDT checksum')
        return data
    xsdt = sdt(u64(rsdp, 24))
    tables = {b[:4]:b for pa, in struct.iter_unpack('<Q',xsdt[36:]) for b in [sdt(pa)]}
    m, f, gt = (tables[k] for k in (b'APIC', b'FACP', b'GTDT'))
    row, gio = 44, 44+m[45]
    require(m[row:row+2]==bytes([11,76]) and m[gio:gio+2]==bytes([12,24]) and gio+24==len(m), 'expected 5.1 GICC/GICD only')
    g=m[row:gio]; d=m[gio:]
    mailbox = u64(g,24)
    box = bytes(vm.uc.mem_read(mailbox,4096))
    require(mailbox == RAM+0x7000 and (mailbox,mailbox+4096) in flushes, 'reserved page clean was not called')
    require(box[:4] == b'\xff'*4 and not any(box[4:]), 'page contents')
    gicc=dict(interface=u32(g,4), acpi_uid=u32(g,8), flags=u32(g,12), parking_version=u32(g,16), pmu_gsiv=u32(g,20),
              modeled_parked_address=hex(mailbox), cpu_base=hex(u64(g,32)), mpidr=hex(u64(g,68)))
    require((gicc['interface'], gicc['acpi_uid'], gicc['flags'], gicc['parking_version'], gicc['mpidr']) == (0,0,1,1,'0x0'), 'GICC CPU or parking')
    require(gicc['cpu_base']=='0x50042000' and u64(d,8)==0x50041000 and d[20]==2, 'Tegra GICv2')
    require(f[129:131] == b'\0\0' and u32(f,112)==1<<20 and sha(dsdt)==AML[good], 'unexpected FADT/DSDT')
    with tempfile.TemporaryDirectory() as work:
        prefix=Path(work)/'installed'; prefix.with_suffix('.aml').write_bytes(dsdt)
        subprocess.run([ROOT/'.deps/acpica/usr/bin/iasl','-d','-p',prefix,prefix.with_suffix('.aml')],check=True,capture_output=True)
        dsl=prefix.with_suffix('.dsl').read_text(); devices=re.findall(r'\bDevice\s*\((CPU\w+)\)',dsl)
        require(devices==['CPU0'] and dsl.count('"ACPI0007"')==1 and re.search(r'Device \(CPU0\).*?"ACPI0007".*?Name \(_UID, Zero\)',dsl,re.S), 'processor namespace')
    return dict(root=summary['root_entries'], final_dsdt_sha256=sha(dsdt), acpi_processors=[dict(name='CPU0',hid='ACPI0007',uid=0)],
                madt_hex=m.hex(), madt_bytes=len(m), madt_rev=m[8], madt_sha256=sha(m), gicc=[gicc],
                gicd=dict(address=hex(u64(d,8)),version=d[20]), fadt_arm_boot_arch=0,
                gtdt_gsiv=[u32(gt,n) for n in (48,56,64,72)],
                mailbox=dict(allocation='EfiReservedMemoryType, one 4096-byte page',sha256=sha(box),
                             prefix_hex=box[:16].hex(),firmware_half_nonzero=sum(1 for v in box[2048:] if v),
                             clean_range_bytes=4096,remaining_bytes_zero=not any(box[4:])))

def main():
    img=(BOARD/'mocha-tf-r6.img').read_bytes(); nm=(BOARD/'firmware.nm').read_bytes()
    require(sha(img)==IMAGE and sha(nm)==NM and img[:8]==b'ANDROID!', 'R6 input identity')
    page=u32(img,36); start_dtb=page+1289480; length=struct.unpack_from('>I',img,start_dtb+4)[0]
    raw=img[start_dtb:start_dtb+length]
    require(page==2048 and start_dtb+length==page+u32(img,8) and sha(raw)==DTB, 'linked firmware and appended DTB boundaries')
    symbols={name:(int(addr,16),kind,0) for addr,kind,name in re.findall(rb'^([0-9a-f]+) (\S) (\S+)$',nm,re.M)}
    symbols={k.decode():v for k,v in symbols.items()}
    code_base, kind, _=symbols['_start']; secondary, weak, _=symbols['cpu_secondary_init_r']
    require(code_base==0x80a00000 and kind==b'T' and weak==b'W', 'entry and weak secondary hook')
    file_offset=page+secondary-code_base; body=img[file_offset:file_offset+8]
    require(body==bytes.fromhex('0000a0e31eff2fe1'), 'release weak CPU hook no longer a no-op')
    hook=dict(symbol='cpu_secondary_init_r', address=hex(secondary), file_offset=file_offset,
              nm_type=weak.decode(), arm_le_hex=body.hex(), instructions=['mov r0, #0', 'bx lr'],
              interpretation='The linked weak CPU hook returns 0 and performs no AP initialization; this does not establish previous-stage state.')
    with tempfile.TemporaryDirectory() as temp:
        dtb=Path(temp)/'boot.dtb';dtb.write_bytes(raw)
        def dt(*args): return subprocess.check_output([USR/'bin/fdtget',*args],env=ENV,text=True).strip()
        compatible=dt(dtb,'/','compatible')
        require('xiaomi,mocha' in compatible,'Mocha DTB root')
        cpus=[]
        for node in dt('-l',dtb,'/cpus').splitlines():
            loc='/cpus/'+node
            if not node.startswith('cpu@'): continue
            cpus.append(dict(node=loc,reg=dt('-t','x',dtb,loc,'reg'),compatible=dt(dtb,loc,'compatible'),
                             status=dt('-d','okay',dtb,loc,'status'),enable_method=dt('-d','<absent>',dtb,loc,'enable-method')))
        require(len(cpus)==4 and {n['reg'] for n in cpus}=={'0','1','2','3'}, 'embedded candidate CPU inventory')
        def cells(node, prop): return [int(x,16) for x in dt('-t','x',dtb,node,prop).split()]
        require(dt(dtb,'/pmu','compatible')=='arm,cortex-a15-pmu','unexpected PMU')
        affinity=cells('/pmu','interrupt-affinity'); interrupts=cells('/pmu','interrupts')
        targets={cells(n['node'],'phandle')[0]:int(n['reg'],16) for n in cpus}
        require(len(affinity)==4 and len(set(affinity))==4 and len(interrupts)==12,'PMU affinity/count')
        pmu=[]
        for i,ph in enumerate(affinity):
            itype,spi,flags=interrupts[i*3:i*3+3]
            require(itype==0 and flags==4 and ph in targets,'PMU interrupt format or CPU reference')
            pmu.append(dict(cpu_reg=targets[ph],affinity_phandle=hex(ph),spi=spi,flags=flags,gsiv=spi+32))
        require({d['cpu_reg']:d['gsiv'] for d in pmu}=={0:176,1:177,2:178,3:179},'PMU routes')
        modes={mode:capture(img[page:start_dtb],symbols,dtb,good) for mode,good in [('wifi_ready',True),('wifi_failed',False)]}
    require(modes['wifi_ready']['madt_hex']==modes['wifi_failed']['madt_hex'],'MADT content must not vary under fixture addresses')
    print(json.dumps(dict(image_sha256=IMAGE,nm_sha256=NM,dtb_sha256=DTB,image_bytes=len(img),dtb_offset=start_dtb,
                          image_reread_unchanged=sha((BOARD/'mocha-tf-r6.img').read_bytes())==IMAGE,
                          secondary_init_hook=hook,board_compatible=compatible,dtb_cpus=cpus,dtb_pmu=pmu,modes=modes,
                          scope='Final R6 ARM instructions + embedded DTB through desktop BGRT republish, not a device dump. EFI addresses (not physical board claims), CPU register state, caches, GOP and WLAN success/failure modeled. No secondary runs.'),indent=2))
if __name__=='__main__': main()
