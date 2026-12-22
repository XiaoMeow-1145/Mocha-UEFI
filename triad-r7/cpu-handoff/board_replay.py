"""Execute the linked board installer; model EFI allocation, the sealed board and HIDREV."""
import hashlib
import struct

import unicorn as uc
from handoff_check import ACPI_GUID, R, board
from build_sd_diagnostic import PAGE, require
from resident_tests import AP, HID


def u32(data, offset): return struct.unpack_from('<I', data, offset)[0]
def u64(data, offset): return struct.unpack_from('<Q', data, offset)[0]


def check_profile(out, base):
    prefix=(out/'firmware-prefix.bin').read_bytes(); suffix=(out/'firmware-suffix.bin').read_bytes()
    syms={n:(int(a,16),t,0) for a,t,n in (line.split() for line in (out/'firmware.nm').read_text().splitlines())}
    rs={n:int(a,16) for a,_,n in (line.split() for line in (out/'resident.nm').read_text().splitlines())}
    raw=(out/'resident.bin').read_bytes()
    ap_pages={}
    for aff,iface in [(1,3),(2,1),(3,2)]:
        a=AP(raw,rs,aff,iface); a.enter()
        ap_pages[a.page]=bytes(a.m.mem_read(a.page,4096))
    dt=(base/'board-touch.dtb').read_bytes()
    aml=(base/'dsdt-1cpu.aml').read_bytes()
    start,low,hi,end=[syms[k][0] for k in ('_start','diagnostic_media','diagnostic_media_end','_end')]
    require(len(prefix)==PAGE+low-start and suffix[end-hi:end-hi+len(dt)]==dt, 'linked fixture extents')
    def case(name, count, good_chip=True):
        vm=board.Replay(prefix[PAGE:],syms); m=vm.uc; s=vm.s
        need=(end-start+4095)&~4095
        if need>vm.image_size: m.mem_map(start+vm.image_size,need-vm.image_size)
        m.mem_write(hi,suffix[:end-hi]); m.mem_write(s['__bss_start'],bytes(s['__bss_end']-s['__bss_start']))
        # No boot simulation. Supply the inputs the real resource gate reads;
        # run tegra_get_chip, the entire board guard, libfdt and ACPI code.
        m.mem_map(HID&~4095,4096); vm.put(HID,0x4011 if good_chip else 0x3511)
        vm.put(s['boot'],17); m.mem_write(s['mocha_touch_hw']+20,bytes((0x4a,0)))
        fdt=0x21000000; m.mem_map(fdt,(len(dt)+4095)&~4095); m.mem_write(fdt,dt); vm.put(board.GD+8,fdt)
        reads=[]; writes=[]
        def watch(machine,access,addr,size,value,_):
            (reads if access==uc.UC_MEM_READ else writes).append(addr)
        m.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,watch,begin=HID&~4095,end=HID|4095)
        offered=list(ap_pages.items())[:count]
        for pa, blob in offered:
            m.mem_map(pa,4096); m.mem_write(pa,blob)
            m.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,watch,begin=pa,end=pa+4095)
        table,box,timer=[R+x for x in (0x6000,0x7000,0x4700)]
        allocations=[]; installed=[]; flushes=[]; events=[]
        def pages(kind,mt,n,outptr):
            alloc=[(9,table),(0,box)]
            require(len(allocations)<len(alloc), 'unexpected AP allocation')
            typ,addr=alloc[len(allocations)]
            require((kind,mt,n)==(0,typ,1),'wrong table/parking allocation')
            m.mem_write(addr,bytes([0xa5])*4096); m.mem_write(outptr,struct.pack('<Q',addr)); allocations.append(mt)
            return 0
        def guid(ptr): require(bytes(m.mem_read(ptr,16))==ACPI_GUID,'unexpected EFI configuration GUID')
        def get(ptr,*_): guid(ptr); return installed[-1] if installed else 0
        def put(ptr,pa,*_): guid(ptr); installed.append(pa); return 0
        def event(kind,priority,cb,ctx):
            require(cb==s['winprobe_timer_before_ebs'] and ctx==s['timer_probe_resources'] and
                    vm.get(m.reg_read(board.UC_ARM_REG_SP)+4)==timer,'wrong timer event')
            vm.put(timer,R+0x4800); events.append((kind,priority)); return 0
        def flush(lo,hi,*_): flushes.append((lo,hi)); return 0
        for f in ('__efi_entry_check','__efi_exit_check','printf','puts'): vm.intercept(f,lambda *_:0)
        for f,fn in [('efi_allocate_pages',pages),('efi_get_configuration_table',get),('efi_install_configuration_table',put),
                     ('efi_create_event',event),('flush_dcache_range',flush)]: vm.intercept(f,fn)
        vm.put(s['systab']+60,s['efi_boot_services'])
        rc=vm.run(s['winprobe_install_acpi'],(R+0x4400,timer,0),count=15_000_000)
        require(reads==[HID] and not writes,'AP page read or MMIO mutation: '+str((reads,writes)))
        require(all(m.mem_read(pa,4096)==blob for pa,blob in offered), 'AP page modified')
        receipt=dict(case=name,modeled_resident_pages=count,page_accesses=0,hidrev_reads=len(reads),chip_writes=0,status=hex(rc))
        if not good_chip:
            require(rc==0x80000003 and not allocations and not installed and not flushes and not events,'invalid board was not rejected')
            return dict(receipt,enabled_giccs=0,installed=False)
        require(rc==0 and installed==[table] and allocations==[9,0] and flushes==[(box,box+4096)] and len(events)==1,
                f'ownerless installer resources: {rc:#x} {allocations} {installed} {flushes} {events}')
        def sdt(addr):
            n=vm.get(addr+4); require(36<=n<=4096 and table<=addr<=table+4096-n,'out-of-allocation SDT')
            blob=bytes(m.mem_read(addr,n)); require(sum(blob)%256==0,'SDT checksum'); return blob
        rsdp=bytes(m.mem_read(table,36))
        require(rsdp[:8]==b'RSD PTR ' and rsdp[15]==2 and sum(rsdp[:20])%256==sum(rsdp)%256==0,'RSDP checksum')
        rsdt=sdt(u32(rsdp,16)); xsdt=sdt(u64(rsdp,24)); require(rsdt[:4]==b'RSDT' and xsdt[:4]==b'XSDT','ACPI roots')
        root=[x for x, in struct.iter_unpack('<I',rsdt[36:])]
        require(root==[x for x, in struct.iter_unpack('<Q',xsdt[36:])], 'RSDT / XSDT entries differ')
        tables=[sdt(pa) for pa in root]; require([b[:4] for b in tables]==[b'FACP',b'APIC',b'GTDT',b'SSDT'],'unexpected ACPI root')
        f,madt=tables[:2]; dsdt=sdt(u32(f,40))
        require(dsdt[:4]==b'DSDT' and dsdt[36:]==aml[36:] and f[129:131]==bytes(2),'namespace or ARM boot flags')
        g=madt[44:120]; d=madt[120:]
        require(g[:2]==bytes([11,76]) and d[:2]==bytes([12,24]) and len(d)==24 and u64(d,8)==0x50041000 and d[20]==2,'not 1 GICC + GICD v2')
        require([u32(g,i) for i in (4,8,12,16,20)]==[0,0,1,1,176] and
                [u64(g,i) for i in (24,32,68)]==[box,0x50042000,0],'incorrect CPU0 GICC')
        require(bytes(m.mem_read(box,4096))==bytes([255])*4+bytes(4092),'CPU0 mailbox became active')
        return dict(receipt,enabled_giccs=1,gicc_uid=0,mpidr='0x0',reserved_parking_pages=1,
                    dsdt_sha256=hashlib.sha256(dsdt).hexdigest(),madt_sha256=hashlib.sha256(madt).hexdigest(),installed=True)
    rows=[case('no-resident',0),case('two-unowned-residents',2),case('three-unowned-residents',3),case('wrong-board',3,False)]
    require(len({r['madt_sha256'] for r in rows if r['installed']})==1,'unowned receipt affected MADT')
    return rows
