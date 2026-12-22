"""Inspect actual linked ARM instructions; no emulator, guest or device."""
import json
import re
import struct

from build import EXPECTED, PE, fw, require, run, sha

BIN = fw.USR/'bin'
NM = BIN/'arm-linux-gnueabihf-nm'
DUMP = BIN/'arm-linux-gnueabihf-objdump'
NEW_REFS = {'mocha_touch_hw','mocha_touch_platform_stage','ofnode_get_addr','ofnode_get_addr_size_index',
            'ofnode_read_string','strcmp','tegra_get_chip'}
FORBID = re.compile(r'mocha_ap_|parking_v1|cpu_extra_aml|mocha_smc|mocha_(?:try|start|prepare|install)_ap|reset_vector|evp_lock|invalidate_dcache_range|powergate|startupallaps|startupthisap',re.I)


def symbols(text):
    return {k:int(a,16) for a,k in re.findall(r'^([\da-f]+) \S (\S+)$',text,re.M)}


def prefix_va(prefix, start, va, n):
    pos=fw.PAGE+va-start
    require(fw.PAGE <= pos <= len(prefix)-n,'Address outside plain prefix: '+hex(va))
    return prefix[pos:pos+n]


def edges(text, own):
    return sorted({target for target in re.findall(r'\t(?:b(?:l|x|lx)?(?:eq|ne|hs|lo|hi|ls|ge|lt|gt|le|pl|mi|cc|cs|vs|vc)?)\s+[0-9a-f]+ <([^>]+)>',text)
                   if target.split('+',1)[0]!=own})


def scan_old_code(prefix, suffix):
    old=(EXPECTED/'firmware-prefix.bin').read_bytes(); s=symbols((EXPECTED/'firmware.nm').read_text()); start=s['_start']
    signatures={
        'AP_reset_entry_without_relocated_tail':prefix_va(old,start,s['mocha_ap_entry'],s['mocha_ap_entry_text_end']-s['mocha_ap_entry']-4),
        'AP_parking_assembly':prefix_va(old,start,s['parking_v1'],s['parking_v1_end']-s['parking_v1']),
        'AP_aml_extension':prefix_va(old,start,s['cpu_extra_aml'],94)}
    require(all(n>=90 and raw not in prefix and raw not in suffix and old.count(raw)==1
                for raw in signatures.values() for n in (len(raw),)),'Prior AP assembly or AML found in the exterior')
    return {k:dict(bytes=len(v),sha256=fw.digest(v),extent_hits=0) for k,v in signatures.items()}


def linked(work,out):
    p=(out/'firmware-prefix.bin').read_bytes(); suffix=(out/'firmware-suffix.bin').read_bytes()
    text=(out/'firmware.nm').read_text(); sym=symbols(text); start=sym['_start']; ctl=symbols((PE/'firmware.nm').read_text())
    require(text==run([NM,'-n','--defined-only',work/'firmware.elf']) and set(sym)==set(ctl)|{'gpu_ssdt'} and
        not any(re.search(r'mocha_ap_|parking_v1|cpu_extra_aml|mocha_smc',n,re.I) for n in sym), 'Final nm symbol set differs')
    # The whole U-Boot image still contains unrelated Tegra board helpers. The ACPI object must not reference them.
    old=work/'acpi.o'; obj=work/'passive-acpi.o'; undef=lambda o:set(run([NM,'-u',o]).split()[1::2]); a,b=undef(old),undef(obj)
    require(b==a|NEW_REFS and not FORBID.search('\n'.join(b)), 'Unapproved publisher dependency')
    targets=lambda text:set(re.findall(r'^\s*[0-9a-f]+\s+R_ARM_\w+\s+(\S+)',text,re.M))
    oldrel=targets(run([DUMP,'-r',old])); rel=run([DUMP,'-r',obj]); newrel=targets(rel)
    require(newrel==oldrel|NEW_REFS|{'.rodata.gpu_ssdt'} and not FORBID.search(rel), 'Unapproved publisher relocation')
    # Normalize only the filename banner so the static audit text is reproducible across work dirs.
    (out/'publisher-relocations.txt').write_text(rel.replace(str(work)+'/', ''))
    dis=lambda name,elf='firmware':run([DUMP,'--disassemble='+name,work/(elf+'.elf')])
    name='winprobe_install_acpi'; d=dis(name); d0=dis(name,'control'); calls=edges(d,name); calls0=edges(d0,name)
    require(set(calls)==set(calls0)|(NEW_REFS-{'mocha_touch_hw'}) and not FORBID.search('\n'.join(calls)) and
        re.search(r'\t(?:blx|bx|smc|hvc|svc|sev|wfe|mcr|mcrr)\b|\t(?:ldr|mov)\S*\s+pc\b',d) is None,'Unreviewed installer call or indirect dispatch')
    require(not any(s in d for s in ('0x40000000','0x6000f100','0x6000c200','0x82000001')), 'An excluded AP control literal survived')
    enumrun=lambda o:run([NM,'-n','-S','--defined-only',o]); sz={k:int(n,16) for n,k in re.findall(r'^[\da-f]+ ([\da-f]+) \S (\S+)$',enumrun(work/'firmware.elf'),re.M)}
    inst=prefix_va(p,start,sym[name],sz[name]); require(all((ins&0x0ffffff0)!=0x01600070 for ins, in struct.iter_unpack('<I',inst)),'SMC encoding in installer')
    require(d.index('<tegra_get_chip>') < d.index('<mocha_touch_platform_stage>') < d.index('<efi_allocate_pages>'),
            'Guard no longer precedes table allocation')
    required=(r'cmp\s+r0, #64\b',r'cmp\s+r0, #17\b',r'cmp\s+r3, #74\b',r'cmpne\s+r3, #32\b',
              r'mrc\s+15, 0, r3, cr0, cr0, \{5\}[^\n]*\n[^\n]*bics\s+r3, r3, #-16777216[^\n]*\n[^\n]*\n[^\n]*bne\s+[0-9a-f]+ <winprobe_install_acpi\+0x2bc>')
    require(all(re.search(x,d) for x in required),'Missing matched touch guard or nonzero-affinity rejection')
    require(d.count('<efi_allocate_pages>')==2 and '<flush_dcache_range>' in d and
        re.search(r'mvn\s+r3, #0.*?strb\s+r3, \[r5\].*?strb\s+r3, \[r5, #3\]',d,re.S),'CPU0 invalid mailbox differs')
    hid=dis('tegra_get_chip'); touch=dis('mocha_touch_platform_stage')
    require('0x70000000' in hid and '0x804' in hid and not edges(hid,'tegra_get_chip') and not edges(touch,'mocha_touch_platform_stage') and
        not re.search(r'\t(?:str\w*|stm\w*|smc)\s',hid+touch),'Hardware ID or sealed state getter not read-only')
    # Check actual literal-pool value (from output bytes) and the compiled length for each memcpy.
    for k,size in [('cpu_aml',611),('gpu_ssdt',133)]:
        require(sz[k]==size,'Wrong linked data size: '+k)
        region=re.search(r'\bmovw?\s+r2, #'+str(size)+r'\b(?:(?!<memcpy>).)*?<memcpy>',d,re.S)
        require(region is not None,'Missing fixed memcpy for '+k)
        lit=re.search(r'ldr\s+r1, \[pc, #[0-9]+\]\s+@ ([0-9a-f]+)',region[0]); require(lit is not None,'Missing linked literal for '+k)
        require(int.from_bytes(prefix_va(p,start,int(lit[1],16),4),'little')==sym[k], 'Incorrect installed source pointer: '+k)
    for count in (647,144,52,68):
        require(re.search(r'\bmovw?\s+r2, #'+str(count)+r'\b(?:(?!<winacpi_header>|<memcpy>).){0,580}<winacpi_header>',d,re.S),'Missing fixed table length '+str(count))
    require(all(re.search(x,d) for x in (r'\bmov\s+r7, #76\b',r'\bmov\s+r3, #11\b',r'\bmovw\s+r2, #6156\b',r'\badd\s+r0, r4, #524\b',r'\badd\s+r3, r4, #600\b',r'\bcmp\s+r3, #4\b')), 'Compiled GICC, immediately following GICD, or root entry count changed')
    for k,table,size,shift in [('cpu_aml','dsdt-1cpu.aml',611,36),('gpu_ssdt','gpu.aml',133,0)]:
        expected=(out/table).read_bytes()[shift:]
        require(len(expected)==size and prefix_va(p,start,sym[k],size)==expected and p.count(expected)==1 and expected not in suffix,'Mismatched/duplicate linked bytes: '+k)
    chain=json.loads((PE/'verification.json').read_bytes())['linked_call_edges']
    for caller,targets0 in chain.items():
        code=dis(caller); locations=[code.index('<'+target+'>') for target in targets0]
        if caller in ('__wrap_main_loop','efi_init_obj_list','efi_exit_boot_services'): require(locations==sorted(locations),'Boot/touch handoff order changed: '+caller)
    require(set('__wrap_'+x for x in fw.WRAP)<=set(sym) and not set(sym)&{'mocha_wifi_prepare','start_windows','start_checked_sd','mocha_touch_boot_ready','probe_write','mocha_sd_prepare_wp','legacy_card_main_loop','boot_logo_bitmap'} and
        b'/EFI/BOOT/BOOTARM.EFI\0' in p and b'blkmap %d:1\0' in p,'Incorrect RAM or radio handoff')
    for k in ('__wrap_blk_dwrite','__wrap_blk_derase'):
        require(sz[k]==8 and prefix_va(p,start,sym[k],8)==bytes.fromhex('0000a0e31eff2fe1'),'Physical block return not zero: '+k)
    require(prefix_va(p,start,sym['efi_reset_system'],4)==bytes.fromhex('1eff2fe1'),'Post-EBS reset policy changed')
    (out/'publisher.arm.txt').write_text('\n'.join(code.replace(str(work)+'/','') for code in (d,hid,touch,dis('winacpi_header'))))
    negative=scan_old_code(p,suffix)
    return dict(installer_va=hex(sym[name]),installer_bytes=len(inst),installer_exterior_offset=fw.PAGE+sym[name]-start,installer_sha256=fw.digest(inst),
        full_defined_symbol_names=len(sym),new_defined_symbols_vs_exact_r6=['gpu_ssdt'],removed_defined_symbols=[],
        installer_direct_calls=calls,installer_new_direct_calls_vs_exact_r6=sorted(set(calls)-set(calls0)),
        publisher_relocation_targets=sorted(newrel),new_publisher_relocations=sorted(newrel-oldrel),
        added_assembly_objects=[],linked_ap_symbols=[],ap_call_sites=[],ap_launch_relocations=[],installer_indirect_branches=0,
        forbidden_old_code_samples=negative,inherited_board_power_helpers='Existing whole-image Tegra board power helpers remain, as in released R6; not called/referenced by ACPI publisher.',
        cpu_table=dict(gicc_bytes=76,gicd_bytes=24,madt_bytes=144,population='CPU0 only, zero affinity required before allocation',invalid_cpu0_mailbox_id='0xffffffff',reserved_pages=1,ap_mailboxes=0),
        aml_body=dict(va=hex(sym['cpu_aml']),image_offset=fw.PAGE+sym['cpu_aml']-start,bytes=611),
        gpu_ssdt=dict(va=hex(sym['gpu_ssdt']),image_offset=fw.PAGE+sym['gpu_ssdt']-start,bytes=133),
        matched_r6_touch_and_dispatch_call_edges=chain,sd_write_erase_return_blocks=0,post_ebs_reset='bx lr',
        inherited_timer='R6 BeforeExitBootServices diagnostic uses the boot CPU virtual timer and reads GIC, unchanged; not a GPU/audio owner or an AP launch.')
