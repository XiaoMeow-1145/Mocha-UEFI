"""Independent static extent, provenance, policy and host-native guard checks."""
import hashlib
import json
from collections import Counter
from pathlib import Path
import shutil

from build import AUD, GPU, GUARD, HERE, MEDIA, PE, PINS, REPLAY, ROOT, fw, require, sha
from link_checks import linked, symbols
from table_checks import check_tables
from checks import memory, tree
from guard_checks import exercise


CHUNK = 4 << 20
ZERO = bytes(CHUNK)


def read_json(path):
    return json.loads(path.read_bytes())


def envelope(work, out):
    layout = read_json(out/'layout.json')
    p = (out/'firmware-prefix.bin').read_bytes()
    s = (out/'firmware-suffix.bin').read_bytes()
    ctl = [(PE/f'firmware-{part}.bin').read_bytes() for part in ('prefix','suffix')]
    names = symbols((out/'firmware.nm').read_text())
    dt = out/'board-touch.dtb'
    m = memory(work,layout,names,dt,ctl,p,s)
    require(fw.digest(p)==layout['prefix_sha256'] and fw.digest(s)==layout['suffix_sha256'] and
            len(p)==layout['disk_offset'] and layout['disk_bytes']==fw.DISK_SIZE and
            layout['suffix_offset']==len(p)+fw.DISK_SIZE and len(s)==layout['suffix_bytes'], 'Extent readback mismatch')
    br = work/'firmware.bin'
    zero = hashlib.sha256()
    with br.open('rb') as f:
        require(f.read(len(p)-fw.PAGE)==p[fw.PAGE:], 'Code inside Android prefix differs from final link')
        for _ in range(fw.DISK_SIZE//CHUNK):
            data=f.read(CHUNK)
            require(data==ZERO, 'RAM media slot contains nonzero data or is short')
            zero.update(data)
        end=f.read()
    require(s==end+dt.read_bytes()+bytes(m['padding_bytes']), 'Final data, exact DT and padding differ from link')
    # Hash the logical join independently, without opening an image for write.
    g=MEDIA/'mocha-triad-r7.gpt'; combined=hashlib.sha256(p); disk=hashlib.sha256()
    require(g.is_file() and not g.is_symlink() and g.stat().st_size==fw.DISK_SIZE, 'Not the fixed regular-file GPT')
    with g.open('rb') as f:
        while data:=f.read(CHUNK):
            combined.update(data); disk.update(data)
    require(disk.hexdigest()==PINS[g], 'Different PE1 GPT in final rescan')
    combined.update(s)
    return m,dict(prefix_bytes=len(p),prefix_sha256=fw.digest(p),link_code_bytes=len(p)-fw.PAGE,
        raw_reserved_bytes=fw.DISK_SIZE,raw_reserved_all_zero=True,raw_reserved_sha256=zero.hexdigest(),
        suffix_offset=layout['suffix_offset'],suffix_bytes=len(s),suffix_sha256=fw.digest(s),
        suffix_link_tail_bytes=len(end),dtb_sha256=sha(dt),dtb_offset=m['dtb_offset'],
        expected_join_bytes=layout['image_bytes'],expected_join_sha256=combined.hexdigest(),
        joined_gpt_sha256=disk.hexdigest(),packed_image_written=False)


def provenance(work):
    # Include the actual tools, command templates, table/checksum definitions, board
    # selection and host fixture inputs, in addition to every linked input and release pin.
    paths = [fw.BOARD/p for p in ('.config','.u-boot.cmd','.u-boot-nodtb.bin.cmd','common/.main.o.cmd',
        'arch/arm/lib/.crt0.o.cmd','drivers/block/.blk-uclass.o.cmd')]
    paths.extend(sorted((fw.BOARD/'lib/efi_loader').glob('.*.o.cmd')))
    paths.extend(fw.SOURCE/p for p in ('include/acpi/acpi_table.h','arch/arm/include/asm/acpi_table.h',
        'lib/tables_csum.c','scripts/dtc/libfdt/fdt.c','scripts/dtc/libfdt/fdt_ro.c',
        'drivers/block/blkmap.c','drivers/block/blkmap_helper.c'))
    paths.extend(ROOT/p for p in ('windows-desktop/avwifi-board/check_r6.py',
        'windows-desktop/touch-board/pack_winpe.py','windows-desktop/build_sd_touch.py'))
    # Release helper selects the ASL compiler from the host; keep its actual file hash.
    from board_namespace import IASL
    paths.extend(fw.USR/'bin'/name for name in ('arm-linux-gnueabihf-nm','arm-linux-gnueabihf-objdump',
        'arm-linux-gnueabihf-objcopy','arm-linux-gnueabihf-ld.bfd','arm-linux-gnueabihf-gcc','fdtget','fdtput'))
    paths.extend([Path(shutil.which(str(IASL))), Path(shutil.which('cc'))])
    result={}
    for f in paths:
        require(f.is_file(),'Missing compiler/recipe input: '+str(f))
        result[str(f.relative_to(ROOT)) if f.is_relative_to(ROOT) else str(f)] = sha(f)
    return result


def verify(work, out):
    tables=check_tables(work,out)
    link=linked(work,out)
    # Checking full multisets detects a hidden addition with the same local name.
    multiset=lambda p:Counter(x.split()[2] for x in p.read_text().splitlines() if len(x.split())==3)
    old=multiset(PE/'firmware.nm'); now=multiset(out/'firmware.nm')
    require(now==old+Counter({'gpu_ssdt':1}), 'Defined-symbol multiset differs from passive contract')
    link.update(r6_defined_symbol_lines=old.total(),candidate_defined_symbol_lines=now.total())
    dtb=out/'board-touch.dtb'; board=tree(dtb); guard=exercise(work,dtb,GUARD)
    require(len(guard)==18 and [k for k,v in guard.items() if v=='accept']==['sealed-RMI','sealed-MXT'], 'Unexpected guard profile')
    mem, ext=envelope(work,out)
    med=read_json(MEDIA/'media.json'); rep=read_json(REPLAY); packages=med['signed_packages']; audio=packages['Audio']; touch=packages['Touch']
    require(med['storage']=={'SanPolicy':3,'NoAutoMount':1} and audio['version']=='0.2.0.0' and touch['version']=='0.2.1.0' and
        all(p['embedded_sys_verified'] and p['current_time_no_override'] for p in (audio,touch)) and rep['result']=='pass' and
        rep['executed_sys_sha256']==med['member_sha256']['Drivers/Audio/MochaAud.sys']=='69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d' and
        rep['acoustic_validation'] is False and rep['case_count']==29 and all(c['status']=='pass' for c in rep['cases'].values()), 'Frozen media/host speaker evidence changed')
    require(med['files']['mocha-triad-r7.gpt']['sha256']==ext['joined_gpt_sha256'] and
        sha(MEDIA/'boot.wim')==med['files']['boot.wim']['sha256']=='51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561', 'Media and WIM pins disagree')
    return dict(scope='Offline exterior only. No device, guest, privilege change, target execution, disk mutation, or physical measurements.',
        tables=tables,linked=link,board=board,board_guard_native_cases=guard,memory=mem,extent_rescan=ext,
        recipe_and_tool_sha256=provenance(work),speaker=dict(version=audio['version'],hid='MOCH0002',
            source_asl_sha256=sha(AUD),driver_raw_sha256=rep['executed_sys_sha256'],reused_pe1_signed_package=audio,
            prior_host_signed_replay_cases=rep['case_count'],prior_host_signed_replay_sha256=sha(REPLAY),prior_replay_rerun=False,
            new_firmware_audio_mmio_actions=0,physical_playback=None,acoustic_result=None),
        gpu=dict(hid='MOCH0016',source_asl_sha256=sha(GPU),ssdt_sha256=sha(out/'gpu.aml'),bytes=133,
            intent='PnP resource descriptions only; no new register access, power/clock action, or GPU driver.',
            new_firmware_gpu_actions=0,physical_pnp=None,driver_bind=None,acceleration=None),
        cpu=dict(exposed=['CPU0'],gicc_count=1,boot_affinity_required=0,ap_launch=False,ap_parking_code=False,
            mp_services_queried=False,mp_services_observation=None,physical_cpu_scheduling=None),
        storage=dict(profile='Original R6 SD3 controller probe, EFI boot from RAM blkmap partition 1 only.',
            physical_write_return_blocks=0,physical_erase_return_blocks=0,sdmmc1_and_emmc_disabled=True,
            pe1_registry_policy=med['storage'],pe1_files=med['files'],pe1_manifest_sha256=sha(MEDIA/'media.json')),
        touch=dict(board_profile='Tegra124 / Xiaomi Mi Pad A0101; require online sealed RMI at 0x20 or MXT at 0x4a.',
            dtb_matches_r6=True,staged_sources_match_r6=True,reused_pe1_signed_package=touch,physical_input=None),
        radio='No Wi-Fi owner or device in published ACPI namespace; SD1 disabled; no Wi-Fi firmware operations added.',
        physical_results=dict(boot=None,cpu_scheduling=None,mp_services=None,gpu_pnp=None,gpu_binding=None,
            gpu_acceleration=None,speaker=None,acoustic=None,touch=None,temperature=None,sd_io=None),
        hardware_executed=False,guest_executed=False,final_image_packed=False)
