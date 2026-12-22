#!/usr/bin/python3 -B
"""Join the two dated observations to static ACPI and Windows bytes in the 12/7 image."""
import argparse
import copy
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD, ROOT = HERE.parent, HERE.parents[1]
sys.path[:0] = [str(TRIAD / 'cpu-mp-field'), str(ROOT / 'windows-desktop/touch-pe')]
from replay import IMAGE, OUT, Packed, need, regular
import media

IMAGE_PATH = OUT / IMAGE
SERIES = '-passive-cpu-mp-channel-'
DEC7, DEC5 = '2026-12-07', '2026-12-05'
FIELD_PIN = '6ac15e4f08677c2c72d5506d167edd7d5eff67c1b2d2aa6f1fc40b48918f72e1'
HISTORY_PIN = '2f42a3b46052c879bb339924cc7be00bedc551ba0c1be95588e9c117ecf73706'
BYTE_SOURCE = ROOT / 'cpu-r6/firmware/r6-final-cpu.json'
DSDT_SOURCE = OUT.parent / 'passive-board/dsdt-1cpu.aml'
PRIOR_HAL = TRIAD / 'cpu-hal-mailbox/receipt.json'
HAL_RECEIPT_PIN = 'e32c1f43de36a9704762a5749634d459fe15c3f375c49f37ff23ad39030b6719'


def document(path, expected):
    data = regular(path).read_bytes()
    need(media.digest(data) == expected, 'document digest: ' + path.name)
    return json.loads(data)


def session(field, boot, date, image_hash):
    name = date + SERIES + 'boot.json'
    link = field['same_session']
    need(field['date_local'] == date and boot['host_start'][:10] == boot['host_end'][:10] == date
         and link['boot_receipt'] == name and media.sha(TRIAD / name) == link['boot_receipt_sha256'],
         'session date or transfer receipt')
    host = boot['host_image']
    need((TRIAD / host['path']).resolve() == IMAGE_PATH and host['bytes'] == IMAGE_PATH.stat().st_size
         and host['sha256'] == link['host_image_sha256'] == image_hash, 'session image')


def pre_ebs(field):
    observed, reader = field['observed'], field['reader_interpretation']
    lines = ('begin schema=mp-query/1 phase=pre-ebs r6_binding=none',
             'locate name=GOP status=0x00000000 interface=present',
             'locate name=MP status=0x8000000e interface=unknown', 'end result=mp_not_found rc=0x8000000e')
    need(all(line in field['observed_lines'] for line in lines) and observed['phase'] == 'pre-ebs'
         and observed['gop'] == {'status': '0x00000000', 'interface': 'present'}
         and observed['mp'] == {'status': '0x8000000e', 'interface': 'unknown'}
         and observed['result'] == 'mp_not_found' and observed['query_rc'] == '0x8000000e'
         and reader['mp_status_name'] == 'EFI_NOT_FOUND' and reader['mp_methods_called'] is False, 'EFI transcript')
    missing = field['outcomes_unobserved_in_this_capture']
    need(missing.get('device_parking_physical_address') is None and reader['mp_processor_counts'] is None
         and reader['mp_processor_records'] is None and all(
        missing[k] is None for k in ('predecessor_identity_and_contract', 'secondary_core_entry_and_handoff',
                                     'windows_console_reached', 'windows_per_core_scheduling')), 'unobserved field')
    return dict(date=field['date_local'], observation_sha256=FIELD_PIN, transfer_sha256=field['same_session']['boot_receipt_sha256'],
                photo_ref=field['photo_refs'][0], phase=observed['phase'], gop=observed['gop'], mp=observed['mp'],
                result=observed['result'], mp_methods_called=False, mp_processor_counts=None, mp_processor_records=None,
                secondary_entry_and_handoff=None, device_parking_physical_address=None,
                windows_console_reached=None, windows_per_core_scheduling=None)


def operations(data, base, mode, groups):
    """Check consecutive instructions at each linked VA (firmware) or RVA (HAL)."""
    dis = capstone.Cs(capstone.CS_ARCH_ARM, mode)
    for address, text in groups.items():
        wanted = text.split(' | ')
        at = address - base
        seq = dis.disasm(data[at:at+4*len(wanted)], address, count=len(wanted))
        need([f'{i.mnemonic} {i.op_str}' for i in seq] == wanted, 'instructions at ' + hex(address))


def publisher(p):
    operations(p.head, p.base, capstone.CS_MODE_ARM, {
        0x80a821ac: 'mrc p15, #0, r3, c0, c0, #5 | bics r3, r3, #0xff000000 | str r3, [sp, #0x2c] | bne #0x80a82074',
        0x80a82204: 'mov r2, #1 | mov r1, #9 | mov r0, #0 | add r3, sp, #0x50 | bl #0x80a68694 | subs r7, r0, #0 | bne #0x80a82080',
        0x80a82220: 'mov r1, r7 | mov r2, #1 | add r3, sp, #0x58 | bl #0x80a68694 | subs r7, r0, #0 | bne #0x80a8278c | ldr r5, [sp, #0x58]',
        0x80a822ac: 'mov r3, #0xb | mov r8, #1 | mov r7, #0x4c | strb r3, [sp, #0xa8]',
        0x80a822d8: 'strb r7, [sp, #0xa9] | str r8, [sp, #0xb4] | str r8, [sp, #0xb8] | str r3, [sp, #0xc8] | str r5, [sp, #0xc0]',
        0x80a82340: 'mov r2, r7 | add r1, sp, #0xa8 | add r0, r4, #0x20c | bl #0x80a0451c',
        0x80a82350: 'movw r2, #0x180c | mov fp, #2 | add r3, r4, #0x258 | strh r2, [r3]',
        0x80a8237c: 'mov r2, #0x90 | str r6, [r4, #0x264] | bl #0x80a81d08',
    })
    need(p.sym('efi_allocate_pages') == 0x80a68694 and p.sym('memcpy') == 0x80a0451c
         and p.sym('winacpi_header') == 0x80a81d08, 'publisher call targets')
    for pc, symbol in ((0x80a822d0, 'cpu_aml'), (0x80a82418, 'gpu_ssdt')):
        word, = struct.unpack_from('<I', p.head, pc-p.base)
        literal, = struct.unpack_from('<I', p.head, pc+8+(word & 0xfff)-p.base)
        need(word >> 12 == 0xe59f1 and literal == p.sym(symbol), 'publisher AML input')


def aml(p, work, digest):
    reference = regular(DSDT_SOURCE).read_bytes()
    d, s = (p.sym(n)-p.base for n in ('cpu_aml', 'gpu_ssdt'))
    dsdt = reference[:36] + p.head[d:d+len(reference)-36]
    ssdt = p.head[s:s+struct.unpack_from('<I', p.head, s+4)[0]]
    need(dsdt == reference and len(dsdt) == 647 and media.digest(dsdt) == digest, 'linked DSDT body')
    need(media.digest(ssdt) == 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc', 'linked SSDT')
    texts = []
    for sig, data in [('DSDT', dsdt), ('SSDT', ssdt)]:
        need(data[:4] == sig.encode() and struct.unpack_from('<I', data, 4)[0] == len(data)
             and sum(data) % 256 == 0, sig + ' length or checksum')
        (work / (sig+'.aml')).write_bytes(data)
        subprocess.run([ROOT/'.deps/acpica/usr/bin/iasl', '-d', sig+'.aml'], cwd=work, check=True, capture_output=True)
        texts.append(re.sub(r'/\*.*?\*/|//[^\n]*', '', (work / (sig+'.dsl')).read_text(), flags=re.S))
    devices = [re.findall(r'\bDevice\s*\((\w+)\)', t) for t in texts]
    cpu = re.findall(r'Scope\s*\(\\?_SB\)\s*\{\s*Device\s*\((CPU\d+)\)\s*\{\s*'
                     r'Name\s*\(_HID,\s*"(ACPI0007)"\s*\)\s*Name\s*\(_UID,\s*(Zero)\s*\)\s*\}', texts[0])
    need(cpu == [('CPU0', 'ACPI0007', 'Zero')] and devices == [['CPU0','SDC3','MTCH','AUD0'], ['G20A']]
         and sum(t.count('"ACPI0007"') for t in texts) == 1 and not any(re.search(r'\bProcessor\s*\(', t) for t in texts),
         'processor namespace')
    return dict(dsdt_sha256=digest, dsdt_body_file_offset=2048+d, dsdt_body_bytes=len(dsdt)-36,
                ssdt_sha256=media.digest(ssdt), ssdt_file_offset=2048+s, ssdt_bytes=len(ssdt),
                processor_devices=[dict(path=r'\_SB.CPU0', hid=cpu[0][1], uid=0)])


def madt(data, namespace):
    need(data[:4] == b'APIC' and len(data) >= 44 and struct.unpack_from('<I', data, 4)[0] == len(data)
         and data[8] == 3 and sum(data) % 256 == 0, 'MADT header or checksum')
    rows, distributors, at = [], [], 44
    while at < len(data):
        kind, size = data[at:at+2]
        need((kind, size) in ((11,76), (12,24)) and at+size <= len(data), 'MADT entry bounds or kind')
        if kind == 11:
            iface, uid, flags, version, gsiv, parked, base = struct.unpack_from('<5IQQ', data, at+4)
            mpidr, = struct.unpack_from('<Q', data, at+68)
            rows.append(dict(offset=at, bytes=size, interface=iface, uid=uid, flags=hex(flags), enabled=bool(flags & 1),
                             parking_protocol_version=version, fixture_physical_parked_address=hex(parked),
                             gicc_base=hex(base), mpidr=hex(mpidr), performance_gsiv=gsiv))
        else:
            distributors.append((at, struct.unpack_from('<Q', data, at+8)[0], data[at+20]))
        at += size
    need([r['uid'] for r in rows] == [n['uid'] for n in namespace] == [0], 'GICC / AML population')
    r = rows[0]
    need((r['offset'], r['interface'], r['flags'], r['parking_protocol_version'], r['fixture_physical_parked_address'],
          r['gicc_base'], r['mpidr'], r['performance_gsiv']) == (44,0,'0x1',1,'0x20007000','0x50042000','0x0',176),
         'CPU0 GICC fields')
    need(distributors == [(120,0x50041000,2)], 'GIC distributor')
    return dict(sha256=media.digest(data), bytes=len(data), revision=data[8], checksum_mod_256=sum(data) % 256,
                gicc=rows, gicd=dict(offset=120, bytes=24, base=hex(distributors[0][1]), version=distributors[0][2]),
                secondary_gicc_entries=[], byte_source=str(BYTE_SOURCE.relative_to(ROOT)),
                address_source='The host replay allocator supplied the CPU0 address. The 12/7 device address is unobserved.',
                madt_hex=data.hex())


def windows(work, packed, audit):
    wim = work/'boot.wim'
    media.copy_wim(media.fat_volume(IMAGE_PATH, packed.disk_offset), wim)
    wim_hash = media.sha(wim)
    need(wim_hash == audit['inherited_wim_sha256'], 'embedded boot WIM')
    prior = document(PRIOR_HAL, HAL_RECEIPT_PIN)
    hal, nt = [media.wim_file(wim, 'Windows/System32/'+name) for name in ('hal.dll', 'ntoskrnl.exe')]
    need(media.digest(hal) == prior['hal'] and media.digest(nt) == prior['nt'] and prior['boot_wim'] != wim_hash,
         'HAL/kernel pair from the earlier mailbox evidence')
    with pefile.PE(data=nt, fast_load=True) as kernel, pefile.PE(data=hal, fast_load=True) as h:
        kernel.parse_data_directories(directories=[1])  # Imports. HAL also needs exports and file version.
        h.parse_data_directories(directories=[0,2])
        name = b'HalStartNextProcessor'
        need(any(d.dll.lower() == b'hal.dll' and any(i.name == name for i in d.imports) for d in kernel.DIRECTORY_ENTRY_IMPORT)
             and any(x.name == name and x.address == 0xb621 and not x.forwarder for x in h.DIRECTORY_ENTRY_EXPORT.symbols),
             'kernel import or HAL export')
        ver = h.VS_FIXEDFILEINFO[0]
        need((h.FILE_HEADER.Machine, h.OPTIONAL_HEADER.Magic, h.OPTIONAL_HEADER.ImageBase, ver.FileVersionMS, ver.FileVersionLS)
             == (0x1c4,0x10b,0x80010000,10 << 16,15035 << 16), 'ARMNT PE32 HAL file version')
        image = h.get_memory_mapped_image()
    need(image[0xcaec:0xcaf0] == b'APIC' and struct.unpack_from('<I', image, 0x5264)[0] == 0xc000000d, 'HAL literals')
    operations(image, 0, capstone.CS_MODE_THUMB, {
        0xcaa2: 'ldr r1, [pc, #0x48]', 0xcab2: 'bl #0xcaf0', 0xcb00: 'add.w sl, r4, #0x2c',
        0xcb54: 'cmp r7, #0xb | bne #0xcb78 | ldrb r3, [r0, #1] | cmp r3, #0x28 | blo #0xcb78 | ldr r3, [r0, #0xc] | tst.w r3, #1 | beq #0xcb6c | adds r1, r1, #1',
        0xcbea: 'mov.w r8, #1', 0xcc2c: 'ldr r3, [r4, #0xc] | tst.w r3, r8 | beq #0xccac | ldr r7, [r4, #0x18] | ldr r1, [r4, #0x1c] | ldr r2, [r4, #0x10]',
        0xcc3c: 'bl #0x6aec | cmp r0, #0 | beq.w #0x144f0 | mov r2, r5 | mov r0, r7 | bl #0xcd2c',
        0x144f0: 'cmp r2, #1 | bne #0x144fc | orrs.w r3, r7, r1 | bne.w #0xcc46',
        0xcd44: 'strd r0, r1, [r4, #0x18] | bl #0xe9fc | str r0, [r4, #0x20]',
        0xb650: 'bl #0x3153c', 0x315b6: 'bl #0x5208', 0x5214: 'cmp r0, r3 | bhs #0x525e',
        0x5226: 'ldrd r2, r3, [r5, #0x18] | orrs r3, r2 | beq #0x525e | ldr r4, [r5, #0x20]',
        0x5250: 'dsb sy | movs r0, #0 | ldr r3, [r5] | str r3, [r4]', 0x525e: 'ldr r0, [pc, #4]',
    })
    guards = {r['case']: r['hal_status'] for r in prior['cases'] if r['case'] in ('index-outside-count','no-mailbox')}
    need(guards == {'index-outside-count':'0xc000000d','no-mailbox':'0xc000000d'}, 'prior synthetic guards')
    return dict(embedded_wim_sha256=wim_hash, wim_index=media.wim_index(wim), hal_sha256=media.digest(hal),
                ntoskrnl_sha256=media.digest(nt), hal_version='10.0.15035.0', kernel_import=name.decode(),
                hal_thumb_export_rva='0xb621', gicc_type_and_enable_test_rva='0xcb54',
                address_low_high_version_load_rvas=['0xcc34','0xcc36','0xcc38'], conditional_v1_nonzero_test_rva='0x144f0',
                internal_physical_and_mapped_address_store_rvas=['0xcd44','0xcd4c'], mailbox_writer_rva='0x5208',
                publish_barrier_and_id_store_rvas=['0x5250','0x5258'], prior_synthetic_guards=guards,
                prior_wim_sha256=prior['boot_wim'], prior_receipt_sha256=HAL_RECEIPT_PIN)


def controls(field, history, boot, image_hash, raw, ns):
    passed = []
    def reject(label, reason, fn, *args):
        try:
            fn(*args)
        except ValueError as exc:
            need(str(exc) == reason, label + ' rejected for a different reason')
            passed.append(label)
        else:
            raise ValueError('accepted negative control: ' + label)
    reject('same-image December 5 capture relabeled December 7', 'session date or transfer receipt', session,
           history, boot, DEC7, image_hash)
    wrong_image = copy.deepcopy(field)
    wrong_image['same_session']['host_image_sha256'] = '0' * 64
    reject('correct date but different image digest', 'session image', session, wrong_image, boot, DEC7, image_hash)
    for key, value in [('mp_processor_counts', 0), ('mp_processor_records', []), ('windows_console_reached', True),
                       ('windows_per_core_scheduling', 1), ('device_parking_physical_address', '0x20007000')]:
        modified = copy.deepcopy(field)
        section = 'reader_interpretation' if key.startswith('mp_') else 'outcomes_unobserved_in_this_capture'
        modified[section][key] = value
        reject('promote unobserved '+key, 'unobserved field', pre_ebs, modified)
    extra = bytearray(raw[44:120])
    for offset in (4,8,68):
        struct.pack_into('<I', extra, offset, 1)
    struct.pack_into('<Q', extra, 24, 0x20008000)
    variants = [('extra AP GICC', bytearray(raw[:120])+extra+raw[120:], 'GICC / AML population')]
    for label, offset, width, val in [('clear enabled flag',12,'I',0), ('zero parking version',16,'I',0),
                                      ('change high parked address word',24,'Q',0x120007000)]:
        data = bytearray(raw)
        struct.pack_into('<'+width, data, 44+offset, val)
        variants.append((label, data, 'CPU0 GICC fields'))
    for label, data, why in variants:
        struct.pack_into('<I', data, 4, len(data))
        data[9] = 0
        data[9] = -sum(data) & 255
        reject(label+' with valid checksum', why, madt, data, ns)
    reject('AML UID1 versus GICC UID0', 'GICC / AML population', madt, raw, [{'uid':1}])
    return passed


def measure():
    field = document(TRIAD/(DEC7+SERIES+'efi.json'), FIELD_PIN)
    history = document(TRIAD/(DEC5+SERIES+'history.json'), HISTORY_PIN)
    packed = Packed(IMAGE_PATH, OUT/'firmware.nm')
    boots = []
    for capture, date in ((field,DEC7), (history,DEC5)):
        boot = document(TRIAD/(date+SERIES+'boot.json'), capture['same_session']['boot_receipt_sha256'])
        session(capture, boot, date, packed.digest)
        boots.append(boot)
    host = boots[0]['host_image']
    audit_path = (TRIAD / host['media_audit']).resolve()
    need(audit_path == OUT/'verification.json', 'transfer audit path')
    audit = document(audit_path, host['media_audit_sha256'])
    need(audit['image'] == IMAGE and audit['sha256'] == packed.digest and audit['map_sha256'] == packed.map_hash
         and audit['layout']['disk_offset'] == packed.disk_offset and audit['gpt_sha256'] == packed.gpt_hash, 'audit image or GPT')
    older = history['other_hardware_on_this_screen']
    need(history['observed']['windows_console_reached'] is True and all(older[k] is None for k in
         ('pre_Windows_GOP','pre_Windows_MP','windows_per_core_scheduling')), 'December 5 Windows evidence')
    cases = audit['passive_acpi_control_replay']
    need([(r['case'],r['installed'],r['enabled_giccs']) for r in cases] == [
        ('no-resident',True,1),('two-unowned-residents',True,1),('three-unowned-residents',True,1),('wrong-board',False,0)],
        'archived ACPI cases')
    # Reuse only the serialized bytes. The exact-image audit authenticates their content for every accepted case.
    modes = json.loads(regular(BYTE_SOURCE).read_bytes())['modes']
    raw, = {bytes.fromhex(r['madt_hex']) for r in modes.values()}
    dsdt_hash, = {r['dsdt_sha256'] for r in cases if r['installed']}
    need(all(r['madt_sha256'] == media.digest(raw) and r['gicc_uid'] == 0 and r['mpidr'] == '0x0'
             and r['reserved_parking_pages'] == 1 and r['page_accesses'] == 0 for r in cases if r['installed']), 'archived MADT bytes')
    publisher(packed)
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        namespace = aml(packed, Path(d), dsdt_hash)
        topology = madt(raw, namespace['processor_devices'])
        hal = windows(Path(d), packed, audit)
    return dict(field_dec7=pre_ebs(field), separate_dec5=dict(date=DEC5, observation_sha256=HISTORY_PIN,
                transfer_sha256=history['same_session']['boot_receipt_sha256'],
                photo_ref=history['photo_refs'][0], windows_console_reached=True, pre_ebs_gop=None, pre_ebs_mp=None, windows_per_core_scheduling=None),
                image=dict(path=str(IMAGE_PATH.relative_to(ROOT)), bytes=host['bytes'], sha256=packed.digest,
                           transfer_audit_sha256=host['media_audit_sha256'], map_sha256=packed.map_hash,
                           gpt_offset=packed.disk_offset, gpt_sha256=packed.gpt_hash),
                host_madt=topology, host_aml=namespace, verified_replay_cases=[r['case'] for r in cases],
                windows_image=hal, rejected_controls=controls(field, history, boots[0], packed.digest, raw, namespace['processor_devices']))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--verify', action='store_true', help='compare the fresh result to the recorded receipt')
    args = cli.parse_args()
    result = measure()
    if args.verify:
        need(result == json.loads((HERE/'receipt.json').read_text()), 'saved receipt differs')
        print(f"PASS: 12/7 and 12/5 sessions, one CPU0 GICC and AML UID, embedded 15035 HAL, {len(result['rejected_controls'])} negative controls")
    else:
        print(json.dumps(result, indent=2))
