"""Replay the packed A32 SMBIOS generator, registrar, EFI installer and EFI lookup.

Only the allocator, serial-number environment, EFI memory-map operation and
hardware inputs are modeled. No target, VM, storage or OS is accessed.
"""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
from uuid import UUID

import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('mocha_frozen_field_inventory', HERE.parent/'cpu-field-inventory/check.py')
field = importlib.util.module_from_spec(spec)
spec.loader.exec_module(field)
board = field.board
require = field.require
sha = field.sha
HID, NATIVE = 0x70000804, 0x412fc0f1
TABLE, SIZE, DT = field.TABLE, field.SIZE, field.DTVA
CONFIG = field.R + 0x4000
EFI_NOT_FOUND, EFI_OOR = 0x8000000e, 0x80000009
ARMREG = [getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(13)]
VENDOR, VERSION = b'NVIDIA', b'NVIDIA Tegra K1 (ARM Cortex-A15)'
BOARD, SOC = 'xiaomi,mocha', 'nvidia,tegra124'
NAMES = ('Type', 'Family', 'Manufacturer', 'ID', 'Version', 'Status', 'Core Count', 'Core Enabled',
         'Thread Count', 'Thread Enabled')
BASE4 = bytes.fromhex('0432040000020200000000000000000000000000000000000002ffffffffffff000000000000000000000000000000000000')


def link_view(elf, prefix, suffix, tree):
    """Symbols are from the matching link; all executed bytes come from the packed exteriors."""
    syms = board.syms(elf)
    start, low, high, end = [syms[n][0] for n in ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end')]
    header = 2048
    kernel_bytes = struct.unpack_from('<I', prefix, 8)[0]
    require(prefix[:8] == b'ANDROID!' and struct.unpack_from('<I', prefix, 36)[0] == header and
            len(prefix) == header + low-start and kernel_bytes == end-start+len(tree) and
            suffix[end-high:] == tree+bytes(-kernel_bytes % header), 'not the complete packed code and appended DT')
    head, tail = prefix[header:], suffix[:end-high]
    # Locate every unconditional/conditional A32 MIDR read, irrespective of its destination. Hooks
    # only fire on executed instructions; the control may contain unrelated MIDR reads elsewhere.
    sites = [(start+4*i, (w >> 12) & 15, w) for i, (w,) in enumerate(struct.iter_unpack('<I', head))
             if w & 0x0fff0fff == 0x0e100f10]
    return syms, head, tail, sites


def interpret(work, page):
    """dmidecode's file offset convention differs from a live EFI physical pointer."""
    length, = struct.unpack_from('<I', page, 12)
    end = 32 + length
    dump = bytearray(page[:end])
    struct.pack_into('<Q', dump, 16, 32)
    dump[5] = 0
    dump[5] = -sum(dump[:24]) & 255
    require(sum(dump[:24]) % 256 == 0 and page[:5] == dump[:5] and page[6:16] == dump[6:16]
            and page[24:end] == dump[24:], 'decoder changed structure bytes')
    path = work/'inventory.dmi'
    path.write_bytes(dump)
    text = subprocess.run(['dmidecode', '--from-dump', path, '--type', 'processor'], check=True,
                          capture_output=True, text=True, env=dict(os.environ, LC_ALL='C')).stdout
    require(text.count('Processor Information') == 1, 'dmidecode processor record count')
    fields = dict(line.strip().split(': ', 1) for line in text.splitlines() if ': ' in line)
    return {k: fields.get(k) for k in (*NAMES, 'Signature')}


def scenarios(work, packed):
    def case(label, dt=packed, hid=0x4011, midr=NATIVE, gate='match', efi='new'):
        return label, dt, hid, midr, gate, efi
    for name, dt, _ in field.tree_inputs(packed):
        yield case(name, dt)
    path = work/'compatible.dtb'
    for name, strings, gate in [
            ('only_board', [BOARD], 'dt'), ('only_soc', [SOC], 'dt'),
            ('board_prefix_only', [BOARD+'-other', SOC], 'dt'), ('soc_prefix_only', [BOARD, SOC+'x'], 'dt'),
            ('reordered_exact_entries', ['fixture,model', SOC, BOARD], 'match')]:
        path.write_bytes(packed)
        field.fdt('fdtput', '-t', 's', path, '/', 'compatible', *strings)
        require(field.fdt('fdtget', '-t', 's', path, '/', 'compatible').split() == strings, 'DT stringlist fixture')
        yield case(name, path.read_bytes(), gate=gate)
    path.write_bytes(packed)
    field.fdt('fdtput', '-d', path, '/', 'compatible')
    yield case('no_compatible', path.read_bytes(), gate='dt')
    # Both desired tokens precede an unterminated third token: searching for just the
    # first two strings would incorrectly accept this. The rest of the FDT is valid.
    path.write_bytes(packed)
    raw = (BOARD+'\0'+SOC+'\0bad').encode()
    field.fdt('fdtput', '-t', 'bx', path, '/', 'compatible', *(format(i,'x') for i in raw))
    require(bytes(int(s,16) for s in field.fdt('fdtget','-t','bx',path,'/','compatible').split()) == raw,
            'malformed stringlist fixture')
    yield case('unterminated_compatible_list', path.read_bytes(), gate='dt')
    yield case('wrong_hidrev_chip', hid=0x3511, gate='hid')
    yield case('different_hidrev_stepping', hid=0x12344020)
    yield case('different_midr_variant', midr=0x41bfc0f1)
    yield case('different_midr_revision', midr=0x412fc0f7)
    yield case('different_midr_variant_and_revision', midr=0x410fc0f0)
    yield case('wrong_midr_implementer', midr=0x512fc0f1, gate='midr')
    yield case('wrong_midr_architecture', midr=0x412ec0f1, gate='midr')
    yield case('wrong_midr_part', midr=0x412fc071, gate='midr')
    for mode in ('no_table', 'allocation_denied', 'map_denied', 'table_full', 'replace'):
        yield case(mode, efi=mode)


def replay(link, dt, hid, midr, gate, mode):
    syms, head, tail, sites = link
    vm = board.Replay(head, syms)
    m, s = vm.uc, vm.s
    lo, hi = s['diagnostic_media'], s['diagnostic_media_end']
    span = (s['_end']-s['_start'] + 4095) & ~4095
    if span > vm.image_size:
        m.mem_map(s['_start']+vm.image_size, span-vm.image_size)
    m.mem_unmap(lo, hi-lo)  # The SMBIOS path may not touch the RAM disk, even for a read.
    m.mem_write(hi, tail)
    m.mem_write(s['__bss_start'], bytes(s['__bss_end']-s['__bss_start']))
    require(m.reg_read(arm.UC_ARM_REG_CP_REG,(15,0,0,0,0,0,0)) == NATIVE, 'different native ARM MIDR')
    dtlen = (len(dt)+4095) & ~4095
    m.mem_map(DT, dtlen); m.mem_write(DT, dt); m.mem_protect(DT, dtlen, uc.UC_PROT_READ)
    vm.put(board.GD+8, DT)
    m.mem_map(HID & ~4095, 4096); vm.put(HID, hid)
    fill = b'\xa5' * SIZE
    fence = b'\x3c' * 16
    m.mem_write(TABLE-16, fence + fill + fence)

    # Seed the modeled EFI config array (16 slots) with an unrelated entry. The firmware's
    # own install, GUID search, table growth/override, system-header CRC and lookup run below.
    systab = s['systab']
    require(vm.get(systab+64) == 0 and vm.get(systab+12) == 72 and m.mem_read(s['smbios3_guid'],16) == field.GUID,
            'unexpected ARM EFI system table or SMBIOS GUID')
    def slot(guid, pa): return guid + struct.pack('<I', pa)
    entries = [slot(UUID(int=i+1).bytes_le, field.R+0x1400+i*4) for i in range(16 if mode == 'table_full' else 1)]
    old_address = field.R+0x1800
    if mode == 'replace': entries.append(slot(field.GUID, old_address))
    def array(rows): return b''.join(rows) + b'\xa7'*(20*(16-len(rows)))
    m.mem_write(CONFIG-16, fence + array(entries) + fence)
    vm.put(systab+64, len(entries)); vm.put(systab+68, CONFIG)
    vm.run(s['efi_update_table_header_crc32'], (systab,)); vm.crc(systab)
    lookup = lambda: vm.run(s['efi_get_configuration_table'], (s['smbios3_guid'],))
    require(lookup() == (old_address if mode == 'replace' else 0), 'preexisting EFI entry fixture')
    sys_before = bytes(m.mem_read(systab,72))
    events, hw, pending = [], [], []
    path = []
    def within(pc, name):
        return name in syms and syms[name][0] <= pc < syms[name][0]+syms[name][2]
    def hardware(mu, access, addr, width, value, _):
        pc = mu.reg_read(arm.UC_ARM_REG_PC)
        require(access == uc.UC_MEM_READ and (addr, width, vm.get(addr)) == (HID, 4, hid)
                and within(pc, 'tegra_get_chip'), f'unexpected peripheral access at {pc:#x}: {addr:#x}/{width}')
        hw.append(dict(kind='HIDREV', pc=hex(pc), address=hex(addr), width=width, value=hex(hid)))
    m.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, hardware, begin=0x40000000, end=0x7fffffff)
    def before_mrc(mu, pc, size, data):
        rt, word = data
        require(size == 4 and vm.get(pc) == word and word >> 28 == 14 and rt < 13 and not pending and
                any(within(pc,n) for n in ('smbios_write_type4','mocha_processor_identity')),
                f'unexpected MIDR read at {pc:#x}')
        pending.append((pc, rt))
    def after_mrc(mu, pc, size, _):
        if not pending: return
        site, rt = pending.pop()
        # MIDR is read-only in this Unicorn CPU. Let the real MRC retire first, verify its
        # native result, and replace just Rt for the controlled non-native fixtures.
        require(pc == site+4 and mu.reg_read(ARMREG[rt]) == NATIVE, 'native MRC did not retire')
        if midr != NATIVE: mu.reg_write(ARMREG[rt], midr)
        hw.append(dict(kind='MIDR', pc=hex(site), opcode=hex(vm.get(site)), destination='r'+str(rt),
                       native=hex(NATIVE), value=hex(midr), overridden=midr != NATIVE))
    for pc, rt, word in sites:
        m.hook_add(uc.UC_HOOK_CODE, before_mrc, (rt, word), begin=pc, end=pc)
        m.hook_add(uc.UC_HOOK_CODE, after_mrc, begin=pc+4, end=pc+4)
    def allocate(alignment, size, *_):
        require((alignment,size) == (SIZE,SIZE), 'SMBIOS allocation')
        events.append('memalign'); return 0 if mode == 'allocation_denied' else TABLE
    def environment(name, *_):
        require(m.mem_read(name,8) == b'serial#\0', 'unexpected environment request')
        return 0
    def memory(lo, hi, size, size_hi):
        require((lo,hi,size,size_hi,vm.get(m.reg_read(arm.UC_ARM_REG_SP))) == (TABLE,0,SIZE,0,6),
                'EFI runtime data map does not cover the generated page')
        events.append('efi_add_memory_map'); return EFI_OOR if mode == 'map_denied' else 0
    def called(mu, pc, size, name):
        if name == 'efi_install_configuration_table':
            require(mu.reg_read(arm.UC_ARM_REG_R0) == s['smbios3_guid'] and mu.reg_read(arm.UC_ARM_REG_R1) == TABLE,
                    'EFI installer got another GUID or pointer')
            events.append(name)
        else: path.append(name)
    for fname, func in [('memalign', allocate), ('env_get', environment), ('efi_add_memory_map', memory)]:
        vm.intercept(fname, func)
    for name in ('install_smbios_table','write_smbios_table','smbios_write_type4','efi_smbios_register','efi_install_configuration_table'):
        m.hook_add(uc.UC_HOOK_CODE, called, name, begin=s[name], end=s[name])
    generated = mode not in ('no_table', 'allocation_denied')
    gen_rc = None if mode == 'no_table' else vm.run(s['install_smbios_table'], count=8_000_000)
    require(gen_rc == (None if mode == 'no_table' else 0xfffffff4 if mode == 'allocation_denied' else 0),
            f'unexpected generation result {gen_rc}')
    page = bytes(m.mem_read(TABLE,SIZE))
    rc = vm.run(s['efi_smbios_register'])
    expected_rc = EFI_NOT_FOUND if not generated else EFI_OOR if mode in ('map_denied','table_full') else 0
    want_path = ([] if mode == 'no_table' else ['install_smbios_table']) + (['write_smbios_table','smbios_write_type4'] if generated else []) + ['efi_smbios_register']
    want_events = ([] if mode == 'no_table' else ['memalign']) + (['efi_add_memory_map'] if generated else []) + (['efi_install_configuration_table'] if generated and mode != 'map_denied' else [])
    require(rc == expected_rc and path == want_path and events == want_events, f'EFI path/status: {path}, {events}, {rc:#x}')
    if rc == 0:
        entry = slot(field.GUID, TABLE)
        if mode == 'replace': entries[-1] = entry
        else: entries.append(entry)
        vm.crc(systab)
    else:
        require(bytes(m.mem_read(systab,72)) == sys_before, 'failed registration changed EFI header')
    lookup_result = lookup()
    require(lookup_result == (TABLE if rc == 0 else 0) and vm.get(systab+64) == len(entries) and vm.get(systab+68) == CONFIG and
            bytes(m.mem_read(CONFIG-16,352)) == fence+array(entries)+fence, 'EFI lookup, table count, unrelated entries, or guards')
    require(bytes(m.mem_read(TABLE-16,SIZE+32)) == fence+page+fence and (generated or page == fill), 'registration changed SMBIOS page or guards')
    expected_hw = [] if not generated or gate == 'dt' else ['HIDREV'] if gate == 'hid' else ['HIDREV','MIDR']
    require(not pending and [t['kind'] for t in hw] == expected_hw, f'identity hardware access order: {hw}, expected {expected_hw}')
    return dict(generate_status=None if gen_rc is None else hex(gen_rc), register_status=hex(rc), linked_path=path,
                boundaries=events, configuration_entries=len(entries), lookup=hex(lookup_result), hardware_reads=hw,
                mmio_writes=0), page if generated else None


def record_bytes(record):
    fields, strings = record
    return fields+b'\0'.join(strings)+b'\0\0'


def describe(work, page, match, midr):
    records, size = field.structures(page)
    cpu, strings = records[4]
    expected = bytearray(BASE4)
    if match:
        expected[5:8] = bytes((3,0xfe,1))
        struct.pack_into('<II', expected, 8, midr, 0)
        expected[16], expected[24] = 2, 0x41
        struct.pack_into('<H', expected, 40, 0x100)
    require(cpu == expected and strings == ([VENDOR,VERSION] if match else []), 'Type 4 formatted bytes/string table')
    counts = dict(zip(('cores','enabled_cores','threads','cores2','enabled_cores2','threads2','enabled_threads'),
                      (*cpu[35:38], *struct.unpack_from('<4H',cpu,42))))
    require(not any(counts.values()), 'invented count')
    raw = b''.join(record_bytes(record) for record in records.values())
    require(raw == page[32:32+size], 'round trip of all SMBIOS records')
    decoded = interpret(work, page)
    want = (('Central Processor','ARMv7',VENDOR.decode(),struct.pack('<Q',midr).hex(' ').upper(),VERSION.decode(),'Populated, Enabled')
            if match else ('Unknown','Unknown','Not Specified','00 00 00 00 00 00 00 00','Not Specified','Unpopulated'))
    require(tuple(decoded[k] for k in NAMES) == want+(None,)*4, f'dmidecode disagrees: {decoded}')
    return records, dict(table_bytes=size, structures_sha256=sha(raw), type4_formatted=cpu.hex(),
                         type4_strings=[s.decode() for s in strings], counts=counts, dmidecode=decoded)


def inventory_suite(work, dt, control, candidate):
    original = dt.read_bytes()
    rows = {}
    for name, tree, hid, midr, gate, mode in scenarios(work, original):
        left, right = replay(control,tree,hid,midr,'dt',mode), replay(candidate,tree,hid,midr,gate,mode)
        before, after = left[1], right[1]
        require((before is None) == (after is None) and {k:v for k,v in left[0].items() if k != 'hardware_reads'} ==
                {k:v for k,v in right[0].items() if k != 'hardware_reads'}, name+': changed EFI behavior')
        row = dict(dt_sha256=sha(tree), hidrev=hex(hid), midr=hex(midr), identity_applied=gate == 'match' and after is not None,
                   control=left[0], candidate=right[0])
        if after is not None:
            lc, a = describe(work, before, False, midr); rc, b = describe(work, after, gate == 'match', midr)
            require(list(lc) == list(rc) and all(lc[t] == rc[t] for t in lc if t != 4), name+': other SMBIOS records changed')
            # Compare the whole entry point including alignment padding except the checksum and length.
            require(before[:5]+before[6:12]+before[16:32] == after[:5]+after[6:12]+after[16:32] and
                    (gate == 'match' or before == after), name+': changed entry point or fallback page')
            row['unchanged_record_sha256'] = {str(t):sha(record_bytes(lc[t])) for t in lc if t != 4}
            row['control'].update(a); row['candidate'].update(b)
        require(name not in rows, 'duplicate scenario')
        rows[name] = row
    packed, one, renamed = [rows[n] for n in ('as_packed','one_dt_cpu','one_dt_cpu_renamed')]
    for which in ('control','candidate'):
        require(packed[which]['structures_sha256'] == one[which]['structures_sha256'] != renamed[which]['structures_sha256'] and
                packed[which]['type4_formatted'] == renamed[which]['type4_formatted'], 'CPU-node/model controls')
    require(packed['control']['structures_sha256'] == '850eee8a849e3925c0938ee2f54cabe2bd94563dccbfbe1fb916c3d3b0a412a3',
            'passive reference no longer reproduces the earlier field inventory')
    return rows
