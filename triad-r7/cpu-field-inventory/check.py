#!/usr/bin/python3
"""Measure the field firmware's SMBIOS processor inventory separately from Windows scheduling."""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT/'build/windows-triad-r7'
BASE = BUILD/'passive-board'
sys.path[:0] = [str(ROOT/'windows-desktop/touch-board'), str(ROOT/'windows-desktop')]
from handoff_check import R, board
from unicorn import UC_HOOK_CODE

IMAGES = {
    'observed_pe1': ('ram-passive-pe1/mocha-triad-passive-pe1.img',
                     '718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb'),
    'observed_five_menu': ('ram-passive-audio-trace-1/mocha-triad-passive-audio-trace-1.img',
                           'bf0fed46dcaf612733aa87ee707597b04c0d4c339d424b82d9b341f69f585390'),
    'menu9_candidate': ('ram-passive-audio-host-path-1/mocha-triad-passive-audio-host-path-1.img',
                        'b2718f1448a46bf01949e75b8da5839b7f30e4e216a8eee24540e89e1fb86931'),
}
NM = 'bb47bad44cd5bc1385e5f66adaa16dc266def0bfa903c1d70d4fec635646cfab'
PACKED_DT = '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063'
EXTERIORS = ('10f06f2fa4cfa385f95fa0fe8d42631a929f0d8d99eda6b7fddb95698cff3444',
             '40e38a4dc9a8a48cc27d04f7c5698eda509d06ceea2895ab068964d308444991')
GUID = UUID('f2fd1544-9794-4a2c-992e-e5bbcf20e394').bytes_le
TABLE, DTVA = R + 0x6000, 0x21000000
SIZE = 4096


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def inputs():
    raw = (BASE/'firmware.nm').read_bytes()
    require(sha(raw) == NM, 'unexpected linked map')
    syms = {n:(int(a,16),t,0) for a,t,n in (line.split() for line in raw.decode().splitlines())}
    va = lambda n: syms[n][0]
    low, high, end = [2048 + va(n) - va('_start') for n in ('diagnostic_media','diagnostic_media_end','_end')]
    dt = (BASE/'board-touch.dtb').read_bytes()
    require(sha(dt) == PACKED_DT, 'unexpected passive tree')
    loaded = []
    for rel, expected in IMAGES.values():
        with (BUILD/rel).open('rb') as source, mmap.mmap(source.fileno(),0,access=mmap.ACCESS_READ) as media:
            require(sha(media) == expected and len(media) == 269516800, 'wrong field image')
            require(media[:8] == b'ANDROID!' and struct.unpack_from('<I',media,36) == (2048,), 'wrapper')
            require((sha(media[:low]),sha(media[high:])) == EXTERIORS, 'different firmware exteriors')
            require(media[end:end+len(dt)] == dt, 'different packaged DT')
            loaded.append((media[2048:low],media[high:end]))
    require(all(parts == loaded[0] for parts in loaded), 'different linked instructions or data')
    return syms, *loaded[0], dt


def fdt(tool, *opts):
    program = ROOT/'.deps/sysroot/usr/bin'/tool
    return subprocess.run([program, *opts], check=True, capture_output=True, text=True).stdout.strip()


def tree_inputs(original):
    with tempfile.TemporaryDirectory() as directory:
        copy = Path(directory)/'ram.dtb'
        copy.write_bytes(original)
        nodes = fdt('fdtget','-l',copy,'/cpus').splitlines()
        require(nodes == [f'cpu@{i}' for i in range(4)], 'unexpected RAM CPU nodes')
        def inspect():
            remaining = fdt('fdtget','-l',copy,'/cpus').splitlines()
            ids = [int(fdt('fdtget','-t','x',copy,'/cpus/'+n,'reg'),16) for n in remaining]
            return dict(model=fdt('fdtget',copy,'/','model'), cpu_reg=ids)
        yield 'as_packed',original,inspect()
        for n in nodes[1:]:
            fdt('fdtput','-r',copy,'/cpus/'+n)
        yield 'one_dt_cpu',copy.read_bytes(),inspect()
        # Positive control for consuming this DT: Type 1 product must change.
        fdt('fdtput','-t','s',copy,'/','model','Mocha inventory control')
        yield 'one_dt_cpu_renamed',copy.read_bytes(),inspect()


def structures(page):
    require(len(page) == SIZE and page[:5] == b'_SM3_', 'SMBIOS anchor')
    require(tuple(page[6:12]) == (24,3,7,0,1,0) and sum(page[:24])%256 == 0, 'SMBIOS3 entry checksum/version')
    length, start = struct.unpack_from('<IQ',page,12)
    at = start - TABLE
    limit = at + length
    require(at == 32 and 0 < length <= SIZE-at, 'structure bounds')
    out = {}
    while at < limit:
        require(at+4 <= limit, 'structure header bounds')
        typ, n, handle = struct.unpack_from('<BBH',page,at)
        require(4 <= n <= limit-at and typ not in out and handle == len(out), 'structure length/type/handle')
        term = page.find(bytes(2), at+n, limit)
        require(term >= 0, 'structure terminator')
        values = page[at+n:term]
        out[typ] = (page[at:at+n], values.split(bytes(1)) if values else [])
        at = term + 2
    require(list(out) == [0,1,2,3,4,32,127] and at == limit, 'SMBIOS table order/bounds')
    return out, length


def decode_type4(record):
    fields, strings = record
    require(len(fields) == fields[1] == 50 and not strings, 'field Type 4 length/strings')
    count = dict(zip(('cores','enabled_cores','threads'),fields[35:38]))
    extended = dict(zip(('cores','enabled_cores','threads','enabled_threads'),struct.unpack_from('<4H',fields,42)))
    return dict(length=len(fields), handle=int.from_bytes(fields[2:4],'little'), status=fields[24],
                family=fields[6], processor_id=fields[8:16].hex(), processor_version_index=fields[16],
                counts=count, extended_counts=extended, formatted_hex=fields.hex())


def independent_decode(page, processor):
    # dmidecode's file format uses a file offset in the EFI entry point's address slot.
    # Change only the pointer and its header checksum. Keep all structure bytes intact.
    length, = struct.unpack_from('<I', page, 12)
    dump = bytearray(page[:32+length])
    struct.pack_into('<Q', dump, 16, 32)
    dump[5] = 0
    dump[5] = -sum(dump[:24]) & 255
    require(dump[24:] == page[24:32+length] and sum(dump[:24]) % 256 == 0, 'dump rebasing')
    names = ('Family', 'ID', 'Version', 'Status', 'Core Count', 'Core Enabled', 'Thread Count')
    def read_fields(path):
        path.write_bytes(dump)
        text = subprocess.run(['dmidecode', '--from-dump', path, '--type', 'processor'], check=True,
                              capture_output=True, text=True, env=dict(os.environ, LC_ALL='C')).stdout
        require(text.count('Processor Information') == 1, 'independent decoder processor record')
        fields = dict(line.strip().split(': ', 1) for line in text.splitlines() if ': ' in line)
        return {name: fields.get(name) for name in names}
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)/'inventory.dmi'
        actual = read_fields(path)
        require(dump.count(processor) == 1, 'field Type 4 must have a unique offset')
        pos = dump.index(processor)
        dump[pos+24] = 0x41  # Populated, enabled in this temporary decoder control.
        dump[pos+35:pos+38] = bytes((4, 3, 8))
        control = read_fields(path)
    require(tuple(actual.values()) == ('Unknown','00 00 00 00 00 00 00 00','Not Specified',
                                       'Unpopulated',None,None,None), 'independent field decode')
    require(tuple(control[k] for k in names[3:]) == ('Populated, Enabled','4','3','8'),
            'independent decoder did not distinguish populated status and known counts')
    return {'as_packed': actual, 'disposable_decoder_control': control}


def run(syms, code, tail, dt, offer=True, map_status=0, cross_check=False):
    vm = board.Replay(code,syms)
    u, s = vm.uc,vm.s
    span = (s['_end']-s['_start']+4095)&~4095
    if span > vm.image_size:
        u.mem_map(s['_start']+vm.image_size, span-vm.image_size)
    u.mem_write(s['diagnostic_media_end'],tail)
    u.mem_write(s['__bss_start'],bytes(s['__bss_end']-s['__bss_start']))
    u.mem_map(DTVA,(len(dt)+4095)&~4095)
    u.mem_write(DTVA,dt)
    vm.put(board.GD+8,DTVA)
    u.mem_write(TABLE,bytes([0xa5])*SIZE)
    calls, writers = [],[]
    def allocate(align, size, *_):
        require((align,size) == (SIZE,SIZE), 'SMBIOS aligned allocation')
        calls.append('memalign')
        return TABLE
    def environment(name, *_):
        require(bytes(u.mem_read(name,8)) == b'serial#'+bytes(1), 'unmodeled env key')
        return 0
    def memory(lo, hi, n, nhi):
        require((lo,hi,n,nhi,vm.get(u.reg_read(board.UC_ARM_REG_SP))) == (TABLE,0,SIZE,0,6),
                'EFI memory map does not bind the generated table')
        calls.append('memory_map')
        return map_status
    def publish(guid, address, *_):
        require(bytes(u.mem_read(guid,16)) == GUID and address == TABLE, 'published GUID or pointer')
        calls.append('install')
        return 0
    for name, fn in [('memalign',allocate),('env_get',environment),('efi_add_memory_map',memory),
                     ('efi_install_configuration_table',publish)]:
        vm.intercept(name, fn)
    for name in ('write_smbios_table','smbios_write_type4'):
        addr = s[name]
        u.hook_add(UC_HOOK_CODE,lambda uc,pc,n,label:writers.append(label),name,begin=addr,end=addr)
    if offer:
        require(vm.run(s['install_smbios_table'],count=8000000) == 0, 'last-stage SMBIOS generation')
    before = bytes(u.mem_read(TABLE,SIZE))
    rc = vm.run(s['efi_smbios_register'])
    require(bytes(u.mem_read(TABLE,SIZE)) == before, 'registration altered inventory bytes')
    if not offer:
        require(rc == 0x8000000e and not calls and not writers, 'missing table was published')
        return dict(status=hex(rc), calls=calls)
    require(writers == ['write_smbios_table','smbios_write_type4'], 'actual linked inventory writer calls')
    require(rc == map_status and calls == ['memalign','memory_map'] + ([] if rc else ['install']), 'EFI handoff')
    records,length = structures(before)
    fields,strings = records[1]
    require(all(0 < fields[k] <= len(strings) for k in (4,5)), 'Type 1 string indices')
    result = dict(status=hex(rc),calls=calls,writers=writers,table_bytes=length,types=list(records),
                manufacturer=strings[fields[4]-1].decode(), model=strings[fields[5]-1].decode(),
                cpu=decode_type4(records[4]), structures_sha256=sha(before[32:32+length]))
    if cross_check:
        result['dmidecode'] = independent_decode(before, records[4][0])
    return result


def measure():
    syms,code,tail,original = inputs()
    cfg = (ROOT/'build/mocha/.config').read_bytes()
    require(sha(cfg) == '9b46282f411ba3a620c94b074b7eafd82a5d578998d2d990dece2402ce630017', 'board config')
    flags = ['CONFIG_GENERATE_SMBIOS_TABLE=y','# CONFIG_GENERATE_SMBIOS_TABLE_VERBOSE is not set',
             '# CONFIG_CPU is not set','# CONFIG_SYSINFO is not set']
    require(all(flag.encode() in cfg.splitlines() for flag in flags),'inventory features')
    rows = {}
    for label,dt,info in tree_inputs(original):
        result = run(syms,code,tail,dt,cross_check=(label == 'as_packed'))
        require(result['model'] == info['model'] and result['manufacturer'] == 'xiaomi', 'Type 1 from running libfdt')
        rows[label] = dict(tree=info,dt_sha256=sha(dt),**result)
    packed, one, renamed = rows.values()
    cpu = packed['cpu']
    require([r['tree']['cpu_reg'] for r in rows.values()] == [[0,1,2,3],[0],[0]], 'DT test inputs')
    require(all(v == 0 for v in (*cpu['counts'].values(),*cpu['extended_counts'].values())), 'Type 4 counts')
    require((cpu['status'],cpu['family'],cpu['processor_id'],cpu['processor_version_index']) ==
            (0,2,'0000000000000000',0), 'field Type 4 status, family, ID and name')
    require(cpu == one['cpu'] == renamed['cpu'] and packed['structures_sha256'] == one['structures_sha256'] and
            packed['structures_sha256'] != renamed['structures_sha256'], 'inventory table controls')
    missing = run(syms,code,tail,original,offer=False)
    refused = run(syms,code,tail,original,map_status=0x80000009)
    # Guard the interpretation of zero in the three byte fields and the four extended fields.
    probe = bytearray.fromhex(cpu['formatted_hex'])
    probe[35:38] = bytes((4,3,2))
    struct.pack_into('<4H',probe,42,310,208,104,12)
    decoded = decode_type4((probe,[]))
    require(list(decoded['counts'].values()) == [4,3,2] and list(decoded['extended_counts'].values()) ==
            [310,208,104,12], 'counts decoded from distinct slots at full width')
    field = json.loads((HERE.parent/'2026-12-02-passive-pe1-run2.json').read_bytes())
    require(field['image']['sha256'] == IMAGES['observed_pe1'][1] and
            [field['cpu'][k] for k in ('windows_active_logical','madt_gicc_count','madt_enabled','cpu0_schedule_ok')] ==
            [1,1,1,True], 'field observation and linked image')
    latest = json.loads((HERE.parent/'2026-12-03-passive-audio-trace.json').read_bytes())
    require(latest['image']['host_sha256'] == IMAGES['observed_five_menu'][1] and
            [latest['cpu'][k] for k in ('active_logical','madt_gicc_count','madt_enabled','scheduled_cpu0_ok')] ==
            [1,1,1,True], 'five-choice menu observation and source image')
    return dict(scope='Linked ARM32 last-stage SMBIOS builder and registration on modeled EFI boundaries. No boot or processor execution test.',
                images={k:sha_ for k,(_,sha_) in IMAGES.items()},symbols_sha256=NM,config=flags, cases=rows,
                registration_controls={'no_generated_table':missing,'map_denied':{'status':refused['status'],'calls':refused['calls']}},
                decoder_control={'counts':decoded['counts'],'extended_counts':decoded['extended_counts']},
                physical_records={'observed_pe1': {'source':field['source'],'cpu':field['cpu']},
                                  'observed_five_menu': {'source':latest['source'],'cpu':latest['cpu']}})


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group()
    group.add_argument('--record-new', action='store_true')
    group.add_argument('--verify', action='store_true')
    args = ap.parse_args()
    report = measure()
    path = HERE/'receipt.json'
    if args.record_new:
        with path.open('x') as out:
            json.dump(report,out,indent=2)
            out.write('\n')
    elif args.verify:
        require(json.loads(path.read_bytes()) == report, 'receipt differs from fresh measurement')
    else:
        print(json.dumps(report,indent=2))
    print('PASS: the packed four-node tree and one-node control emitted the same CPU inventory; the board-name control reached Type 1.')
