#!/usr/bin/python3 -B
"""Replay only the named loose MochaAud release families. No driver load or device I/O.

From the Mocha root: /usr/bin/python3 -B triad-r7/audio-release-intake/behavior.py --verify
Default: JSON to stdout. --record exclusively creates the adjacent behavior.json.
"""
import argparse
from hashlib import file_digest, sha256
import importlib.util
import json
from pathlib import Path
import platform
import stat
import struct
import sys
from zipfile import ZipFile

sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
ROOT = HERE.parents[1]
OLD = 'build/windows-avwifi-15035/audio-windows'
FIELD = 'build/windows-triad-r7/audio-field-proposal-1'
DELTA = 'build/windows-avwifi-15035-r6-delta'
ZIP = DELTA + '/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
COMP = DELTA + '/signed-replay/companions'
R2B = 'build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/DISM/AVWiFi/packages/02'
WIM = '.deps/windows-media/15035-arm32/sources/install.wim'
WIMTOOL = '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr/bin/wimlib-imagex'
D1 = '821845ab4453146472564777de07a76e1a0b5b3cc816797cd54ef7e6eaedd646'
D2 = 'de44116696bb114cdc7467a10e065f545ca0a6199ed92ee4c15b38f72f848b03'
OLD_LINK = 'b501a517850c0210c6cdfb81f52f3c519bbc5fb65d1abd235af940717ce8c253'
OLD_MAP = '6759bec3cf6f4a93ab7ca84c7e1ffb8de6660fd4a2f2743ad129bcd1405adcdb'
R6_LINK = '23a7e2e286e152de054a95b70b67ea454c4497d6e7210f6691eafffd87c92acc'
R6_MAP = 'ef0164fc182f95382217f6844c22687f183ddb8c97ac3d111e18409d9e565671'
OLD_INF = '37ead211a20a5189993da47e5b5ae32f615693de83a082ebc1e63580d7fa7167'
# Tuple order: raw SYS, INF and CAT file hashes (not catalog digests or signer claims).
TRIPLETS = {
    'package-821845ab': ('69b7daee94601a491b775a89d969c1cf9a1496e0b600d44d3545d01bda7be54c', OLD_INF,
                         '0c1f507362d1ef82af68ec3cb25b0af3ce0dbb1275cc7bd7a2a745674d24a737'),
    'package-de441166': ('ae6ff2a38fa9c3c6bbaf12beed30ae6a3e9e4071da994b88699f9cbb17e402c7', OLD_INF,
                         '8699c5db6d5c78010c336c9cc7413347c231dfabe6465c0aeea18a82058ff279'),
    'historical-r2b': ('ee77bd57662ee98d7cff8963d10a7818b8e4f2931573858c56684812a20eacda', OLD_INF,
                       '65de4a575e0458ba919f5ad0bceda598580c5f448ef1734efcd21ac84a83720f'),
    'r6-forward': ('69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d',
                   '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d',
                   'c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9'),
}
CONTRACT = 'triad-r7/audio-contract/'
HOST = 'triad-r7/audio-host-decision/'
TESTS = 'audio-speaker/tests/'
PINS = {
    CONTRACT + 'replay.py': '3e154a2bc55521819914ad63043a623ca46087e5ae213c798f014cf0f85c096d',
    CONTRACT + 'compare.py': 'ab500a497d8be35e43061fafb7de301e9e9ea6d65bf7caf3de4cbe35ad9340d4',
    CONTRACT + 'formats.py': '27421cc12d392738ac7eaf014710fe7e3a550e3dd94a864e852b94a531d145f6',
    CONTRACT + 'registration.py': '50effb2ed90b82fd4a1c50b85e9a29ae93590fd94442a5d1e6ba369e832524cc',
    CONTRACT + 'route_linked.py': '279149daaf4ee31fbebe4aa4130339aa6da04fcb1fa052ce075c8b343e23493c',
    HOST + 'inputs.py': '57265469ea9ece3a47cdfeb544f65dcab6e515dbf1bceae91a0848ae6db5f57a',
    HOST + 'replay.py': '639ed85ac6bdd6e63c14812b82ded396f46eaf9ffa6055e67f6f9ce9fb51cf3e',
    TESTS + 'arm_audio_host.py': '7a6bba5b6cf16ebbfb628accc405bf8aedb2227b90ad2a4371fd83edaffab981',
    TESTS + 'speaker_model.py': '1fb8b2903426e930bcdbfeb46d415f5393f177d6357ee215b8652c6487245bd8',
    TESTS + 'replay_audio.py': '850e4bb7ae2613c0da6bd440a2ba8c17e7c9892cf4e91ddb3cbd08e971d3b381',
    TESTS + 'pinned_arm.py': 'e8a3fad3fda5b384611e277cc44e4403c065a6871e0827184a80c7d88cd65224',
    TESTS + 'runtime_progress.py': 'e3320246e79a580dd4418ef4492d8da72a4788f11c729057a51cf129d6c8aa53',
    'audio-speaker/profiles.py': 'a9d2a0bcb1573f3d73dcd4ff5effb02f7c0d513a94ccf57b3a7965df88b1c417',
}


def digest(raw):
    return sha256(raw).hexdigest()


def regular(rel):
    path = ROOT / rel
    if not path.is_relative_to(ROOT) or path.resolve(strict=True) != path or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError(f'not a regular project input, or traverses a symlink: {rel}')
    return path


def checked(raw, pin, name):
    got = digest(raw)
    if got != pin:
        raise ValueError(f'{name}: expected {pin}, got {got}')
    return raw


def read(rel, pin):
    return checked(regular(rel).read_bytes(), pin, rel)


def stream_hash(rel, pin):
    with regular(rel).open('rb') as f:
        got = file_digest(f, 'sha256').hexdigest()
    if got != pin:
        raise ValueError(f'{rel}: expected {pin}, got {got}')
    return got


def releases():
    locations, blobs = {}, {}
    names = ('MochaAud.sys', 'MochaAud.inf', 'MochaAud.cat')

    def add(which, path, pins, get):
        raw = {n: checked(get(n), pin, path + '/' + n) for n, pin in zip(names, pins, strict=True)}
        locations[which] = {'directory': path, 'files': {n: {'bytes': len(b), 'sha256': digest(b)} for n,b in raw.items()}}
        blobs[which] = raw

    for label, path in zip(list(TRIPLETS)[:3], [OLD+'/package/'+D1, OLD+'/package/'+D2, R2B], strict=True):
        add(label, path, TRIPLETS[label], lambda n: regular(path+'/'+n).read_bytes())
    archive_sha = stream_hash(ZIP, 'c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886')
    with ZipFile(regular(ZIP)) as z:
        for label, sub, key in [('r6-forward', 'drivers/audio', 'r6-forward'), ('r6-rollback', 'rollback/audio', 'historical-r2b')]:
            def member(n):
                name = sub+'/'+n
                entries = [i for i in z.infolist() if i.filename == name]
                if len(entries) != 1 or not stat.S_ISREG(entries[0].external_attr >> 16) or entries[0].file_size > 40000:
                    raise ValueError(f'not one bounded regular archive member: {name}')
                return z.read(entries[0])
            add(label, ZIP+'!/'+sub, TRIPLETS[key], member)
    assert blobs['r6-rollback'] == blobs['historical-r2b']
    assert len({digest(x['MochaAud.sys']) for x in blobs.values()}) == 4
    return locations, blobs, archive_sha


def prove_link(signed, linked):
    """Refuse to apply a map unless the ENTIRE pre-certificate file matches outside defined fields."""
    import pefile
    with pefile.PE(data=signed) as s, pefile.PE(data=linked) as u:
        check = s.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        sec = s.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        off = sec.get_file_offset()
        assert (u.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress, u.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size) == (0,0)
        assert sec.VirtualAddress == len(linked) and sec.Size > 8 and len(signed) == len(linked) + sec.Size
        diffs = [i for i,(a,b) in enumerate(zip(signed[:len(linked)], linked, strict=True)) if a != b]
        assert diffs and set(diffs) <= {*range(check, check+4), *range(off, off+8)}
        assert s.FILE_HEADER.Machine == u.FILE_HEADER.Machine == 0x1c4
        sections = []
        for a,b in zip(s.sections,u.sections,strict=True):
            assert a.__pack__() == b.__pack__() and a.get_data() == b.get_data()
            sections.append(dict(name=a.Name.rstrip(bytes(1)).decode(), rva=hex(a.VirtualAddress),
                                 raw_bytes=a.SizeOfRawData, raw_sha256=digest(a.get_data())))
        assert [a['name'] for a in sections] == ['.text','.rdata','.data','.pdata','INIT','.reloc']
        imports = sum(len(d.imports) for d in s.DIRECTORY_ENTRY_IMPORT)
        return dict(unsigned_sha256=digest(linked), all_six_section_headers_and_bytes_equal=True,
                    all_other_prefix_bytes_equal=True, checksum_offset=check, security_directory_header_offset=off,
                    prefix_difference_offsets=diffs, certificate_table_offset=sec.VirtualAddress,
                    certificate_table_bytes=sec.Size, import_count=imports, sections=sections)


def families():
    old = read(OLD+'/unsigned/MochaAud.sys', OLD_LINK), read(OLD+'/MochaAud.map', OLD_MAP)
    old_receipt = read(OLD+'/build.json','c1870d85530c676aa4ed3a0925b969c9b27f3921521d3d4fb536197b7f5c7d96')
    b = json.loads(old_receipt)
    assert b['sys_sha256'] == OLD_LINK and b['endpoint_only'] is False and b['target'] == 'ARMNT 15035'
    r6 = read(FIELD+'/control/MochaAud.sys', R6_LINK), read(COMP+'/MochaAud.map', R6_MAP)
    assert read(FIELD+'/control/MochaAud.map', R6_MAP) == r6[1]
    pair = read(FIELD+'/pair.json','bc2d4cf8633c0c6bff78444659375b1e253ebe525d29b1d82cf10fbc2c4f8d0a')
    control = json.loads(pair)['control']
    assert control['archived_unsigned_sha256'] == control['rebuilt_sha256'] == R6_LINK
    assert control['field_sha256'] == TRIPLETS['r6-forward'][0] and control['map_sha256'] == R6_MAP
    assert control['unsigned_byte_identical'] and control['map_byte_identical']
    assert old != r6
    provenance = {
        'historical': dict(unsigned=OLD+'/unsigned/MochaAud.sys', map=OLD+'/MochaAud.map',
                           build_receipt=OLD+'/build.json', build_receipt_sha256=digest(old_receipt), endpoint_only=False),
        'r6-forward': dict(unsigned=FIELD+'/control/MochaAud.sys', map=COMP+'/MochaAud.map', identical_rebuilt_map=FIELD+'/control/MochaAud.map',
                           build_receipt=FIELD+'/pair.json', build_receipt_sha256=digest(pair), commit=json.loads(pair)['board_commit']),
    }
    return {'historical':old, 'r6-forward':r6}, provenance


def load_host_module():
    spec = importlib.util.spec_from_file_location('mocha_15035_host_replay', regular(HOST+'replay.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def measure_discovery(blobs, links):
    from compare import map_address
    from formats import BASIC, SET, binding, suite
    from inputs import SHA, RANGE_HASH, dll, builder_header, translate, words
    from replay import DriverImage
    import registration
    host = load_host_module()
    wim_sha = stream_hash(WIM, '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178')
    tool_sha = stream_hash(WIMTOOL, '89a80fe9be984b48056f273d97ab675ba4cd3df4246edc697836cfa0414e2f36')
    mm, crt = dll('MMDevAPI.dll'), dll('msvcrt.dll')
    short = builder_header(dll('AudioEndpointBuilder.dll'))
    dos = translate(dll('ntdll.dll'))
    cases = [('short-pcm',short),('stereo-48000',host.complete(short,48000)),('stereo-44100',host.complete(short,44100))]

    class Coupled(host.Replay):
        def __init__(self, data, driver, item, linked_range):
            self.driver, self.item, self.callbacks = driver, item, []
            super().__init__(mm, crt, dos, data, None, [linked_range])

        def device_io(self):
            u = self.cpu
            req, n = u.reg_read(host.R2), u.reg_read(host.R3)
            prop, verb, pin, reserved = words(u, req+16, 4)
            if prop == 14:
                buf, cap = words(u, u.reg_read(host.SP), 2)
                assert (n, verb, pin, reserved, buf, cap) == (32, SET, 0, 0, host.FMT, len(self.fmt))
                assert bytes(u.mem_read(req,16)) == host.PIN and not self.callbacks
                data = bytes(u.mem_read(buf,cap))
                # This status is measured during the host's live IOCTL, not supplied by a case oracle.
                self.proposal, size, after = self.driver.call(*self.item, pin, verb, cap, instance_size=n-24, initial=data)
                assert data == self.fmt == after and size == len(data)
                self.callbacks.append(dict(format_sha256=digest(data), instance_hex=bytes(u.mem_read(req+24,n-24)).hex(),
                                           value_size_after=size, ntstatus=f'0x{self.proposal:08x}'))
            super().device_io()

    reports, field_registration = {}, None
    for label in TRIPLETS:
        family = 'r6-forward' if label == 'r6-forward' else 'historical'
        raw, map_raw = blobs[label]['MochaAud.sys'], links[family][1]
        d = DriverImage(raw)
        text = map_raw.decode('ascii').replace(chr(13)+chr(10),chr(10))
        wave = map_address(text,'?WaveFilter@@3UPCFILTER_DESCRIPTOR@@A',d)
        handler = map_address(text,'?ProposeFormat@@YAJPAU_PCPROPERTY_REQUEST@@@Z',d)
        item = binding(d,wave,handler,BASIC|SET)
        pin0 = d.words(d.words(wave,12)[4],16)
        rng, = d.words(pin0[9],1)
        size, = d.words(rng,1)
        off = d.checked_rva(rng,size)
        data_range = bytes(d.image[off:off+size])
        assert (size,digest(data_range)) == (88,RANGE_HASH)
        if family == 'r6-forward':
            reg = registration.Run(d,text,'ok')
            reg.check()
            field_registration = dict(registrations=reg.registrations, descriptions=reg.descriptions, physical_connections=reg.links,
                                      note='ARM AddDevice/StartDevice and miniport methods; PortCls, board open and imports modeled.')
        n = suite(d,item,current=False)
        assert n == 102
        rows = []
        for name, fmt in cases:
            run = Coupled(fmt,d,item,data_range)
            hr, yes = run.run()
            accepted = name == 'stereo-48000'
            expected_status = 0 if accepted else host.NO_MATCH
            expected_io_hr = 0 if accepted else 0x80070491
            assert len(run.callbacks) == 1 and run.io == [host.P] and run.proposal == expected_status
            assert (hr, yes, run.io_hr, run.proposal_hr) == (0, int(accepted), [expected_io_hr], [expected_io_hr])
            assert run.pcs[0x229f8] == 0 and not run.range_results and run.compares == 0
            marker = 0x22928 if accepted else 0x22936
            assert run.pcs[marker] > 0
            rows.append(dict(case=name, format_bytes=len(fmt), callback=run.callbacks[0], io=run.events,
                             proposal_hresult=f'0x{run.proposal_hr[0]:08x}', method_hresult=f'0x{hr:08x}', supported=bool(yes),
                             method_marker_rva=hex(marker), range_matcher_calls=run.pcs[0x229f8]))
        reports[label] = dict(link_family=family, signed_sys_sha256=digest(raw), map_sha256=digest(map_raw),
                              wave_rva=hex(wave-d.base), property_item_rva=hex(item[0]-d.base), handler_thumb_rva=hex(item[1]-d.base),
                              declared_access=hex(BASIC|SET), host_pin_0_range_rva=hex(off), host_pin_0_range_sha256=digest(data_range),
                              callback_matrix_cases=n, host_cases=rows)
    host_inputs = dict(wim=WIM, wim_sha256=wim_sha, archive_reader=WIMTOOL, archive_reader_sha256=tool_sha, image_index=1,
                       members={'Windows/System32/'+k:v for k,v in SHA.items() if k.endswith('.dll')},
                       builder_header_sha256=digest(short), builder_fragment_rvas=['0x19b5a','0x19b96'], method_rva='0x22860')
    return reports, host_inputs, field_registration


class MemoryFiles:
    """No temporary directory: expose only the four named immutable board fixtures."""
    def __init__(self, contents, name=''):
        self.contents, self.name = contents, name

    def __truediv__(self, name):
        return MemoryFiles(self.contents, name if not self.name else self.name+'/'+name)

    def read_bytes(self):
        return self.contents[self.name]

    def read_text(self):
        return self.read_bytes().decode()


def measure_board(blobs, links):
    import pinned_arm
    import profiles
    import replay_audio
    import runtime_progress
    profiles_sha = {n: digest(read('build/windows-avwifi-15035/audio/ref/'+n, spec[1])) for n,spec in profiles.FILES.items()}
    old, oldmap = links['historical']
    cases = {}
    for name in ('success', *replay_audio.STATUS):
        row, pcm = replay_audio.scenario(old,oldmap,name)
        if name == 'success':
            assert row['i2s']['pcm_sha256'] == digest(pcm)
            keys = ('run_ntstatus','ports','run','paused','stopped','apbif','i2s','amp_input','profiles','irq_dpc_wavert_events','fixture_pll_lrclk_hz','shutdown_i2c_order')
        else:
            assert pcm is None
            keys = ('start_device_ntstatus','run_ntstatus','ports','dma_fetched_bytes','i2s_frames','notification_count','audio_mmio_writes','mapped_windows_at_exit','amp_exit')
        cases[name] = {k:row[k] for k in keys if k in row}
    historical = dict(executed_unsigned_sha256=digest(old), map_sha256=digest(oldmap), vendor_inputs=profiles_sha,
                      registration_observed='ARM DriverEntry, AddDevice, StartDevice, PortCls registrations and Wave GetDescription in historical board suite.',
                      case_count=len(cases), cases=cases)
    signed = blobs['r6-forward']['MochaAud.sys']
    layout = read(COMP+'/arm-layout.json','d794fe142938b14e77471f17ed49b3df1627613b6970375cbebb7ead0d5cec63')
    mem = MemoryFiles({'unsigned/MochaAud.sys':signed, 'MochaAud.map':links['r6-forward'][1], 'arm-layout.json':layout,
                       'build.json':json.dumps({'sys_sha256':digest(signed)}).encode()})
    field_cases = pinned_arm.suite(mem)
    assert len(field_cases) == 29 and all(v['status'] == 'pass' for v in field_cases.values())
    live = {}
    for name,rate in [('post-RUN stall',0),('post-RUN 44.1 kHz',176400)]:
        outcome = runtime_progress.run_case(mem,[(500000,rate,'')],False,old=True)
        assert outcome == 'running'
        live[name] = dict(after_start_bytes_per_second=rate, wait_us=500000, monitor_result=outcome,
                          monitor_dma_residue_reads=0, amplifiers_parked=False)
    return historical, dict(executed_signed_sha256=digest(signed), map_sha256=R6_MAP, layout=COMP+'/arm-layout.json',
                            layout_sha256=digest(layout), case_count=len(field_cases), cases=field_cases, post_RUN_limit_cases=live)


def measure():
    if not __debug__:
        raise RuntimeError('Run with assertions enabled and without -O.')
    for name,pin in PINS.items():
        read(name,pin)
    sys.path[:0] = [str(ROOT/s) for s in (CONTRACT,HOST,TESTS)]
    import pefile
    import unicorn
    locations,blobs,archive_sha = releases()
    links,prov = families()
    proofs = {label:prove_link(blobs[label]['MochaAud.sys'], links['r6-forward' if label=='r6-forward' else 'historical'][0]) for label in TRIPLETS}
    assert proofs['r6-forward']['sections'] != proofs['historical-r2b']['sections']
    discovery, host_inputs, reg = measure_discovery(blobs,links)
    historical, field = measure_board(blobs,links)
    counts = dict(named_triplet_locations=len(locations), distinct_raw_sys=len(discovery), distinct_links=len(links),
                  coupled_host_method_returns=sum(len(d['host_cases']) for d in discovery.values()),
                  standalone_registered_callback_cases=sum(d['callback_matrix_cases'] for d in discovery.values()),
                  historical_board_cases=historical['case_count'], field_registration_cases=1,
                  field_board_cases=field['case_count'], field_post_RUN_limit_cases=len(field['post_RUN_limit_cases']))
    return dict(scope='Independent local CPU replay of named complete loose audio releases only. SHA-256 throughout.',
                verdict='None accepts the short PCM discovery probe. Both executable families contain real board operations under model; the three historical packages (including the R6 rollback alias) use an older implementation, not an endpoint-only alternative. R6 has additional guards but its running monitor missed two post-start DMA faults.',
                counts=counts, archive=dict(path=ZIP,sha256=archive_sha), triplets=locations,
                rollback_byte_equal_to='historical-r2b (all three files; replay not counted twice)',
                link_provenance=prov, signed_to_unsigned_proofs=proofs, host_inputs=host_inputs, discovery=discovery,
                historical_board=historical, field_registration=reg, field_board=field,
                replay_helpers_sha256=PINS, versions=dict(python=platform.python_version(),pefile=pefile.__version__,unicorn=unicorn.__version__),
                boundary=['Real 15035 ARM32 Endpoint Builder header stores and MMDevAPI method; real ntdll status translation and registered miniport instructions in separate CPU contexts. KS transport/object/PortCls dispatch modeled. No guest, device call or full Windows service.',
                          'A success for a complete format is a capability answer, not an active endpoint, endpoint persistence, physical board safety, hardware playback or acoustic evidence.',
                          'Historical board: exact section-matched unsigned link, synthetic kernel, PortCls, DMA, clocks, MMIO, I2C and amplifier models; bounded I2S slot capture before physical and analog stages. Field board: signed bytes with matched map/layout, synthetic timer, kernel, MMIO, DMA residue and chip replies.',
                          'No INF install/catalog trust test, device, VM, package tool, signing, key access, policy change or deployment. No assertion about unlisted packages or the runtime identity on a photographed device.'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--verify',action='store_true')
    modes.add_argument('--record',action='store_true')
    args = parser.parse_args()
    report = json.dumps(measure(), indent=2, sort_keys=True, ensure_ascii=True)+chr(10)
    output = HERE/'behavior.json'
    if args.verify:
        if regular(output.relative_to(ROOT)).read_text(encoding='ascii') != report:
            raise SystemExit('Fresh measurements differ from behavior.json')
        print('Verified:', json.loads(report)['counts'])
    elif args.record:
        with output.open('x',encoding='ascii') as f:
            f.write(report)
        print('Recorded:', json.loads(report)['counts'])
    else:
        sys.stdout.write(report)
