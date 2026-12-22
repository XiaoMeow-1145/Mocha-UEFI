#!/usr/bin/python3
"""Reconstruct the offline controller preparation evidence; never submit a transfer."""
import argparse
import ctypes
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRI = HERE.parent
PINS = {'gpu-clock-owner/check.py': 'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d',
        'gpu-pmic-connection/receipt.json': '642eb4791778269db071f81bebf43dd0cfe89ec7ff90bfaabfc3eb37f64979ec',
        'gpu-smps45-state/state.h': 'a6488cd3fe3ac3ee92a7fbed9e5b0160a3e623acb460c63d6a0f64886df4be03'}
COUNTS = ('cases', 'assertions', 'accepted', 'refused', 'compared_words', 'preserved_words')
API = {'MochaI2c5RouteMatches', 'MochaI2c5PlanRegRead'}


def need(value, why):
    if not value:
        raise ValueError(why)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def vectors_header(rows):
    regs = (0x28, 0x2b, 0x44)
    table = {}
    for v in rows:
        idx = (v['tag'], v['reg'])
        words = v['pointer_words'] + v['read_words']
        need(idx not in table and len(v['pointer_words']) == 4 and len(v['read_words']) == 3
             and all(type(x) is int and 0 <= x <= 0xffffffff for x in words), 'invalid OEM packet row')
        table[idx] = '{' + ','.join(hex(x)+'u' for x in words) + '}'
    need(set(table) == {(t,r) for t in range(16) for r in regs}, 'missing or extra OEM packet rows')
    groups = ['  {' + ','.join(table[t,r] for r in regs) + '}' for t in range(16)]
    return ('static const unsigned selectors[3] = {' + ','.join(map(str,regs)) + '};\n' +
            'static const unsigned reference[16][3][7] = {\n' + ',\n'.join(groups) + '\n};\n')


def standalone(w, rows):
    spec = importlib.util.spec_from_file_location('r53_packet_runner', TRI/'gpu-clock-owner/check.py')
    h = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(h)
    h.API = API
    tab = vectors_header(rows)
    opts = ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector']
    arm = ['--target=thumbv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
           '-mno-incremental-linker-compatible', '-fno-vectorize', '-fno-slp-vectorize']
    srcs = (HERE/'packets.c', HERE/'packet_fixture.c')
    def build(d):
        d.mkdir()
        (d/'reference_words.h').write_text(tab, encoding='ascii')
        for s in srcs:
            subprocess.run([h.CC,*arm,*opts,'-I',d,'-c',s,'-o',s.stem+'.obj'], cwd=d, check=True)
        ld = [h.LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console,10.00',
              '/nxcompat', '/dynamicbase', '/timestamp:0', '/base:'+hex(h.BASE), 'packets.obj']
        subprocess.run([*ld, '/out:owner.dll', *('/export:'+e for e in sorted(API))], cwd=d, check=True)
        subprocess.run([*ld, 'packet_fixture.obj', '/out:fixture.dll', '/export:Run', '/export:Results'], cwd=d, check=True)
        return {f: {'sha256': digest(d/f), 'bytes': (d/f).stat().st_size}
                for f in ('packets.obj','packet_fixture.obj','owner.dll','fixture.dll')}
    a,b = w/'packet-a',w/'packet-b'
    ids = build(a)
    need(ids == build(b), 'non-reproducible ARM build')
    ac = h.arm_run(a)
    subprocess.run(['/usr/bin/cc',*opts,'-I',a,'-fPIC','-shared','-nostdlib','-Wl,-z,defs,-Bsymbolic',
                    *srcs,'-o','packets.so'], cwd=a, check=True)
    host = ctypes.CDLL(str(a/'packets.so'))
    host.Run.restype = ctypes.c_int
    host.Results.restype = ctypes.POINTER(ctypes.c_uint)
    ret = host.Run()
    need(ret == 0, 'host packet fixture failed at line '+str(ret))
    counts = host.Results()
    need(len(COUNTS) == len(ac) == counts[0] and ac == counts[1:1+len(ac)], 'host/ARM32 counts differ')
    c = dict(zip(COUNTS,ac))
    need(c['cases'] == 16*256+24 and c['accepted'] == 48 and c['refused'] == c['cases']-48
         and c['compared_words'] == 48*7 and c['preserved_words'] == 7*c['refused'], 'incomplete planner fixture')
    return {'counts':c, 'host_matches_thumb':True, 'tag_selector_pairs':16*256, 'repeated_arm_builds':ids,
            'reference_words_sha256':sha256(tab.encode('ascii')).hexdigest()}


def measure(w):
    for path, value in PINS.items():
        need(digest(TRI/path) == value, 'review changed dependency: '+path)
    prev = json.loads((TRI/'gpu-pmic-connection/receipt.json').read_bytes())
    prevpins = {**prev['inputs_sha256'], **{'gpu-pmic-connection/'+p: h for p,h in prev['client_sources_sha256'].items()}}
    for f in ('gpu-smps45-state/spb_check.py','gpu-pmic-connection/open_check.py'):
        need(digest(TRI/f) == prevpins[f], 'changed ARM32 helper: '+f)
    bus = prev['i2c5_reference']
    need((bus['base'],bus['bytes'],bus['clock_frequency_hz'],bus['primary_7bit_address']) ==
         (0x7000d000,0x100,400000,0x58) and not any(prev['scope'].values()), 'wrong prior evidence')
    import native, board_tag, field_tag, spb_view_check, prepare_check
    oem = native.measure(w)
    need(oem['canonical']['address_7bit'] == bus['primary_7bit_address'] and
         len(oem['contrasts']) == 9 and oem['tag_source']['known_board_tag'] is None, 'wrong OEM reference')
    board, firmware = board_tag.measure(w), field_tag.measure(w)
    need(board['known_board_tag'] is None and board['stock_dt']['reg'] == [bus['base'],bus['bytes']] and
         board['stock_dt']['alias_number'] == 4 and board['driver']['tag_source'] == 'pdev->id' and
         firmware['requested_sequence'] == 0 and not firmware['windows_tag_established'], 'controller naming mismatch')
    planner = standalone(w,oem['vectors'])
    meta = spb_view_check.measure(w)
    prepared = prepare_check.measure(w)
    need(meta['replay']['calls'] == 149 and meta['replay']['output_untouched_on_refusal'] and
         prepared['schema'] == 'mocha.i2c5.prepare.v1', 'incomplete sequence replay')
    q = prepared['replay']; order = [0x44,0x28,0x2b,0x2b,0x28,0x44]
    ref = {v['reg']:v['pointer_words']+v['read_words'] for v in oem['vectors'] if v['tag'] == q['r54_synthetic_tag']}
    need(q['r54_register_order'] == order and q['r54_packet_words'] == [ref[r] for r in order] and
         (q['calls'],q['accepted'],q['refused']) == (458,150,308) and not q['receive_map_calls'] and
         q['caller_owned_request'] and q['receive_page_untouched'] and q['refusal_output_untouched'],
         'composed ARM prepare does not reproduce the OEM six-register sample')
    sources = sorted(p for p in HERE.iterdir() if p.is_file() and p.suffix in ('.py','.c','.h'))
    return {'schema':'mocha-i2c5-packet-preparation/1', 'pins_sha256':PINS,
            'source_sha256':{p.name:digest(p) for p in sources}, 'i2c5_reference':bus,
            'stock_board_tag':board, 'frozen_firmware_tag':firmware, 'r54_sample_matches_native_words':True,
            'oem_capture':oem, 'packet_planner':planner, 'spb_request_metadata':meta, 'controller_preparation':prepared,
            'scope':{'physical_tag_confirmed':False,'board_resource_assigned':False,'signed_controller_bound':False,
                     'hardware_access':False,'controller_transfer_started':False,'irq_observed':False,
                     'pmic_value_read':False,'gpu_rendered':False,'windows_booted':False,'image_modified':False}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true', help='create, never replace, the evidence receipt')
    mode.add_argument('--verify', action='store_true', help='reconstruct and compare with retained evidence')
    args = p.parse_args()
    with TemporaryDirectory(prefix='mocha-packet-proof-') as tmp:
        r = measure(Path(tmp))
    dest = HERE/'receipt.json'
    data = (json.dumps(r, indent=2, sort_keys=True)+'\n').encode('ascii')
    if args.record:
        with dest.open('xb') as f:
            f.write(data)
    elif args.verify:
        need(dest.read_bytes() == data, 'retained controller packet receipt differs')
    else:
        sys.stdout.buffer.write(data)
        return
    c = r['packet_planner']['counts']
    print('PASS: %d OEM vectors, %d host/ARM planner cases, %d metadata cases, composed ARM replay; no hardware.' %
          (len(r['oem_capture']['vectors']), c['cases'], r['spb_request_metadata']['replay']['calls']))


if __name__ == '__main__':
    main()
