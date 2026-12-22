#!/usr/bin/python3
"""Rebuild the private PMIC client's offline evidence. Nothing is installed or booted."""
import argparse
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRI = HERE.parent
R54 = TRI / 'gpu-smps45-state'
PINS = {
    'gpu-clock-owner/check.py': 'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d',
    'gpu-smps45-state/receipt.json': '938c29d0dd21e4877c70c02d25cf66db37ec4c266e3d46fcfb6e9d26cf9aa458',
    'gpu-smps45-state/state.c': 'ec4260fd13d3e553e68984a3f3a015f2a8489028e2856f5f72ab4c8095dc4787',
    'gpu-smps45-state/spb_read.c': '714a56279179f9f30d27c08197cef0a7ed40c6c646041deac2ed41c68b6928e2',
    'gpu-smps45-state/spb_check.py': 'a4cc6c13beb6aff68ba71ace0bda79ee9ab513de1f61b5fa6fb2fe4faf96322c',
}
STATS = ('cases','assertions','pins','grants','open_attempts','opened','reads','closes','unpins',
         'valid_views','read_timeouts','protocol_errors')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def standalone(w, wire, h, arm_c):
    rows = {'good': wire['fixture'], **wire['variants']}
    need(set(rows) == {'good','wrong_controller','wrong_address','ten_bit','different_speed'}, 'wire controls')
    header = ''.join('static const unsigned char wire_%s[] = {%s};\n' %
                     (key, ','.join(map(str, bytes.fromhex(row['descriptor_hex'])))) for key,row in sorted(rows.items()))
    sources = (HERE/'sample.c', R54/'state.c', HERE/'sample_fixture.c')
    products = ('sample.obj','state.obj','sample_fixture.obj','owner.dll','fixture.dll')
    def build(d):
        d.mkdir(); (d/'fixture_wire.h').write_text(header,encoding='ascii')
        for source in sources:
            subprocess.run([h.CC,*arm_c,'-I',str(d),'-c',source,'-o',source.stem+'.obj'],cwd=d,check=True)
        link = [h.LD,'/dll','/noentry','/nodefaultlib','/machine:arm','/subsystem:console,10.00','/nxcompat',
                '/dynamicbase','/timestamp:0','/base:'+hex(h.BASE)]
        subprocess.run([*link,'state.obj','/export:MochaSmps45Observe','/out:owner.dll'],cwd=d,check=True)
        subprocess.run([*link,*products[:3],'/export:Run','/export:Results','/out:fixture.dll'],cwd=d,check=True)
        return {n:digest(d/n) for n in products}
    a,b = w/'first',w/'second'
    ids = build(a)
    need(ids == build(b), 'non-repeatable ARM fixture build')
    h.API = {'MochaSmps45Observe'}
    counts = h.arm_run(a)
    subprocess.run(['/usr/bin/cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin',
                    '-fno-stack-protector','-fPIC','-shared','-nostdlib','-Wl,-z,defs,-Bsymbolic','-I',str(a),
                    *sources,'-o','host.so'],cwd=a,check=True)
    lib = ctypes.CDLL(str(a/'host.so')); lib.Run.restype = ctypes.c_uint
    lib.Results.restype = ctypes.POINTER(ctypes.c_uint)
    line = lib.Run(); need(line == 0, 'host fixture failed at line '+str(line))
    words = lib.Results()
    need(words[0] == len(STATS) == len(counts) and words[1:1+len(counts)] == counts, 'host/Thumb counters differ')
    s = dict(zip(STATS,counts))
    need(s['cases'] >= 90 and s['assertions'] >= 800 and s['read_timeouts'] == 6 and s['valid_views'] > 0 and
         s['grants'] == s['unpins'] and s['opened'] == s['closes'] and s['protocol_errors'] == 0, 'fixture coverage')
    return {'counts':s, 'host_equals_emulated_arm':True, 'repeated_arm_sha256':ids}


def measure(w):
    for rel,expected in PINS.items():
        need(digest(TRI/rel) == expected, 'review changed dependency: '+rel)
    import open_check, pipeline, target, wire
    r = json.loads((R54/'receipt.json').read_bytes()); board = r['board']; bus = board['i2c5']
    need(not r['hardware_accessed'] and not r['windows_bound_i2c5_target'] and not board['windows_resource_grant_observed'],
         'prior field evidence changed')
    spec = wire.measure(w); good = spec['fixture']
    need((bus['base'],bus['bytes'],board['firmware']['register_bytes']) == (0x7000d000,256,1) and
         (good['slave_address'], good['speed_hz'], good['address_bits']) ==
         (bus['primary_7bit_address'],bus['clock_frequency_hz'],7), 'wire/board mismatch')
    h = target.FIELD['module']('connection_arm_runner', TRI/'gpu-clock-owner/check.py', PINS['gpu-clock-owner/check.py'])
    solo = standalone(w,spec,h,pipeline.ARM_C)
    opener = open_check.measure(w); linked = pipeline.measure(w,spec); os = target.measure(w)
    need(os['image_sha256'] == board['image_sha256'] and os['wim_sha256'] == board['windows_runtime']['wim_sha256'] and
         not any(os[k] for k in ('hardware_owner_verified','hardware_binding_observed','resource_grant_observed',
                                 'target_open_executed','production_trust_verified')), 'wrong OS evidence scope')
    need(opener['replay']['retained_targets'] == 0 and linked['counts']['cases'] == 20 and
         linked['counts']['valid_views'] == 2 and linked['outstanding_targets'] == 0 and linked['spb_sequences'] == 45,
         'incomplete WDF replay')
    files = ('check.py','layout_fixture.c','open.c','open.h','open_fixture.c','open_check.py','pipeline.py','sample.c',
             'sample.h','sample_fixture.c','target.py','wire.asl','wire.py')
    return {'schema':'mocha-pmic-assigned-connection/1','inputs_sha256':PINS,'client_sources_sha256':{f:digest(HERE/f) for f in files},
            'i2c5_reference':bus,'ownership_dependencies':board['ownership_dependencies'],'wire_compiler':spec,'target_windows':os,
            'sample_replay':solo,'open_replay':opener,'linked_replay':linked,'scope':{'windows_started':False,'hardware_access':False,
            'candidate_installed':False,'power_changed':False,'board_owner_implemented':False,'rail_measured':False,'gpu_rendered':False}}


def main():
    p = argparse.ArgumentParser(description=__doc__); opts = p.add_mutually_exclusive_group()
    opts.add_argument('--record',action='store_true',help='create, never replace, the deterministic evidence receipt')
    opts.add_argument('--verify',action='store_true',help='compare a fresh reconstruction to the retained receipt')
    args = p.parse_args()
    with TemporaryDirectory(prefix='mocha-pmic-connection-') as td:
        report = measure(Path(td))
    data = (json.dumps(report,sort_keys=True,indent=2)+'\n').encode('ascii'); dest = HERE/'receipt.json'
    if args.record:
        with dest.open('xb') as f: f.write(data)
    elif args.verify:
        need(dest.read_bytes() == data, 'retained PMIC connection receipt differs')
    else:
        sys.stdout.buffer.write(data); return
    s = report['sample_replay']['counts']; o = report['open_replay']['replay']; t = report['linked_replay']
    print('PASS: %d host/Thumb sample cases, %d assertions, %d WDF opens attempted and %d linked transactions; no hardware.' %
          (s['cases'],s['assertions'],o['open_calls'],t['counts']['cases']))


if __name__ == '__main__':
    main()
