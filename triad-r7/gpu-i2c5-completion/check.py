#!/usr/bin/python3
"""Reconstruct the one-byte controller receive evidence. No guest, device, or actual I/O."""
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
PREV = 'gpu-i2c5-packets/receipt.json'
RUNNER = 'gpu-clock-owner/check.py'
PINS = {PREV:'9074f4c06eadc06eba4231557c6a072a72a43b386c120cea95ea7df3a1a3e28b',
        RUNNER:'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d',
        'gpu-smps45-state/state.c':'ec4260fd13d3e553e68984a3f3a015f2a8489028e2856f5f72ab4c8095dc4787',
        'gpu-smps45-state/state.h':'a6488cd3fe3ac3ee92a7fbed9e5b0160a3e623acb460c63d6a0f64886df4be03'}
ORDER = [0x44,0x28,0x2b,0x2b,0x28,0x44]
COUNTS = ('cases','checks','claims','successes','failures','cancel_owner_claims','information_0',
          'information_1','information_2','duplicate_claims_denied','invalid_proofs_denied',
          'changed_packets_denied','fenced','rail_samples','rail_views','rail_releases',
          'failed_with_full_information','captured_oem_traces')
API = {'MochaI2c5Rx'+s for s in ('Begin','Signal','Irq','Take','Released')}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def headers(prev, native):
    p = prev['controller_preparation']['replay']
    tag, pairs = p['r54_synthetic_tag'], p['r54_packet_words']
    vec = {v['reg']:v['pointer_words']+v['read_words'] for v in prev['oem_capture']['vectors'] if v['tag']==tag}
    need(0 <= tag < 16 and ORDER == p['r54_register_order'] and pairs == [vec[r] for r in ORDER]
         and not any(prev['scope'].values()), 'wrong prior packet evidence')
    def array(values):
        return '{'+','.join(hex(x)+'u' for x in values)+'}'
    table = ('#define TEST_TAG %du\nstatic const MOCHA_I2C5_PACKET_PAIR prepared[6]={\n' % tag +
             ',\n'.join('{'+array(w[:4])+','+array(w[4:])+'}' for w in pairs)+'\n};\n')
    # This oracle distinguishes OEM hardware semantics from our conservative rejection policy.
    groups = [('RxSuccess',0xa5,('split_rx_all','coalesced_rx_all','packet_before_and_after_rx','empty_fifo_then_valid')),
              ('RxSuccess',0xcc,('unchanged_byte_value',)), ('RxSuccess',0x37,('stale_word_without_provenance',)),
              ('RxPending',0xa5,('packet_with_rx_no_all',)),
              ('RxBusError',None,('no_ack_with_rx_all','arbitration_lost','tx_overflow','combined_errors','forced_rx_underflow_bit')),
              ('RxBusError',0xa5,('error_after_drain',)), ('RxMalformed',0xa5,('duplicate_rx_before_all',)),
              ('RxMalformed',None,('stale_all_no_rx','empty_rx_with_all','excess_words','zero_status_isr',
                                   'busy_tx_during_read','forced_bus_clear_done'))]
    expected = {name:(reason,byte) for reason,byte,names in groups for name in names}
    cases = {k:v for k,v in native['cases'].items() if v['paired'] and v['request_bytes']==1}
    need(expected.keys()==cases.keys() and len(cases)==20, 'uncovered OEM 1+1 case')
    obs, traces = [], []
    for name, row in sorted(cases.items()):
        first = len(obs); fifo = []
        for e in row['events']:
            fifo.extend(e['added_words']); status = e['status']; words = len(fifo) if status & 1 else 0
            obs.append(array((status,words,fifo[0] if words else 0)))
            left = e['fifo_words_left']; need(0 <= left <= len(fifo), 'invalid captured FIFO extent')
            fifo = fifo[len(fifo)-left:]
        reason,byte = expected[name]
        traces.append('{%d,%d,%d,%s,%d,%d}' % (ORDER.index(row['register']),first,len(obs)-first,reason,byte is not None,byte or 0))
    capture = ('static const struct observation { unsigned status,words,word; } observations[]={\n' +
               ',\n'.join(obs)+'\n};\nstatic const struct trace { unsigned packet,first,length,reason,have,byte; } traces[]={\n'+
               ',\n'.join(traces)+'\n};\n')
    return {'prepared.inc':table,'captures.inc':capture}, sorted(cases)


def run_core(work, prev, native):
    spec = importlib.util.spec_from_file_location('mocha_rx_runner',TRI/RUNNER)
    h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h); h.API = API
    inc,names = headers(prev,native)
    src = [TRI/'gpu-i2c5-packets/packets.c',HERE/'rx.c',TRI/'gpu-smps45-state/state.c',HERE/'fixture.c']
    flags = ['-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin','-fno-stack-protector']
    thumb = ['--target=thumbv7-pc-windows-msvc','-mcpu=cortex-a15','-mfpu=none','-mno-unaligned-access',
             '-mno-incremental-linker-compatible','-fno-vectorize','-fno-slp-vectorize']
    def build(d):
        d.mkdir()
        for n,text in inc.items(): (d/n).write_text(text,encoding='ascii')
        for s in src: subprocess.run([h.CC,*thumb,*flags,'-I',d,'-c',s,'-o',s.stem+'.obj'],cwd=d,check=True)
        ld = [h.LD,'/dll','/noentry','/nodefaultlib','/machine:arm','/subsystem:console,10.00','/timestamp:0',
              '/nxcompat','/dynamicbase','/base:'+hex(h.BASE),'rx.obj','packets.obj']
        subprocess.run([*ld,'/out:owner.dll',*('/export:'+k for k in sorted(API))],cwd=d,check=True)
        subprocess.run([*ld,'state.obj','fixture.obj','/out:fixture.dll','/export:Run','/export:Results'],cwd=d,check=True)
        return {n:{'bytes':(d/n).stat().st_size,'sha256':digest(d/n)} for n in [s.stem+'.obj' for s in src]+['owner.dll','fixture.dll']}
    a,b = work/'arm-a',work/'arm-b'
    products = build(a); need(products==build(b),'ARMNT build not reproducible')
    subprocess.run(['/usr/bin/cc',*flags,'-fPIC','-shared','-nostdlib','-Wl,-z,defs,-Bsymbolic','-I',a,
                    *src,'-o','test.so'],cwd=a,check=True)
    host = ctypes.CDLL(str(a/'test.so')); host.Run.restype = ctypes.c_int; host.Results.restype = ctypes.POINTER(ctypes.c_uint)
    rc = host.Run(); need(not rc,'host fixture failed at line '+str(rc))
    hc = host.Results(); need(hc[0]==len(COUNTS),'host counters extent')
    ac = h.arm_run(a); need(ac==hc[1:1+len(COUNTS)],'host/ARM32 counters differ'); c = dict(zip(COUNTS,ac,strict=True))
    need(c['cases']==1552+len(names) and c['captured_oem_traces']==len(names) and c['changed_packets_denied']==224 and
         c['fenced']==4 and c['claims']==c['duplicate_claims_denied']==c['successes']+c['failures'] and
         c['claims']==sum(c['information_'+str(i)] for i in range(3)) and c['invalid_proofs_denied']==5*c['claims'] and
         c['rail_samples']==c['rail_releases']==19 and c['rail_views']==1 and all(v>0 for v in c.values()),'coverage: '+str(c))
    return {'counts':c,'host_matches_armnt':True,'arm_builds_identical':True,'artifacts':products,
            'input_tables_sha256':{n:sha256(t.encode('ascii')).hexdigest() for n,t in inc.items()},'oem_paired_one_byte_traces':names,
            'synthetic_rail_registers':ORDER,'rail_fault_modes':['NACK','pointer-only timeout','cancel with confirmed tail'],
            'rail_fault_positions_per_mode':6,'stale_fifo_counterexample':'A software ticket cannot tag a hardware FIFO word. '
            'Old data plus plausible fresh status can satisfy the reducer; independent transport provenance is a precondition.'}


def measure(work):
    for n,v in PINS.items(): need(digest(TRI/n)==v,'changed prior input: '+n)
    prev = json.loads((TRI/PREV).read_bytes())
    for n in ('packets.c','packets.h','native.py'):
        need(digest(TRI/'gpu-i2c5-packets'/n)==prev['source_sha256'][n],'changed packet input: '+n)
    import field_exit, native_rx, windows_contract
    native = native_rx.measure(work)
    need(native['revision']==prev['oem_capture']['revision'] and native['sources'][0]['blob']==prev['oem_capture']['sources'][0]['blob']
         and len(native['cases'])==24 and sum(len(v['events']) for v in native['cases'].values())==34,'OEM capture mismatch')
    core = run_core(work,prev,native)
    fw = field_exit.measure(work); win = windows_contract.measure(work)
    need(not any(fw['scope'].values()) and fw['dm_removal']['driver_count']==62 and
         fw['dm_removal']['eligible_by_flags']==['jedec_spi_nor','mmc_blk'],'unexpected firmware teardown evidence')
    need(win['frozen_15035']['same_component_bytes_as_field'] and win['frozen_15035']['build']==15035 and
         win['synthetic']['cases']==20 and not any(win['limits'].values()),'Windows contract evidence mismatch')
    return {'schema':'mocha-i2c5-receive-completion/1','pins_sha256':PINS,
            'sources_sha256':{s.name:digest(s) for s in sorted(HERE.iterdir()) if s.suffix in ('.py','.c','.h')},
            'receive_replay':core,'oem_capture':native,'frozen_exit':fw,'windows_contract':win,
            'scope':{k:False for k in ('board_handoff_proven','fifo_provenance_observed','physical_byte_count_observed',
                     'windows_controller_bound','hardware_accessed','actual_request_completed','power_rail_measured',
                     'gpu_rendered','ram_image_modified','windows_booted')}}


def main():
    p = argparse.ArgumentParser(description=__doc__); mode = p.add_mutually_exclusive_group()
    mode.add_argument('--record',action='store_true'); mode.add_argument('--verify',action='store_true'); args = p.parse_args()
    with TemporaryDirectory(prefix='mocha-rx-proof-') as tmp: result = measure(Path(tmp))
    data = (json.dumps(result,indent=2,sort_keys=True)+'\n').encode('ascii'); dest = HERE/'receipt.json'
    if args.record:
        with dest.open('xb') as file: file.write(data)
    elif args.verify:
        need(dest.read_bytes()==data,'receive receipt differs from reconstructed evidence')
    else:
        sys.stdout.buffer.write(data); return
    c = result['receive_replay']['counts']
    print('PASS: %d native/ARMNT cases, %d checks, %d captured pairs, %d rail samples (%d accepted); no hardware.' %
          (c['cases'],c['checks'],c['captured_oem_traces'],c['rail_samples'],c['rail_views']))


if __name__ == '__main__':
    main()
