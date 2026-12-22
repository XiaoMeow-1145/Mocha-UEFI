#!/usr/bin/python3
"""Offline I2C5 pre-submit handoff: native/ARMNT replay and frozen board evidence."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRI = HERE.parent
RUNNER = 'gpu-clock-owner/check.py'
PREV = 'gpu-i2c5-completion/receipt.json'
PINS = {RUNNER:'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d',
        PREV:'93dede80f73c433c25c7486ffc35f1fd627e3b3849d3af1ecfacd2cc19f55a9a',
        'gpu-i2c5-completion/rx.c':'a8f9fabd05efcfab60ed896253dd02b5cfd249f5e14612b63493d6cdf54f31ca',
        'gpu-i2c5-completion/rx.h':'060ab2363c193c2ebc93b7b8f8738870fe8e2817210bce3de4aa276d256a0a08',
        'gpu-i2c5-packets/packets.c':'71a146d37a02a0778a68fa64b847798dbb03a4bdbe943751bbda809c8d252a72',
        'gpu-i2c5-packets/packets.h':'3ad6bfca8ddc2b912f1b500fd9f4c0aa7394b544dd045e73c66a15fc596fe1eb',
        'gpu-smps45-state/state.h':'a6488cd3fe3ac3ee92a7fbed9e5b0160a3e623acb460c63d6a0f64886df4be03'}
NAMES = ('cases','checks','issued','refused','pins','unpins','joins','pauses','seal_refusals','current_bytes',
         'cancelled','stopped','timed_out','sticky_refusals','stale_purged','io_failures','read_failures',
         'register_cases','binding_cases','clock_cases','race_cases','vendor_schedules','vendor_issued')
GO = {'clear','tx_lags_rx','rx_lags_tx','xfer_flush_ok'}
DIRTY = {'clear_bus_busy','clear_irq_latched'}
LATE = {'rx_stuck','tx_stuck_across_wrap','clear_at_deadline','clear_first_poll_past_deadline','xfer_flush_stuck'}
JOIN = {'clear_irq_in_flight'}


def need(value, why):
    if not value:
        raise ValueError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def schedule(stock):
    exp = {n:r for names,r in [(GO,'GateIssued'),(DIRTY,'GateDirty'),(LATE,'GateDeadline'),(JOIN,'GateJoinFailed')] for n in names}
    rows = {r['id']:r for r in stock['cases'] if r['input']['entry']=='FLUSH' or
            (r['input']['entry']=='PREFIX' and r['input']['msg_len']==1)}
    need(rows.keys()==exp.keys() and len(rows)==12,'OEM schedule inventory')
    states = {None:0,'STATUS.BUSY':1,'INT_STATUS.ALL_PACKETS_XFER_COMPLETE':2,'external IRQ handler in flight (label only)':3}
    header = ['static const struct stock_case { unsigned tx,rx,latent,start,result; } stock_cases[]={']
    comparison = []
    for n,r in sorted(rows.items()):
        i = r['input']; t,u = i['tx_rx_clear_at']; start = i.get('start_jiffies_u32',0)
        need(all(-1<=k<=1001 for k in (t,u)), 'unexpected clearing schedule')
        header.append('    {%du,%du,%du,%du,%s},' % (t&0xffffffff,u&0xffffffff,states[i['extra_state']],start,exp[n]))
        comparison.append({'id':n,'stock_return':r['rc'],'stock_prefix_writes':r['tx_header_writes'],
                           'expected_gate':exp[n], 'schedule_tx_rx':i['tx_rx_clear_at']})
    header.append('};')
    return '\n'.join(header)+'\n', comparison


def replay(work, stock):
    spec = importlib.util.spec_from_file_location('mocha_gate_runner',TRI/RUNNER)
    h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
    h.API = {'MochaI2c5GateBegin','MochaI2c5GateRun'}
    header,compare = schedule(stock)
    sources = [TRI/'gpu-i2c5-packets/packets.c',TRI/'gpu-i2c5-completion/rx.c',HERE/'gate.c',HERE/'fixture.c']
    flags = ['-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin','-fno-stack-protector']
    thumb = ['--target=thumbv7-pc-windows-msvc','-mcpu=cortex-a15','-mfpu=none','-mno-unaligned-access',
             '-mno-incremental-linker-compatible','-fno-vectorize','-fno-slp-vectorize']
    def build(d):
        d.mkdir(); (d/'stock.inc').write_text(header,encoding='ascii')
        for s in sources:
            subprocess.run([h.CC,*thumb,*flags,'-I',d,'-c',s,'-o',s.stem+'.obj'],check=True,cwd=d)
        base = [h.LD,'/dll','/noentry','/nodefaultlib','/machine:arm','/subsystem:console,10.00','/nxcompat',
                '/dynamicbase','/timestamp:0','/base:'+hex(h.BASE),'gate.obj','rx.obj','packets.obj']
        subprocess.run([*base,'/out:owner.dll',*('/export:'+k for k in sorted(h.API))],check=True,cwd=d)
        subprocess.run([*base,'fixture.obj','/out:fixture.dll','/export:Run','/export:Results'],check=True,cwd=d)
        return {n:{'bytes':(d/n).stat().st_size,'sha256':digest(d/n)} for n in
                [s.stem+'.obj' for s in sources]+['owner.dll','fixture.dll']}
    a,b = work/'arm-a',work/'arm-b'; arts = build(a); need(arts==build(b),'ARM build changed')
    subprocess.run(['/usr/bin/cc',*flags,'-fPIC','-shared','-nostdlib','-Wl,-z,defs,-Bsymbolic','-I',a,
                    *sources,'-o','test.so'],cwd=a,check=True)
    host = ctypes.CDLL(str(a/'test.so')); host.Results.restype=ctypes.POINTER(ctypes.c_uint)
    rc = host.Run(); need(rc==0,'host fixture failed at line '+str(rc))
    u=host.Results(); ac=h.arm_run(a); need(u[0]==len(NAMES) and u[1:1+len(NAMES)]==ac,'ARM/host mismatch')
    counts=dict(zip(NAMES,ac,strict=True)); c=counts
    need(c['cases']==599 and c['issued']==c['stale_purged']==c['current_bytes']==10 and
         c['issued']+c['refused']==c['cases'] and c['cancelled']+c['stopped']+c['timed_out']==c['refused'] and
         c['pins']==c['unpins'] and c['register_cases']==452 and c['binding_cases']==78 and c['race_cases']==18 and
         c['io_failures']==15 and c['vendor_schedules']==12 and c['vendor_issued']==4 and all(counts.values()),'coverage: '+str(c))
    return {'counts':counts,'twice_built_armnt':arts,'host_matches_armnt':True,'vendor_comparison':compare,
            'synthetic_inputs_sha256':hashlib.sha256(header.encode('ascii')).hexdigest(),
            'scope':'Mock grants, register reads, FIFO occupancy, delay schedules, joins and byte counts. No platform I/O.'}


def measure(work, core_only=False):
    for n,s in PINS.items(): need(digest(TRI/n)==s,'changed dependency: '+n)
    prev=json.loads((TRI/PREV).read_bytes()); need(not any(prev['scope'].values()),'unexpected prior hardware scope')
    import stock_flush
    stock=stock_flush.measure(work)
    need(stock['revision']==prev['oem_capture']['revision'] and stock['counts']['cases']==19 and
         stock['sources']['driver']['blob']==prev['oem_capture']['sources'][0]['blob'],'OEM provenance')
    core=replay(work,stock)
    if core_only: return core
    import binding, interrupt_contract
    win=interrupt_contract.measure(work); board=binding.measure(work)
    need(win['frozen_15035']['version']==[1,21,15035,0] and win['frozen_15035']['entries']==448 and
         win['compiled_consumer']['transitive_headers_checked']==77 and win['slots']['WdfInterruptSynchronize']==143,
         'different interrupt contract')
    need(board['schema']=='mocha-i2c5-host-binding/1' and not board['usable_board_specific_host_pmic_chain_identified']
         and board['field_board']['image_sha256']=='07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
         and board['field_board']['ACPI_serial_bus_connections']==0 and set(board['images'])=={'desktop','field'},'changed board')
    return {'schema':'mocha-i2c5-handoff/1','dependencies_sha256':PINS,
            'sources_sha256':{s.name:digest(s) for s in sorted(HERE.iterdir()) if s.suffix in ('.py','.c','.h')},
            'admission':core,'stock':stock,'interrupt_contract':win,'binding':board,
            'scope':{n:False for n in ('device_accessed','windows_booted','ram_image_changed','board_owner_bound',
                     'controller_power_handoff_measured','fifo_provenance_observed','physical_byte_count_measured',
                     'pmic_read','gpu_rendered','cpu_scheduling_changed','speaker_state_changed')}}


def main():
    p=argparse.ArgumentParser(description=__doc__); modes=p.add_mutually_exclusive_group()
    for mode in ('record','verify','core'): modes.add_argument('--'+mode,action='store_true')
    a=p.parse_args()
    with TemporaryDirectory(prefix='mocha-gate-proof-') as temp: result=measure(Path(temp),a.core)
    if not (a.record or a.verify or a.core): print(json.dumps(result,indent=2,sort_keys=True)); return
    if not a.core:
        data=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode('ascii'); dest=HERE/'receipt.json'
        if a.record:
            with dest.open('xb') as out: out.write(data)
        else: need(dest.read_bytes()==data,'reconstructed handoff receipt differs')
    c=(result if a.core else result['admission'])['counts']
    print('PASS: {cases} host/ARMNT cases, {checks} checks; {issued} synthetic issues, {refused} refusals; '
          '{vendor_schedules} stock schedules. No hardware.'.format(**c))


if __name__=='__main__':
    main()
