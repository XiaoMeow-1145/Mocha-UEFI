#!/usr/bin/python3
"""Verify the read-only SMPS45 observation against OEM, firmware and ARM32 fixtures."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import pefile

sys.dont_write_bytecode = True
from field import measure as board_evidence, module, need, sha
from native import measure as native_reference

HERE = Path(__file__).resolve().parent
HARNESS = 'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d'
STATS = ('cases','assertions','reserves','grants','releases','reads','valid_views','protocol_errors')
PRODUCTS = ('state.obj','fixture.obj','owner.dll','fixture.dll')
CFLAGS = ['-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-fno-builtin',
          '-fno-stack-protector','-I',str(HERE),'-include','contract.h']


def contract(board, ref):
    bus, fw = board['i2c5'], board['firmware']
    lo, hi, init = board['stock_supply']['min_max_init_microvolts']
    reg, field = ref['registers'], ref['fields']
    need(ref['rails']['slaving_clear'] == ['SMPS45','SMPS7'] and ref['rails']['slaving_set'] == ['SMPS457']
         and reg['slave_index'] == 0 and lo < init < hi and 'smps45' not in board['ram_declared_rails'],
         'wrong stock supply or unexpected field definition')
    return {'SmpsBusBase':bus['base'], 'SmpsAddress':bus['primary_7bit_address'],
            'SmpsRegisterBytes':fw['register_bytes'], 'SmpsTopologyReg':reg['slaving'],
            'SmpsCtrlReg':reg['ctrl'], 'SmpsVoltageReg':reg['voltage'], 'Smps457Mask':field['slaving_mask'],
            'SmpsActiveMask':field['active_mask'], 'SmpsStatusMask':field['status_mask'],
            'SmpsStatusShift':field['status_shift'], 'SmpsSleepMask':field['sleep_mask'],
            'SmpsSleepShift':field['sleep_shift'], 'SmpsRoofMask':field['roof_mask'],
            'SmpsSelectorMask':field['vsel_mask'], 'SmpsRangeMask':field['range_mask'],
            'SmpsSelectorCount':ref['selector']['count'], 'SmpsBoardMinUv':lo, 'SmpsBoardMaxUv':hi}


def build(work, h, eq):
    work.mkdir()
    (work/'contract.h').write_text('#include "state.h"\n' + ''.join(
        '_Static_assert(%s == %du, "board/native mismatch: %s");\n' % (key,val,key)
        for key,val in sorted(eq.items())))
    armflags = ['--target=thumbv7-pc-windows-msvc','-mcpu=cortex-a15','-mfpu=none','-mno-unaligned-access',
                '-mno-incremental-linker-compatible','-fno-vectorize','-fno-slp-vectorize',*CFLAGS]
    for name in ('state','fixture'):
        subprocess.run([h.CC,*armflags,'-c',HERE/(name+'.c'),'-o',name+'.obj'],cwd=work,check=True)
    common = [h.LD,'/dll','/noentry','/nodefaultlib','/machine:arm','/subsystem:console,10.00','/dynamicbase',
              '/nxcompat','/timestamp:0','/base:'+hex(h.BASE),'state.obj']
    subprocess.run([*common,'/out:owner.dll','/export:MochaSmps45Observe'],cwd=work,check=True)
    subprocess.run([*common,'fixture.obj','/out:fixture.dll','/export:Run','/export:Results'],cwd=work,check=True)


def snapshot_check(work, eq):
    # Reuse the pinned R53 PE/Thumb and ABI verifier in its own module instance.
    # Its test-image convention is owner.dll plus fixture.dll with Run/Results.
    h = module('smps_arm_runner', HERE.parent/'gpu-clock-owner/check.py', HARNESS)
    h.API = {'MochaSmps45Observe'}
    first, second = work/'first', work/'second'
    build(first,h,eq); build(second,h,eq)
    products = {}
    for name in PRODUCTS:
        b = (first/name).read_bytes(); need(b == (second/name).read_bytes(), 'nonrepeatable '+name)
        products[name] = {'bytes':len(b),'sha256':sha(b)}
        if name.endswith('.dll'):
            with pefile.PE(data=b) as pe:
                need(pe.OPTIONAL_HEADER.DllCharacteristics & 0x140 == 0x140, 'expected NX and dynamic base')
    counters = h.arm_run(first)
    subprocess.run(['/usr/bin/cc',*CFLAGS,'-fPIC','-shared','-Wl,-z,defs',HERE/'state.c',HERE/'fixture.c',
                    '-o','host.so'],cwd=first,check=True)
    host = ctypes.CDLL(str(first/'host.so')); host.Run.restype = ctypes.c_uint
    rc = host.Run(); need(rc == 0, 'host snapshot fixture failed at line '+str(rc))
    host.Results.restype = ctypes.POINTER(ctypes.c_uint); words = host.Results()
    need(words[0] == len(counters) == len(STATS) and words[1:1+words[0]] == counters, 'host/Thumb mismatch')
    stats = dict(zip(STATS,counters)); need(stats['grants'] == stats['releases'] and not stats['protocol_errors']
               and stats['valid_views'] < stats['cases'] and stats['reads'] > 4000, 'snapshot coverage')
    return {'arm_builds_identical':True,'arm_and_host_matching':True,'counts':stats,'products':products}


def study(work):
    from spb_check import measure as transport_check
    board = board_evidence(work); native = native_reference(work)
    eq = contract(board,native)
    return {'schema':'mocha-smps45-observation/1','board':board,'native':native,'verified_constants':eq,
            'snapshot':snapshot_check(work,eq),'spb_transport':transport_check(work),
            'hardware_accessed':False,'pmic_data_written':False,'windows_booted':False,
            'actual_rail_uv':None,'windows_bound_i2c5_target':False,'rail_ownership_granted':False,
            'gpu_rendered':False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    opt = p.add_mutually_exclusive_group(); opt.add_argument('--verify',action='store_true')
    opt.add_argument('--record',action='store_true',help='create the receipt exclusively')
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-smps45-') as td:
        report = study(Path(td))
    data = (json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
    dest = HERE/'receipt.json'
    if a.record:
        with dest.open('xb') as f:
            f.write(data)
    elif a.verify:
        need(dest.read_bytes() == data, 'retained rail observation receipt differs')
    else:
        sys.stdout.buffer.write(data); return
    s = report['snapshot']['counts']
    print('PASS: OEM register logic, frozen I2C5 identity, WDF/SPB replay and %d ARM/host cases (%d checks).' %
          (s['cases'],s['assertions']))


if __name__ == '__main__':
    main()
