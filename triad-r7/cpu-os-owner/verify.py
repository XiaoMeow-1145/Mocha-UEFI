#!/usr/bin/env python3
"""Verify fixed offline CPU evidence. No archive extraction, execution or device access."""
import argparse
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from inputs import RAW_SHA, REC_DT, ZIP_SHA, board, components, identity, need, stock
from selector import BASE, dispatch, symbols


def controls(raw, dt, init, sym, compat):
    # Mutations live only in process memory, and are fed to the semantic checks
    # directly so a passing test cannot merely mean the outer SHA changed.
    passed = []
    def reject(name, fn, expected):
        try:
            fn()
        except ValueError as exc:
            need(expected in str(exc), name+': wrong rejection: '+str(exc))
            passed.append(name)
            return
        raise ValueError('accepted negative control: '+name)

    reject('same board IDs, wrong DT variant', lambda: board(dt, False), 'wrong DT board/variant')
    marker = dt.index(b'arm,psci-0.2\0')
    off = dt.index(b'okay\0', marker, marker+128)
    reject('non-enabled PSCI node', lambda: board(dt[:off]+b'fail\0'+dt[off+5:], True), 'PSCI binding differs')
    reject('MIUI root matched against unrelated TN8 binary', lambda: dispatch(raw,sym,['nvidia,mocha','nvidia,tegra124']), 'no machine descriptor for this DT')
    for name, va, value, error in (
        ('wrong fourth callback',0xc10f9540,sym['psci_cpu_on'],'wrong machine SMP callbacks'),
        ('missing guard branch',0xc0c480d0,0,'Linux branch'),
        ('wrong PSCI member offset',0xc0c480f0,0,'Linux instruction'),
        ('incorrect Linux target',0xc0c5d3e0,sym['psci_cpu_on'],'not a Linux secondary entry'),
        ('different PSCI publication slot',0xc0c5ca88,0,'wrong pinned Linux globals'),
        ('unconnected CPU_ON writer',0xc001d488,0,'CPU_ON writer and reader differ'),
    ):
        altered = bytearray(raw)
        struct.pack_into('<I',altered,va-BASE,value)
        # If both writer and reader use a bogus GOT slot they must not silently
        # agree on an impossible data address, even in the mutated fixture.
        reject(name, lambda: dispatch(altered,sym,compat), error)
    other = dict(init); other['default.prop'] = other['default.prop'].replace(b'eng/test-keys',b'user/release-keys')
    reject('silently treating the recovery as stock', lambda: identity(raw,other), 'not the separate Mocha recovery')
    return passed


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('package', nargs='?', type=Path, help='already-held, SHA-pinned recovery ZIP; omit for stock-source/DT check only')
    ap.add_argument('--self-test', action='store_true', help='also run in-memory negative controls on those recovery bytes')
    args=ap.parse_args()
    if args.self_test and not args.package:
        ap.error('--self-test requires the exact recovery ZIP')
    try:
        report = {'stock':stock(), 'recovery':None, 'Windows_provider_identified':False}
        if args.package:
            raw, dt, init = components(args.package)
            tree = board(dt,True); sy = symbols(raw)
            report['recovery'] = {'package_sha256':ZIP_SHA, 'dt_sha256':REC_DT, 'Linux_sha256':RAW_SHA,
                                  'dt':tree, **identity(raw,init), **dispatch(raw,sy,tree['compatible'])}
            if args.self_test:
                report['negative_controls_rejected'] = controls(raw,dt,init,sy,tree['compatible'])
        print(json.dumps(report,indent=2))
    except (ValueError, OSError, KeyError, IndexError, struct.error) as exc:
        ap.exit(1, 'CPU evidence check failed: '+str(exc)+'\n')


if __name__=='__main__':
    main()
