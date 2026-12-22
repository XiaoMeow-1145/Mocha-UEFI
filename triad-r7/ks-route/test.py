#!/usr/bin/env python3
"""Exercise the production classifier on the host, and constrain the KS transport source."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def check_surface():
    reader = (HERE/'win_reader.c').read_text()
    # Imports alone cannot distinguish a property GET from a state-changing IOCTL.
    expected = {
        'KR_WAVE_PEER': (0, 1, 'KSPROPERTY_PIN_PHYSICALCONNECTION'),
        'KR_TOPO_PEER': (1, 0, 'KSPROPERTY_PIN_PHYSICALCONNECTION'),
        'KR_SPEAKER_PEER': (1, 1, 'KSPROPERTY_PIN_PHYSICALCONNECTION'),
        'KR_HOST_CATEGORY': (0, 0, 'KSPROPERTY_PIN_CATEGORY'),
        'KR_HOST_FLOW': (0, 0, 'KSPROPERTY_PIN_DATAFLOW'),
        'KR_HOST_COMM': (0, 0, 'KSPROPERTY_PIN_COMMUNICATION'),
        'KR_SPEAKER_CATEGORY': (1, 1, 'KSPROPERTY_PIN_CATEGORY'),
        'KR_SPEAKER_FLOW': (1, 1, 'KSPROPERTY_PIN_DATAFLOW'),
        'KR_SPEAKER_COMM': (1, 1, 'KSPROPERTY_PIN_COMMUNICATION'),
        'KR_WAVE_EDGES': (0, 0, 'KSPROPERTY_TOPOLOGY_CONNECTIONS'),
        'KR_TOPO_EDGES': (1, 0, 'KSPROPERTY_TOPOLOGY_CONNECTIONS'),
        'KR_INTERSECTION': (0, 0, 'KSPROPERTY_PIN_DATAINTERSECTION'),
    }
    rows = re.findall(r'\[(KR_\w+)\]=\{"[^"]+",(\d+),(\d+),(KSPROPERTY_\w+)\}', reader)
    if len(rows) != len(expected) or {x: (int(f), int(pin), prop) for x, f, pin, prop in rows} != expected:
        raise ValueError('filter, pin, or queried property changed')
    if set(re.findall(r'\bKSPROPERTY_TYPE_\w+', reader)) != {'KSPROPERTY_TYPE_GET'}:
        raise ValueError('unexpected KS property verb')
    if set(re.findall(r'\bIOCTL_\w+', reader)) != {'IOCTL_KS_PROPERTY'}:
        raise ValueError('unexpected IOCTL')
    compact = re.sub(r'\s+', '', reader)
    for call, form in {
        'DeviceIoControl(': 'DeviceIoControl(h,IOCTL_KS_PROPERTY,p,size,out.data,sizeof(out.data),&bytes,NULL)',
        'CreateFileW(': 'CreateFileW((constWCHAR*)roles[i].path[0],GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL)',
        'WriteFile(': 'WriteFile(h,p,(DWORD)n,&wrote,NULL)',
        'GetStdHandle(': 'GetStdHandle(STD_OUTPUT_HANDLE)',
    }.items():
        if compact.count(call) != 1 or form not in compact:
            raise ValueError('unexpected operation: '+call)
    for form in ['if(p->Flags!=KSPROPERTY_TYPE_GET)', 'p->Flags=KSPROPERTY_TYPE_GET;',
                 'q.list.Count=1;', 'q.range.MaximumChannels=2;',
                 'q.range.MinimumBitsPerSample=q.range.MaximumBitsPerSample=16;',
                 'q.range.MinimumSampleFrequency=q.range.MaximumSampleFrequency=48000;']:
        if form not in compact:
            raise ValueError('transport constraint changed: '+form)
    print('PASS: fixed (filter, pin, property) for all 12 GETs; read-only filter opens, stdout only.', flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sanitize', action='store_true', help='enable address and undefined behavior sanitizers')
    args = ap.parse_args()
    check_surface()
    with tempfile.TemporaryDirectory(prefix='.fixtures-', dir=HERE) as tmp:
        env = dict(os.environ, TMPDIR=tmp)
        exe = Path(tmp) / 'fixtures'
        flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', '-O1']
        if args.sanitize:
            flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-sanitize-recover=all']
        subprocess.run([env.get('CC', 'cc'), *flags, 'route.c', 'test_route.c', 'log.c', '-o', exe],
                       check=True, cwd=HERE, env=env)
        subprocess.run([exe], check=True, cwd=tmp, env=env)


if __name__ == '__main__':
    main()
