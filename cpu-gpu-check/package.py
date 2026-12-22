#!/usr/bin/python3
"""Publish a deterministic six-member MochaCompute bundle and verify it from ZIP readback.

  /usr/bin/python3 -B cpu-gpu-check/build.py && /usr/bin/python3 -B cpu-gpu-check/package.py

The linked code is exercised twice (loose EXE, then exact ZIP member). build.json
and release.json remain alongside the ZIP. validation.json in the ZIP contains
build and test evidence; it does not claim live Windows/board execution.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import zipfile

from build import EXE, HERE, OUT, need, sha
from test_arm import verify

ARCHIVE = 'MochaCompute-ARM32-15035.zip'
MODES = ('Inventory', 'Cores', 'Draw')
MEMBERS = [EXE, *(mode+'.cmd' for mode in MODES), 'README.txt', 'validation.json']


def json_bytes(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True)+'\n').encode('utf-8')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def text_payload(path, charset, crlf=True):
    contents=path.read_text(encoding=charset)
    if crlf: contents=contents.replace('\n','\r\n')
    return contents.encode(charset)


def member_hashes(files):
    return {n:dict(bytes=len(v),sha256=digest(v)) for n,v in files.items()}


def zip_bytes(files):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w') as z:
        for name in MEMBERS:
            entry=zipfile.ZipInfo(name, (1980,1,1,0,0,0)); entry.create_system=0
            entry.external_attr=0x20; entry.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(entry,files[name],compresslevel=9)
    return stream.getvalue()


def publish(out):
    info=json.loads((out/'build.json').read_bytes())
    need(all(sha(HERE/f)==h for f,h in info['sources_sha256'].items()),'Build-source hashes changed; rebuild before packaging')
    need(info['executable']==EXE,'Wrong build receipt')
    files={EXE:(out/EXE).read_bytes()}
    for mode in MODES:
        name=mode+'.cmd'; raw=files[name]=text_payload(HERE/name, 'ascii')
        command='"%~dp0'+EXE+'" '+mode.lower()+' >> "%log%" 2>&1'
        need(raw.decode('ascii').splitlines().count(command)==1 and raw.count(EXE.encode('ascii'))==1,
             'Wrong desktop helper command: '+name)
    files['README.txt']=text_payload(HERE/'README.txt','utf-8-sig')  # pre-1809 Notepad: BOM + CRLF
    tests=verify(files[EXE],info)
    fixtures=('test_arm.py','test_cpu.py','test_display.py','package.py')
    details=dict(schema=1, scope='User-mode inventory is read-only. Cores explicitly pins only the current thread and restores it. Draw explicitly requests one local NVIDIA adapter and a 4x4 offscreen render/readback; no driver installation.',
                 limits='Offline verification of ARM instructions and API contracts. No live Windows, board, scheduler, GPU, display output, or real shader compiler executed in these tests.',
                 build=info, payloads=member_hashes(files), tests=tests,
                 cases_passed={k:len(v) for k,v in tests.items() if k.endswith('_cases')},
                 fixture_sha256={f:sha(HERE/f) for f in fixtures},
                 encoding={'README.txt':'UTF-8 with BOM, CRLF', '*.cmd':'ASCII, CRLF', 'validation.json':'UTF-8, LF'})
    files['validation.json']=json_bytes(details)
    raw=zip_bytes(files); need(raw==zip_bytes(files),'ZIP generation is not deterministic')
    with tempfile.TemporaryDirectory(prefix='publish-',dir=out) as work:
        root=Path(work); artifact=root/ARCHIVE; artifact.write_bytes(raw)
        with zipfile.ZipFile(artifact) as z:
            need(z.namelist()==MEMBERS and z.testzip() is None,'Wrong, duplicate or corrupt ZIP member')
            saved={n:z.read(n) for n in MEMBERS}
        need(saved==files,'ZIP member byte mismatch')
        saved_info=json.loads(saved['validation.json']); check=verify(saved[EXE],saved_info['build'])
        need(check==saved_info['tests'] and member_hashes({n:v for n,v in saved.items() if n!='validation.json'})==saved_info['payloads'],
             'ZIP-readback test or hash evidence differs from manifest')
        (root/'validation.json').write_bytes(saved['validation.json'])
        receipt=dict(archive=ARCHIVE,bytes=artifact.stat().st_size,sha256=sha(artifact),member_hashes=member_hashes(saved),
                     zip_readback_cases=saved_info['cases_passed'],identical_zip_serializations=2)
        (root/'release.json').write_bytes(json_bytes(receipt))
        for name in ('validation.json','release.json',ARCHIVE): os.replace(root/name,out/name)
    print(f"{ARCHIVE}: {receipt['bytes']} bytes SHA-256 {receipt['sha256']}")
    print('Verified the executable read back from the ZIP:',receipt['zip_readback_cases'])
    return receipt


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--out',type=Path,default=OUT); args=p.parse_args(); publish(args.out.resolve())
