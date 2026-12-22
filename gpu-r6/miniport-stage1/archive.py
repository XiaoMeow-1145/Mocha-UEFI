#!/usr/bin/python3
"""Pack source, unsigned candidate and test evidence. No kit, media, catalog or installer."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
SOURCE = ('README.md','gate.h','gate.c','driver.c','MochaGpuGate.inf','build.py','replay.py','reproduce.py','archive.py')
CANDIDATE = ('MochaGpuGate.sys','MochaGpuGate.inf','MochaGpuGate.map','arm-layout.json','arm-replay.json','build.json')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',required=True,type=Path,help='new zip path; will not replace a file')
    args=ap.parse_args()
    files={n:(HERE/n).read_bytes() for n in SOURCE+('reproduced.json',)+tuple('candidate/'+n for n in CANDIDATE)}
    build=json.loads(files['candidate/build.json'])
    replay=json.loads(files['candidate/arm-replay.json'])
    comparison=json.loads(files['reproduced.json'])
    expected={**build['sources_sha256'], 'replay.py':replay['replay_sha256'],
              **{'candidate/'+n:v for n,v in comparison['sha256'].items()}}
    if any(sha(files[n])!=v for n,v in expected.items()) or build['sys_sha256']!=replay['sys_sha256'] or build['signed']:
        raise ValueError('unverified/mixed sources or artifacts')
    files['SHA256SUMS']=''.join(sha(data)+'  '+name+'\n' for name,data in sorted(files.items())).encode('ascii')
    with zipfile.ZipFile(args.out,'x',compression=zipfile.ZIP_DEFLATED) as archive:
        for name,data in sorted(files.items()):
            info=zipfile.ZipInfo('miniport-stage1/'+name,date_time=(2017,3,1,0,0,0))
            info.create_system=3
            info.external_attr=0o100644<<16
            archive.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(args.out) as archive:
        if archive.testzip() is not None or any(archive.read('miniport-stage1/'+n)!=v for n,v in files.items()):
            raise ValueError('archive readback failed')
    print(sha(args.out.read_bytes()),args.out, len(files),'members; source + candidate + offline evidence only')

if __name__=='__main__':
    main()
