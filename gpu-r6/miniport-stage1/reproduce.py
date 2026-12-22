#!/usr/bin/python3
"""Rebuild and replay in a new directory; compare all six artifacts byte-for-byte."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
FILES = ('MochaGpuGate.sys','MochaGpuGate.inf','MochaGpuGate.map','arm-layout.json','arm-replay.json','build.json')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--report', required=True, type=Path, help='new JSON evidence file; never overwrite')
    args = ap.parse_args()
    if args.report.exists(): ap.error('choose a new report path')
    with tempfile.TemporaryDirectory(prefix='mocha-gpu-stage1-rebuild-') as tmp:
        rebuilt = Path(tmp)/'candidate'
        subprocess.run(['/usr/bin/python3','-B',HERE/'build.py','--out',rebuilt],check=True)
        subprocess.run(['/usr/bin/python3','-B',HERE/'replay.py','--package',rebuilt,'--report',rebuilt/'arm-replay.json'],check=True)
        hashes = {}
        for n in FILES:
            expected, actual = (HERE/'candidate'/n).read_bytes(), (rebuilt/n).read_bytes()
            if expected != actual: raise ValueError('new build differs: '+n)
            hashes[n] = hashlib.sha256(actual).hexdigest()
        report = {'method':'clean source build + fresh target WIM export resolution + final image ARM replay',
                  'byte_identical':list(FILES), 'sha256':hashes, 'hardware_access':False, 'installed':False}
    with args.report.open('x') as f:
        json.dump(report,f,indent=2,sort_keys=True); f.write('\n')
    print('PASS: all',len(FILES),'candidate files are byte-identical.')

if __name__ == '__main__':
    main()
