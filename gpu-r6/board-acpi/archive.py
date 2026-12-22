#!/usr/bin/python3
"""Cleanly rerun the two-branch offline audit, then package only its verified files."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

HERE=Path(__file__).resolve().parent
SOURCES=('README.md','Gk20aAbsent.asl','verify.py','gate_bridge.py','archive.py')
OUTPUTS=('Gk20aAbsent.aml','audit.json')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True,help='new zip only')
    out=parser.parse_args().out
    if out.exists() or not out.parent.is_dir(): parser.error('choose a new zip path in an existing directory')
    files={n:(HERE/n).read_bytes() for n in SOURCES}
    with tempfile.TemporaryDirectory(prefix='mocha-ssdt-rebuild-') as tmp:
        new=Path(tmp)/'out'
        subprocess.run(['/usr/bin/python3','-B',HERE/'verify.py','--out',new],check=True)
        if {p.name for p in new.iterdir()}!=set(OUTPUTS): raise ValueError('unexpected replay outputs')
        for n in OUTPUTS:
            data=(new/n).read_bytes()
            if data!=(HERE/'out'/n).read_bytes(): raise ValueError('not reproducible: '+n)
            files['out/'+n]=data
    receipt={'method':'new ASL compile, fresh baseline and combined ACPICA loads of both real DSDTs, clean two-branch final SYS replay',
             'byte_identical':{'out/'+n:sha(files['out/'+n]) for n in OUTPUTS},'real_hardware_access':False,'installed_or_published':False}
    files['reproduction.json']=(json.dumps(receipt,indent=2,sort_keys=True)+'\n').encode('ascii')
    files['SHA256SUMS']=''.join(sha(d)+'  '+n+'\n' for n,d in sorted(files.items())).encode('ascii')
    with zipfile.ZipFile(out,'x') as z:
        for name,data in sorted(files.items()):
            member=zipfile.ZipInfo('board-acpi/'+name,(2017,3,1,0,0,0));member.create_system=3;member.external_attr=0o100644<<16
            z.writestr(member,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(out) as z:
        if z.testzip() or any(z.read('board-acpi/'+n)!=d for n,d in files.items()): raise ValueError('zip readback failed')
    print(sha(out.read_bytes()),out,len(files),'verified members')


if __name__=='__main__':
    main()
