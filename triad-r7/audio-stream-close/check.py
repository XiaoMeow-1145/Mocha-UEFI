#!/usr/bin/python3 -B
"""Rebuild the private speaker fix and reconcile linked behavior with the field boundary."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import build_close

HERE=Path(__file__).resolve().parent
RECEIPT=HERE/'receipt.json'
SYS='unsigned/MochaAud.sys'


def run(script,*args):
    child=subprocess.run([sys.executable,'-B',str(HERE/script),*map(str,args)],check=True,
                         cwd=HERE,stdout=subprocess.PIPE,timeout=360)
    return json.loads(child.stdout)


def measure():
    if not __debug__:
        raise ValueError('Replay requires assertions')
    with TemporaryDirectory(prefix='mocha-verified-close-') as tmp:
        folder=Path(tmp)/'candidate'
        identity=build_close.build(folder)
        sys_hash=sha256((folder/SYS).read_bytes()).hexdigest()
        if sys_hash!=identity['candidate'][SYS] or sys_hash==identity['frozen'][SYS]:
            raise ValueError('Wrong candidate input')
        lifecycle=run('lifecycle.py',folder)
        other={n:run('regression.py',n,folder) for n in ('pcm','guards','catalogs')}
        if not all(o['tested_sys_sha256']==sys_hash for o in other.values()):
            raise ValueError('Replays did not use the same rebuilt link')
        # Alias ordering in a MAP is not executable data. build() checked all map
        # rows; use its full canonical-map digest for cross-rebuild comparison.
        del identity['candidate']['MochaAud.map']
        return dict(schema='mocha-empty-stream-close-v1',identity=identity,lifecycle=lifecycle,
                    pcm=other['pcm'],playback=other['guards'],catalogs=other['catalogs'],
                    sources={p:sha256((HERE/p).read_bytes()).hexdigest() for p in
                             ('build_close.py','close.patch','lifecycle.py','regression.py','check.py')},
                    evidence_scope='Host ARM32 instruction replay with modeled hardware and kernel services; no new field observation.',
                    candidate_loaded_on_tablet=None,endpoint_active_on_tablet=None,left_and_right_heard=None)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    actions=cli.add_mutually_exclusive_group()
    actions.add_argument('--record',action='store_true',help='exclusively create the evidence file')
    actions.add_argument('--verify',action='store_true',help='rebuild and compare with recorded evidence')
    arg=cli.parse_args()
    if arg.record and RECEIPT.exists():
        cli.error('Receipt already exists; use --verify')
    value=measure()
    data=(json.dumps(value,ensure_ascii=True,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('ascii')
    if arg.record:
        with RECEIPT.open('xb') as out: out.write(data)
    elif arg.verify:
        if RECEIPT.read_bytes()!=data: raise SystemExit('Fresh build or comparison differs from receipt.json')
    else:
        sys.stdout.buffer.write(data)
    if arg.verify or arg.record:
        print('PASS',sha256(data).hexdigest(),value['identity']['candidate'][SYS])
