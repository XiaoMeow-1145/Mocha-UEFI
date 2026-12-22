#!/usr/bin/python3 -B
"""Freeze the reviewed r1 handoff into a new folder; no signing, installation or output in previous build trees."""
import argparse
import json
import os
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import release as r

LABEL = 'r6-avwifi-8e2ed51f-r1'
DRIVERS = {'audio': ('03/02/2017,0.2.0.0', '23a7e2e286e152de054a95b70b67ea454c4497d6e7210f6691eafffd87c92acc', '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d'),
           'f2': ('03/01/2017,0.2.0.2', '37709565b17547b322704e8215f662a9236cff4a14d508516f9f4c7eb6a4627d','6f2219d79d43ea86aa47b9b7c9708e712fcadb65e2acfd9dedee5e6bfbf433fb'),
           'f1': ('03/01/2017,0.2.0.2', '5f52225118d2475bc71e37c557a3f5a37e94f13fe6cd6606e16475b823cbc2bd','22086368c464c14d92c0ee5b222beb5789c9f3d49ad1d69c8d57744aacd4104f')}
RECEIPTS = {'receipts/audio-build.json': ('audio','checked/build.json','f46fbeb010b3b56ebb14821c6dea68a755bfd3ee41e847d468dffeba87971184'),
            'receipts/audio-validation.json': ('audio','arm-cases.json','167ee8b492427842ee307bcbac08335d3ba313c4f85ffe170170932af8078706'),
            'receipts/audio-15035.json': ('audio','target-final.json','a6aff5b6be805b2d24913dccdbb365d9b34458db3ab05b9595d9393844ac7221'),
            'receipts/f2-build.json': ('wifi','wifi/evidence/driver-build.json','7c734c6594584d9ea6b95274f5fdeff2194b62ecd5f4d528441d2bf991c2cb2c'),
            'receipts/f1-build.json': ('wifi','wifi-ndis/build.json','45ba7952ea1cacad53d0fd6c309e3def019ca6c4477dd169ad3e805ae276e803'),
            'receipts/wlan-validation.json': ('wifi','wifi-ndis/validation/ndis-regression.json','1562f5fb9561c7f717cc807d59c67a44b91b655f953014dbfa29df025e6d1c22'),
            'receipts/wlan-portable.json': ('wifi','wifi/evidence/model.json','13fdb63985990d8e2dec7be8023b7eb2b9be60f0b00244aacf227c54dce8d3d1'),
            'receipts/wlan-power.json': ('wifi','wifi-ndis/validation/power-armnt.json','08893f9043be20d7f8d82b7e25893c3c12a5939ee0a43a609a34bbc8384934d6'),
            'link/MochaFullmac.lib': ('wifi','wifi/backend/MochaFullmac.lib','ecc59ceab4b8256b38712bbf1658e4996debddac040299bd4e8f2880bd707f90'),
            'link/MochaWlan.map': ('wifi','wifi-ndis/MochaWlan.map','3ef9ec33b9c6603487bb9a4c0b93750159c47096fe71449f26e1f276d3e98be3')}


def archive_inputs(root, archive, pin):
    raw = r.regular(root, 'APPROVAL.json').read_bytes()
    a = r.validate_approval(raw, pin)
    pins = dict(a['evidence'], **{'APPROVAL.json':pin})
    for role,d in a['drivers'].items():
        for ext in ('sys','inf'):
            pins['drivers/%s/%s.%s' % (role,r.ORDER[role][0],ext)] = d[ext+'_sha256']
    r.require({p.relative_to(root).as_posix() for p in root.rglob('*') if not p.is_dir()} == set(pins),
              'Unexpected file in frozen input tree')
    files = {n:r.regular(root,n).read_bytes() for n in pins}
    r.require(all(r.sha(v) == pins[n] for n,v in files.items()), 'Frozen input bytes differ')
    archive = archive.absolute()
    parent = archive.parent.resolve(strict=True)
    r.require(archive == parent/'HOST-INPUTS.zip' and not archive.is_relative_to(root) and
              (parent == r.NEW_RELEASES/(a['release']+'-evidence') or not parent.is_relative_to(r.pkg.ROOT)),
              'Use a separate host-only evidence directory')
    blob = r.pkg.bundle(files)
    with archive.open('xb') as f:
        f.write(blob)
    print(r.sha(blob), ' HOST-INPUTS.zip')


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--audio',type=Path,required=True,help='root containing checked/unsigned, arm-cases and target-final')
    p.add_argument('--wifi',type=Path,required=True,help='root containing isolated wifi and wifi-ndis outputs')
    p.add_argument('--new',type=Path,required=True,help='nonexistent external directory under a private parent')
    p.add_argument('--archive',type=Path,help='optional new HOST-INPUTS.zip (host-only, never deploy)')
    p.add_argument('--approval-sha256',help='independently reviewed approval; required with --archive')
    args = p.parse_args()
    if args.archive and not args.approval_sha256:
        p.error('--archive needs the independent --approval-sha256')
    roots = {k:getattr(args,k).resolve(strict=True) for k in ('wifi','audio')}
    out = args.new.absolute()
    r.require(out == out.parent.resolve(strict=True)/out.name and not out.is_relative_to(r.pkg.ROOT) and
              not any(out.is_relative_to(x) for x in roots.values()),'Use a separate private staging directory')
    out.mkdir()
    evidence,drivers = {},{}
    def copy(root, name, target, pin):
        data = r.regular(root,name).read_bytes()
        r.require(r.sha(data)==pin,'Frozen SHA-256 differs: '+name)
        dst = out/target
        dst.parent.mkdir(parents=True,exist_ok=True)
        with dst.open('xb') as file:
            file.write(data)
        return data
    for role,(ver,sys_hash,inf_hash) in DRIVERS.items():
        folder = {'audio':'checked/unsigned','f2':'wifi/driver','f1':'wifi-ndis'}[role]
        for ext,h in (('.sys',sys_hash),('.inf',inf_hash)):
            n = r.ORDER[role][0]+ext
            copy(roots['audio' if role=='audio' else 'wifi'],folder+'/'+n,'drivers/'+role+'/'+n,h)
        drivers[role] = dict(sys_sha256=sys_hash,inf_sha256=inf_hash,driver_ver=ver)
    reports = {}
    for dst,(scope,source,h) in RECEIPTS.items():
        buf = copy(roots[scope],source,dst,h)
        if dst.endswith('.json'):
            reports[dst] = json.loads(buf)
        evidence[dst] = h
    def source(n,h):
        if 'source/'+n not in evidence:
            copy(r.pkg.ROOT,n,'source/'+n,h)
        r.require(evidence.get('source/'+n,h)==h,'Inconsistent Windows source evidence: '+n)
        evidence['source/'+n]=h
    for n,meta in reports['receipts/audio-build.json']['sources'].items():
        source(n,meta['sha256'])
    for scope,files in [('wifi-ndis',reports['receipts/f1-build.json']['source_sha256']),('wifi',reports['receipts/f2-build.json']['package_sources_sha256']),('wifi',reports['receipts/f2-build.json']['backend_inputs_sha256'])]:
        for n,h in files.items():
            if not n.endswith('.bin'):
                source(scope+'/'+n,h)
    v = reports['receipts/wlan-validation.json']
    for n,h in v['runner_sha256'].items():
        source('wifi/model.py' if n=='model.py' else 'wifi-ndis/tests/'+n,h)
    source('audio-speaker/tests/pinned_arm.py',reports['receipts/audio-validation.json']['test_sha256'])
    a = dict(format=1,release=LABEL,kernel_reference=r.KERNEL,drivers=drivers,evidence=evidence)
    raw = r.pkg.encoded(a)
    r.validate_approval(raw,r.sha(raw))
    with (out/'APPROVAL.json').open('xb') as file:
        file.write(raw)
    if args.approval_sha256:
        r.validate_approval(raw,args.approval_sha256)
    print(r.sha(raw),' APPROVAL.json')
    if args.archive:
        archive_inputs(out,args.archive,args.approval_sha256)


if __name__ == '__main__':
    main()
