#!/usr/bin/python3 -B
"""Issue only reviewed Mocha audio/F2/F1 deltas. No disk/hive/guest or legacy output writes."""
import argparse
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent))
import package as pkg
from driver_inputs import Package, inf_metadata, inf_text, parse_inf, safe_path
from integration import STOCK, provider

KERNEL = '8e2ed51f321777d3e1f21d9d72effaa9420ddd4e'
R2B = 'avwifi-ca4aa5e3-r2b'
BASE = pkg.OUTPUT / R2B / pkg.ARCHIVE
BASE_PIN = '20e76d64c5a0c3d895fa5c5d4ff3c3ed1aab8a3f76b95a1a046995179c9a0af3'
WIM_PIN = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
TARGET = 'Windows 10 Enterprise ARM32 15035'
ARCHIVE = 'Mocha-R6-AVWiFi-Update.zip'
ORDER = {'audio': ('MochaAud', 1), 'f2': ('MochaSdio', 2), 'f1': ('MochaWlan', 3)}
CONTROL = ('Update.ps1', 'Check.cmd', 'DESKTOP.md')
NEW_RELEASES = pkg.ROOT/'build/windows-avwifi-15035-r6-delta'
HEX = re.compile('[0-9a-f]{64}')
require, sha = pkg.require, pkg.sha


def regular(root, name):
    require(isinstance(name, str) and safe_path(name) == name, 'Invalid input name')
    p = root / name
    require(p.resolve(strict=True) == p and p.is_file(), 'Missing, linked or nonregular input: ' + str(p))
    return p


def filehash(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def load_baseline():
    manifest, _ = pkg.audit(BASE, BASE_PIN)
    require(manifest['release'] == R2B and len(manifest['packages']) == 4, 'Wrong rollback baseline')
    return manifest


def validate_approval(raw, pin):
    require(HEX.fullmatch(pin or '') and sha(raw) == pin, 'Approval SHA-256 mismatch')
    a = json.loads(raw)
    require(set(a) == {'format', 'release', 'kernel_reference', 'drivers', 'evidence'} and a['format'] == 1 and
            a['kernel_reference'] == KERNEL, 'Wrong approval format or kernel reference')
    pkg.subject(a['release'])
    require(a['release'] != R2B, 'Cannot reissue R2b')
    roles = set(a['drivers'])
    require(roles in ({'audio'}, {'f2', 'f1'}, set(ORDER)), 'Select speaker and/or the coupled F2+F1 pair')
    for role, d in a['drivers'].items():
        require(set(d) == {'sys_sha256', 'inf_sha256', 'driver_ver'} and
                all(HEX.fullmatch(d[k]) for k in ('sys_sha256', 'inf_sha256')), 'Invalid pins for ' + role)
        rank(d['driver_ver'])
    required = set()
    if 'audio' in roles:
        required.update(('receipts/audio-build.json', 'receipts/audio-validation.json'))
    if 'f2' in roles:
        required.update(('receipts/f2-build.json', 'receipts/f1-build.json', 'receipts/wlan-validation.json',
                         'link/MochaWlan.map', 'link/MochaFullmac.lib', 'receipts/wlan-portable.json', 'receipts/wlan-power.json'))
    require(required <= set(a['evidence']), 'Missing build, validation or link evidence')
    for name, h in a['evidence'].items():
        require(safe_path(name) == name and name.startswith(('source/', 'receipts/', 'link/')) and
                Path(name).suffix.lower() in ('.json','.md','.txt','.c','.cpp','.h','.inc','.s','.py','.inf','.lib','.map','.patch','.sh') and
                HEX.fullmatch(h), 'Unexpected evidence name or digest: ' + name)
    require(any(n.startswith('source/') for n in a['evidence']), 'No Windows source/build revision evidence')
    return a


def rank(version):
    m = re.fullmatch(r'(\d{2}/\d{2}/\d{4}),\s*(\d+\.\d+\.\d+\.\d+)', version)
    require(m is not None, 'Invalid INF DriverVer: ' + str(version))
    parts = tuple(map(int, m[2].split('.')))
    require(max(parts) <= 65535, 'Invalid DriverVer fields')
    return datetime.strptime(m[1], '%m/%d/%Y'), parts


def inf_body(data):
    text = inf_text(data)[0].replace('\r\n', '\n')
    clean, count = re.subn(r'(?im)^(\s*DriverVer\s*=)[^\r\n]+$', r'\g<1><VERSION>', text)
    require(count == 1, 'Expected a single DriverVer')
    return clean


def pair(role, files, baseline, previous_files, approval, unsigned=True):
    stem = ORDER[role][0]
    inf, sysname, cat = (stem + ext for ext in ('.inf', '.sys', '.cat'))
    require(set(files) == ({inf, sysname} if unsigned else {inf, sysname, cat}), 'Unexpected file set in ' + role)
    data, image = files[inf], files[sysname]
    require(data.startswith(b'\xff\xfe') and inf_body(data) == inf_body(previous_files[inf]),
            'Unreviewed INF directives, encoding or hardware scope: ' + role)
    declared, original, needed = parse_inf(inf, data, files)
    require(declared.casefold() == cat.casefold() and original == data and set(needed) == {inf, sysname},
            'Unexpected INF dependency or catalog declaration: ' + role)
    meta = inf_metadata(inf, data)
    previous = baseline['inf_details'][inf]['driver_ver']
    require(meta['driver_ver'] == approval['driver_ver'] and rank(meta['driver_ver']) > rank(previous) and
            rank(meta['driver_ver'])[1] > rank(previous)[1], 'DriverVer does not outrank R2b: ' + role)
    pe = pkg.check_sys(sysname, image)
    require(pe.OPTIONAL_HEADER.AddressOfEntryPoint & 1, 'Missing ARM Thumb entry: ' + role)
    require(sha(data) == approval['inf_sha256'], 'INF pin mismatch: ' + role)
    if unsigned:
        require(not pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size and sha(image) == approval['sys_sha256'] and
                sha(image) != baseline['input_sha256'][sysname], 'Wrong, unchanged or already signed candidate: ' + role)
    else:
        require(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size, 'Missing embedded SYS signature: ' + role)
    return Package(role, files, {k:sha(v) for k,v in files.items()}, {cat:{inf:needed}}, []), pe


def prev_data(z, record):
    return {n:z.read(record['path'] + '/' + n) for n in record['final_sha256']}


def read_inputs(root, a, old):
    root = root.resolve(strict=True)
    # Only these exact INF/SYS files enter the signer. Evidence is read-only and never shipped as a dependency.
    for n, h in a['evidence'].items():
        require(filehash(regular(root, n)) == h, 'Evidence pin mismatch: ' + n)
    def receipt(name):
        return json.loads(regular(root, 'receipts/' + name + '.json').read_bytes())
    if 'audio' in a['drivers']:
        r = receipt('audio-build')
        require(r['sys_sha256'] == a['drivers']['audio']['sys_sha256'] and r.get('endpoint_only') is False and
                r['board_commit'] == KERNEL, 'Speaker receipt must describe the linked board backend')
        v = receipt('audio-validation')
        require(v['sys_sha256'] == r['sys_sha256'] and v['acoustic_validation'] is False and v['cases'] and
                all(c['status'] == 'pass' for c in v['cases'].values()), 'Speaker ARM validation does not match')
        require(all(a['evidence'].get('source/'+n) == item['sha256'] for n,item in r['sources'].items()),
                'Windows speaker source pins differ from build')
    if 'f2' in a['drivers']:
        f1, f2 = receipt('f1-build'), receipt('f2-build')
        backend = a['evidence']['link/MochaFullmac.lib']
        require(f2['backend_library']['sha256'] == backend == f1['backend_sha256'] and
                f1['map_sha256'] == a['evidence']['link/MochaWlan.map'] and
                f1['inf_sha256'] == a['drivers']['f1']['inf_sha256'] and
                f1['inf_driver_ver'] == a['drivers']['f1']['driver_ver'] and
                f2['inf_sha256'] == a['drivers']['f2']['inf_sha256'] and f2['inf_driver_ver'] == a['drivers']['f2']['driver_ver'] and
                all(r['sha256'] == a['drivers'][role]['sys_sha256'] for role,r in (('f1',f1),('f2',f2))),
                'Mismatched F2 producer/F1 consumer, map, INF or SYS receipt')
        v, power, portable = receipt('wlan-validation'), receipt('wlan-power'), receipt('wlan-portable')
        require(v['result'] == power['result'] == 'pass' and
                v['executed_sys_sha256'] == power['sys_sha256'] == f1['sha256'] and
                v['map_sha256'] == power['map_sha256'] == f1['map_sha256'] and
                v['backend_archive_sha256'] == power['backend_sha256'] == portable['matching_arm_library_sha256'] == backend and
                all(x['physical_hardware_tested'] is False for x in (v,power)) and portable['real_device_or_windows_execution'] is False,
                'WLAN model evidence does not match linked candidates')
        for scope, items in [('wifi-ndis', f1['source_sha256']), ('wifi', f2['package_sources_sha256']), ('wifi', f2['backend_inputs_sha256'])]:
            require(all(a['evidence'].get('source/'+scope+'/'+n) == h for n,h in items.items() if not n.endswith('.bin')),
                    'Windows WLAN source pins differ from build: '+scope)
    require(filehash(STOCK) == WIM_PIN, 'Wrong stock Enterprise WIM')
    inputs, resolved = [], {}
    with ZipFile(BASE) as z:
        for role, (stem, index) in ORDER.items():
            if role not in a['drivers']:
                continue
            folder = root/'drivers'/role
            names = [stem + x for x in ('.inf','.sys')]
            require(set(q.name for q in folder.iterdir()) == set(names), 'Only reviewed INF and SYS may be in ' + role)
            files = {n:regular(root, 'drivers/'+role+'/'+n).read_bytes() for n in names}
            baseline = old['packages'][index]
            p, pe = pair(role, files, baseline, prev_data(z, baseline), a['drivers'][role])
            inputs.append(p)
            pe.parse_data_directories()
            resolved[role] = {}
            for mod in pe.DIRECTORY_ENTRY_IMPORT:
                dll = mod.dll.decode().lower()
                digest, available = provider(dll)
                needed = sorted({s.name.decode() if s.name else '#'+str(s.ordinal) for s in mod.imports})
                require(set(needed) <= available, 'Missing original 15035 export: '+role+' / '+dll)
                resolved[role][dll] = {'sha256':digest, 'imports':needed}
    return inputs, resolved


def controls():
    return {n:(HERE/n).read_bytes().replace(b'\r\n',b'\n').replace(b'\n',b'\r\n') for n in CONTROL}


def role_record(role, files, meta):
    stem = ORDER[role][0]
    inf = meta[stem+'.inf']
    return {'role':role, 'stem':stem, 'hardware_id':inf['models'][0]['ids'][0], 'driver_ver':inf['driver_ver'],
            'files':{n:sha(v) for n,v in sorted(files.items())}}


def make_release(inputs, resolved, a, raw, old, work):
    issued = pkg.issue(inputs, a['release'], work)
    core = json.loads(issued['RELEASE.json'])
    # Verify the issue path against the actual unsigned inputs before projecting it into the safer guest layout.
    stage = work/'issued.zip'
    stage.write_bytes(pkg.bundle(issued))
    pkg.audit(stage, inputs=inputs)
    out = controls()
    out['APPROVAL.json'] = raw
    out['release.cer'] = issued[pkg.CERT]
    rows = []
    with ZipFile(BASE) as z:
        out['rollback.cer'] = z.read(pkg.CERT)
        for rec in core['packages']:
            role = rec['input_directory']
            prior = old['packages'][ORDER[role][1]]
            files = {n:issued[rec['path']+'/'+n] for n in rec['final_sha256']}
            before = prev_data(z,prior)
            require(set(rec['embedded_local_sys']) == {ORDER[role][0]+'.sys'}, 'SYS not signed here: '+role)
            for tree, data in [('drivers', files),('rollback', before)]:
                out.update({tree+'/'+role+'/'+n:v for n,v in data.items()})
            rows.append({'new':role_record(role,files,rec['inf_details']), 'old':role_record(role,before,prior['inf_details']),
                         'source_sip_sha256':rec['embedded_local_sys'][ORDER[role][0]+'.sys']})
    out['UPDATE.json'] = pkg.encoded({'format':1,'release':a['release'],'target':TARGET,'baseline_sha256':BASE_PIN,
        'approval_sha256':sha(raw),'kernel_reference':KERNEL,'stock_wim_sha256':WIM_PIN,'stock_wim_index':1,
        'resolved_imports':resolved,'new_leaf':core['certificate'],'old_leaf':old['certificate'], 'packages':rows,
        'controls_sha256':{n:sha(out[n]) for n in CONTROL}})
    return out


def verify_signatures(files, stem, der, work):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    names = [stem+'.inf', stem+'.sys']
    cat = stem+'.cat'
    proof = pkg.catalog_members(files[cat], {n:files[n] for n in names}, local_names=True)
    require([s['certificate_sha256'] for s in proof['signers']] == [sha(der)], 'Wrong catalog leaf: '+cat)
    pem, image, catalog = work/'ca.pem', work/'member.sys', work/'proof.cat'
    pem.write_bytes(x509.load_der_x509_certificate(der).public_bytes(Encoding.PEM))
    image.write_bytes(files[names[1]])
    catalog.write_bytes(files[cat])
    for clock in (pkg.GUEST_CLOCK.timestamp(),datetime.now().timestamp()):
        verify = [pkg.SG,'verify','-ignore-cdp','-CAfile',pem,'-time',str(int(clock)),'-require-leaf-hash','SHA256:'+sha(der)]
        for args in (['-in',image],['-in',catalog],['-catalog',catalog,'-in',image]):
            pkg.run(verify+args)
    return proof['members'][names[1]]['digest']


def verify(archive, pin, approval_pin=None, supplied=None):
    require(HEX.fullmatch(pin or '') and filehash(archive) == pin, 'Archive SHA-256 mismatch')
    old = load_baseline()
    with ZipFile(archive) as z, ZipFile(BASE) as base, tempfile.TemporaryDirectory(prefix='mocha-delta-audit-') as t:
        work = Path(t)
        ns = z.namelist()
        require(len(ns) == len({n.casefold() for n in ns}) and all(safe_path(n) == n for n in ns), 'Ambiguous ZIP member')
        m = json.loads(z.read('UPDATE.json'))
        a = validate_approval(z.read('APPROVAL.json'), approval_pin or m['approval_sha256'])
        require((m['format'],m['release'],m['target'],m['kernel_reference'],m['baseline_sha256'],m['stock_wim_sha256'],m['stock_wim_index'])
                == (1,a['release'],TARGET,KERNEL,BASE_PIN,WIM_PIN,1) and m['approval_sha256'] == sha(z.read('APPROVAL.json')), 'Wrong update target')
        der, old_der = z.read('release.cer'), z.read('rollback.cer')
        require(der != old_der and old_der == base.read(pkg.CERT) and m['old_leaf'] == old['certificate'] and
                m['new_leaf'] == pkg.cert_info(der, a['release']), 'Unexpected update or rollback certificate')
        expected = {'APPROVAL.json','UPDATE.json','release.cer','rollback.cer',*CONTROL}
        require(m['controls_sha256'] == {n:sha(z.read(n)) for n in CONTROL}, 'Incorrect control hashes')
        roles = [r for r in ORDER if r in a['drivers']]
        require([row['new']['role'] for row in m['packages']] == roles and set(m['resolved_imports']) == set(roles), 'Unexpected update order')
        snapshots = {p.folder:p for p in supplied} if supplied is not None else None
        for row,role in zip(m['packages'],roles):
            stem,index = ORDER[role]
            older = old['packages'][index]
            previous = prev_data(base,older)
            names = set(previous)
            require(names == {stem+x for x in ('.inf','.sys','.cat')}, 'Unexpected baseline layout')
            require(all(z.read('rollback/'+role+'/'+n) == v for n,v in previous.items()), 'Rollback bytes differ from R2b')
            files = {n:z.read('drivers/'+role+'/'+n) for n in names}
            for prefix in ('drivers/','rollback/'):
                expected.update(prefix+role+'/'+n for n in names)
            _, pe = pair(role,files,older,previous,a['drivers'][role],unsigned=False)
            require(row['new'] == role_record(role,files,{stem+'.inf':inf_metadata(stem+'.inf',files[stem+'.inf'])}) and
                    row['old'] == role_record(role,previous,older['inf_details']), 'Driver metadata differs: '+role)
            digest = verify_signatures(files,stem,der,work)
            require(digest == row['source_sip_sha256'] == pkg.sip_hash(files[stem+'.sys'],pe,'sha256').hex(), 'Signed content mismatch')
            if snapshots is not None:
                original = snapshots[role].files[stem+'.sys']
                require(sha(original) == a['drivers'][role]['sys_sha256'] and
                        pkg.sip_hash(original,pkg.check_sys(stem+'.sys',original),'sha256').hex() == digest, 'Different unsigned SYS supplied')
        require(set(ns) == expected, 'Unexpected files (including protected drivers) in update ZIP')
        return m


def issue_once(root, dest, inputs, resolved, a, raw, old):
    dest = dest.absolute()
    parent = dest.parent.resolve(strict=True)
    require(dest == parent/dest.name and dest.name == a['release'] and
            (parent == NEW_RELEASES or not dest.is_relative_to(pkg.ROOT.resolve())) and not dest.is_relative_to(root.resolve()) and
            not root.resolve().is_relative_to(dest), 'Use a new release under the dedicated delta directory or outside the project')
    fd = os.open(parent,os.O_DIRECTORY|os.O_RDONLY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        if dest.exists() or dest.is_symlink():
            require(dest.is_dir() and not dest.is_symlink(), 'Invalid existing destination')
            pin = regular(dest,'SHA256SUMS').read_text().split()[0]
            archive = regular(dest,ARCHIVE)
            verify(archive,pin,sha(raw),inputs)
            return archive,pin,'rechecked existing; no signing'
        require(shutil.disk_usage(tempfile.gettempdir()).free >= 2*1024**3, 'Need 2 GiB free in TMPDIR for private Wine/MakeCat')
        with tempfile.TemporaryDirectory(prefix='mocha-delta-issue-') as tmp, tempfile.TemporaryDirectory(dir=parent,prefix='.delta-publish-') as out:
            staged = Path(out)/a['release']
            staged.mkdir()
            files = make_release(inputs,resolved,a,raw,old,Path(tmp))
            zip_path = staged/ARCHIVE
            zip_path.write_bytes(pkg.bundle(files))
            pin = filehash(zip_path)
            m = verify(zip_path,pin,sha(raw),inputs)
            (staged/'SHA256SUMS').write_text(pin+'  '+ARCHIVE+'\n')
            (staged/'RECEIPT.json').write_bytes(pkg.encoded({'archive':ARCHIVE,'sha256':pin,'bytes':zip_path.stat().st_size,
                'manifest_sha256':sha(files['UPDATE.json']),'script_sha256':sha(files['Update.ps1']),
                'approval_sha256':sha(raw),'leaf_sha256':m['new_leaf']['der_sha256'],'leaf_thumbprint':m['new_leaf']['thumbprint'],
                'validated':'host: pinned 15035 imports, scope, source-to-SIP, CAT+members, embedded SYS, previous bytes; no hardware or native PnP execution'}))
            staged.rename(dest)
            return dest/ARCHIVE,pin,'issued and verified'
    finally:
        os.close(fd)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    cmds = p.add_subparsers(dest='cmd',required=True)
    cmds.add_parser('baseline',help='Read-only audit of four-driver R2b; no signing')
    for verb in ('preflight','issue'):
        parser = cmds.add_parser(verb,help='Read-only until the explicit issue subcommand')
        parser.add_argument('--input',type=Path,required=True)
        parser.add_argument('--approval',type=Path,required=True)
        parser.add_argument('--approval-sha256',required=True,help='independently reviewed exact approval bytes')
        if verb == 'issue':
            parser.add_argument('--output',type=Path,required=True,help='new folder ending in release label; in project only the dedicated delta directory is allowed')
    v = cmds.add_parser('verify',help='Audit a published delta; never re-issue')
    v.add_argument('archive',type=Path); v.add_argument('--sha256',required=True); v.add_argument('--approval-sha256')
    v.add_argument('--input',type=Path,help='also compare unsigned inputs, source evidence and stock import checks')
    args = p.parse_args()
    if args.cmd == 'verify':
        m = verify(args.archive,args.sha256,args.approval_sha256)
        if args.input:
            with ZipFile(args.archive) as z:
                a = validate_approval(z.read('APPROVAL.json'),args.approval_sha256 or m['approval_sha256'])
            snapshots,resolved = read_inputs(args.input,a,load_baseline())
            require(resolved == m['resolved_imports'], 'Import providers differ')
            verify(args.archive,args.sha256,args.approval_sha256,snapshots)
        result = {'mode':'verified','release':m['release'],'sha256':args.sha256,'leaf':m['new_leaf'],'roles':[x['new']['role'] for x in m['packages']]}
    else:
        old = load_baseline()
        if args.cmd == 'baseline':
            result = {'baseline':R2B,'sha256':BASE_PIN,'certificate':old['certificate'], 'stock_wim':str(STOCK),'signing':False}
        else:
            raw = args.approval.read_bytes()
            a = validate_approval(raw,args.approval_sha256)
            inputs,resolved = read_inputs(args.input,a,old)
            result = {'mode':args.cmd,'approval_sha256':sha(raw),'release':a['release'],'roles':[x.folder for x in inputs],
                      'stock_kernel_imports':{r:{n:len(v['imports']) for n,v in d.items()} for r,d in resolved.items()},'signed':False}
            if args.cmd == 'issue':
                archive,pin,mode = issue_once(args.input,args.output,inputs,resolved,a,raw,old)
                result.update(mode=mode,archive=str(archive),sha256=pin,signed=True)
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()


