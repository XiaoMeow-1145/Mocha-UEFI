#!/usr/bin/python3
"""Measure the published touch package with native WinTrust in a temporary ARM32 15035 PE."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
from zipfile import ZipFile

from issue import CERT, DEST, INF, SYS, CAT, ZIP

HERE = Path(__file__).resolve().parent
SD = HERE.parents[1] / 'windows-desktop/sdmmc3-driver'
sys.path.insert(0, str(SD))
import run_native_trust_15035 as base
import run_native_catalog_members_15035 as members
import run_native_dev_load_15035 as dev
from stage_arm_signtool import executable as official_signtool

RELEASE_SHA = '8893f714808beb7a2c2c66e6adfb872e542202e8b6c49b8399e3eaa19a772daf'
CHECKS = ((INF, True), (SYS, True), ('DISK.SYS', False))
SIGNTOOL_CHECKS = {
    'embedded_sys': [SYS], 'whole_cat': [CAT],
    'cat_inf': ['/hash', 'SHA256', '/c', CAT, INF], 'cat_sys': ['/hash', 'SHA256', '/c', CAT, SYS],
    'unrelated_sys': ['/hash', 'SHA256', '/c', CAT, 'DISK.SYS'],
}


def startup(thumb):
    start = base.GUEST.split('PROBE.EXE ', 1)[0]
    whole = 'WHOLE.EXE DISK.SYS SDORIG.CAT '+CAT.upper()+' '+SYS.upper()
    steps = [
        'set "FAIL=0"',
        'echo BEFORE_TRUST>NATIVE.TXT',
        whole+' >>NATIVE.TXT 2>&1',
        'if errorlevel 1 set "FAIL=1"',
        'echo END_BEFORE_TRUST>>NATIVE.TXT',
    ]
    for label, args in [('cer_hash','-hashfile DEV.CER SHA256'),('root_add','-f -addstore Root DEV.CER'),
                        ('publisher_add','-f -addstore TrustedPublisher DEV.CER'),('root_lookup','-store Root '+thumb),
                        ('publisher_lookup','-store TrustedPublisher '+thumb)]:
        steps += ['certutil.exe '+args+' >>NATIVE.TXT 2>&1', 'set "RC=%ERRORLEVEL%"',
                  'echo '+label+'_rc=%RC%>>NATIVE.TXT', 'if not "%RC%"=="0" set "FAIL=1"']
    for label, arguments in SIGNTOOL_CHECKS.items():
        steps += ['>>NATIVE.TXT echo signtool_begin='+label,
                  'SIGNTOOL.EXE verify /pa /v '+' '.join(arguments)+' >>NATIVE.TXT 2>&1',
                  'set "RC=%ERRORLEVEL%"','>>NATIVE.TXT echo signtool_rc_'+label+'=%RC%']
    steps += ['echo AFTER_TRUST>>NATIVE.TXT',whole+' >>NATIVE.TXT 2>&1','if errorlevel 1 set "FAIL=1"',
              'echo END_AFTER_TRUST>>NATIVE.TXT']
    for name, _ in CHECKS:
        steps += ['echo pair='+name.upper()+'>>NATIVE.TXT',
                  'PROBE.EXE '+CAT.upper()+' '+name.upper()+' >>NATIVE.TXT 2>&1',
                  'set "RC=%ERRORLEVEL%"','echo pair_exit=%RC%>>NATIVE.TXT','if not "%RC%"=="0" set "FAIL=1"']
    steps += ['>PROBERC.TXT echo %FAIL%', 'echo PROBE-FINISHED>DONE.TXT', ':off', 'wpeutil shutdown']
    # cmd parses a trailing digit in 0> / 1> as a file descriptor. Put redirection first.
    for i, line in enumerate(steps):
        if line.startswith('echo ') and line.endswith('>>NATIVE.TXT'):
            steps[i] = '>>NATIVE.TXT '+line.removesuffix('>>NATIVE.TXT')
    return start+'\n'.join(steps)+'\n'


def collect(work, path, archive_sha256):
    base.checked(base.hash_file(path) == archive_sha256, 'different published ZIP')
    with ZipFile(path) as z:
        files = {name.upper():z.read('driver/'+name) for name in (SYS, INF, CAT)}
        files['DEV.CER'] = z.read(CERT)
        receipt = json.loads(z.read('HOST-CHECK.json'))
    base.checked(base.sha(files['DEV.CER']) == receipt['certificate_der_sha256'], 'different certificate bytes')
    for name, digest in receipt['signed_package_sha256'].items():
        base.checked(base.sha(files[name.upper()]) == digest, 'different driver sample '+name)
    files['SDORIG.CAT'] = base.extract(base.ORIG_CAT)
    files['DISK.SYS'] = base.extract('System32/drivers/disk.sys')
    base.checked(base.sha(files['SDORIG.CAT']) == base.ORIG_HASH and
                 base.sha(files['DISK.SYS']) == members.DISK_RAW, 'different original Microsoft controls')
    for name, digest in dev.TOOLS.items():
        raw = dev.image_file(dev.WIM,'1',name)
        base.checked(base.sha(raw) == digest, 'different Windows client tool '+name)
        files[name] = raw
    whole_dir = work/'whole'; whole_dir.mkdir()
    member_dir = work/'members'; member_dir.mkdir()
    whole = base.build_exe(whole_dir)
    pair = base.build_exe(member_dir,source=SD/'native_catalog_member_probe.c')
    base.checked(base.hash_file(whole) == members.WHOLE_SHA and base.hash_file(pair) == members.MEMBER_EXE_SHA,
                 'native witness executable changed')
    files['WHOLE.EXE'] = whole.read_bytes()
    files['SIGNTOOL.EXE'] = official_signtool()
    image, inputs = base.prepare(work,pair,files,guest_script=startup(receipt['certificate_sha1_thumbprint']))
    inputs['archive_sha256'] = archive_sha256
    base.run('mmd','-i',str(image)+'@@1048576','::/en-US')
    mui_name = 'en-US/certutil.exe.mui'
    mui = work/'certutil.mui'; mui.write_bytes(dev.image_file(dev.WIM,'1',mui_name))
    dev.mt(image,mui,'::/'+mui_name)
    inputs['sample_sha256'][mui_name] = base.hash_file(mui)
    return image, inputs, receipt, {**{n.upper():h for n,h in receipt['member_sha256'].items()},'DISK.SYS':members.DISK_MEMBER}


def assess(g, receipt, digests):
    lines = g['probe_output']
    decisions = {}
    for tag in ('BEFORE_TRUST','AFTER_TRUST'):
        window = lines[lines.index(tag)+1:lines.index('END_'+tag)]
        parsed = base.verify_observations({**g,'probe_output':window})
        base.checked(parsed['complete'] and parsed['ci_options'] == '0x00000301','incomplete whole-file observation or unexpected CI policy')
        decisions[tag.lower()] = parsed['by_file_role']
    cert_log = lines[lines.index('END_BEFORE_TRUST')+1:lines.index('AFTER_TRUST')]
    for name in ('cer_hash','root_add','publisher_add','root_lookup','publisher_lookup'):
        base.checked(name+'_rc=0' in cert_log,'certutil did not complete '+name)
    def normalized(line): return ''.join(line.split()).lower()
    base.checked(receipt['certificate_der_sha256'] in [normalized(line) for line in cert_log],'native certutil SHA256 differs')
    base.checked(sum(receipt['certificate_sha1_thumbprint'] in normalized(line) for line in cert_log) >= 2,'missing certutil thumbprint in both stores')
    signed_results = {}
    for label in SIGNTOOL_CHECKS:
        key = 'signtool_rc_'+label+'='
        codes = [int(line[len(key):]) for line in cert_log if line.startswith(key)]
        base.checked(len(codes) == 1, 'missing Microsoft SignTool exit for '+label)
        signed_results[label] = codes[0]
        first = cert_log.index('signtool_begin='+label)+1
        last = cert_log.index(key+str(codes[0]))
        output = [line.strip().lower() for line in cert_log[first:last]]
        if label != 'unrelated_sys' and codes[0] == 0:
            base.checked('sha1 hash: '+receipt['certificate_sha1_thumbprint'] in output, 'unexpected SignTool signer '+label)
        if label in ('cat_inf', 'cat_sys') and codes[0] == 0:
            name = (INF if label == 'cat_inf' else SYS).upper()
            base.checked('hash of file (sha256): '+digests[name] in output, 'different SignTool SHA256 member '+name)
    decisions['microsoft_signtool_verify_pa_exit'] = signed_results
    start = lines.index('END_AFTER_TRUST')+1
    positions = [i for i in range(start,len(lines)) if lines[i].startswith('pair=')]
    base.checked(len(positions)==len(CHECKS),'missing member groups')
    drive = next(line.split('="',1)[1][:2] for line in lines if line.startswith('  path="') and line.upper().endswith('DISK.SYS"'))
    pairs = {}
    for index,(n,listed) in enumerate(CHECKS):
        name = n.upper(); a = positions[index]
        b = positions[index+1] if index+1 < len(positions) else len(lines)
        base.checked(lines[a]=='pair='+name,'different member path supplied')
        pairs[name] = members.parse_pair(lines[a+1:b],CAT.upper(),name,digests[name],drive,listed)
    decisions['catalog_members'] = pairs
    generic = 'GENERIC_VERIFY_V2'
    positive = all(decisions['after_trust'][k][generic] == members.ZERO for k in ('v2_cat:whole_catalog','v2_sys:file'))
    pre = all(decisions['before_trust'][k][generic] != members.ZERO for k in ('v2_cat:whole_catalog','v2_sys:file'))
    official_ok = all(code == (1 if label == 'unrelated_sys' else 0) for label,code in signed_results.items())
    return decisions, (official_ok and positive and pre and all((pairs[n.upper()][generic] == members.ZERO) == listed for n,listed in CHECKS))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,default=DEST/ZIP,help='signed local-development ZIP to test')
    parser.add_argument('--sha256',default=RELEASE_SHA,help='trusted SHA-256 for that ZIP')
    parser.add_argument('--output',type=Path,required=True,help='new JSON evidence file')
    args = parser.parse_args()
    if args.output.exists() or not args.output.parent.is_dir(): parser.error('require a new evidence file')
    report = {'scope':'Stock 15035 Setup PE, normal CI, local-machine test leaf added only in the guest RAM session, native user-mode WinTrust. Only a new, private test disk is attached.'}
    try:
        with tempfile.TemporaryDirectory(prefix='mocha-touch-trust-') as tmp:
            work = Path(tmp)
            image, inputs, receipt, digests = collect(work,args.archive,args.sha256.lower())
            report['inputs'] = inputs
            g = base.guest(work,image,base.CLOCK,600,None)
            report['guest'] = g
            base.checked(g['probe_exit']==0,'guest tool returned nonzero')
            for name,digest in inputs['sample_sha256'].items():
                base.checked(base.sha(dev.pull(image,name)) == digest,'changed guest sample '+name)
            report['decisions'], ok = assess(g,receipt,digests)
            report['completed_utc'] = datetime.now(timezone.utc).isoformat()
            report['status'] = 'verified' if ok else 'native_decisions_differ'
    except Exception as exc:
        report['status'] = 'incomplete'
        report['reason'] = type(exc).__name__+': '+str(exc)
    with args.output.open('x') as f:
        json.dump(report,f,indent=2); f.write('\n')
    print(json.dumps({k:report[k] for k in ('status','reason','decisions') if k in report},indent=2))
    return 0 if report['status'] == 'verified' else 1

if __name__ == '__main__':
    sys.exit(main())
