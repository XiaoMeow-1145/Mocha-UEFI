#!/usr/bin/python3
"""Fixed Mocha development package, two isolated 15035 PE cold boots. Not a deployment tool."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from zipfile import ZipFile
from zoneinfo import ZoneInfo

from cryptography import x509
import pefile
import run_native_trust_15035 as base
from build_local_dev_control_v2 import OUT, ZIP_NAME
from package_review import ARCHIVES, CAT, INF, PORT, SYS, V2_INF_SHA256
from return_preflight import check
from run_native_catalog_members_15035 import WHOLE_SHA
from test_return_preflight import WIM

HERE = Path(__file__).resolve().parent
SOURCE_BCD = base.MEDIA/'efi/microsoft/boot/bcd'
DEV_SHA = 'ad8f2c93d210ee973b49651f8c2d82e37cf24511591db08b556c6d315b235e1b'
CERT_SHA = '4553e379af3de043e046b76205ffaebdc93bed3b2a13e7683513ad402c168c00'
SYS_SHA = 'b1f9476581d3ec238de9c7a634c915e89dab5f9529b629e7fb639290e26ee919'
OBSERVER_SHA = 'afcd8336407c22fce5f33d517baf6d11d07afd1a0dadf02983c345632b85ac41'
CLIENT_SHA = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
TOOLS = {'sc.exe':'7f5de7e0f2bf99b6675a625c42e4fdff5c90118d58cf9a93ae281dc95d3091c4',
         'certutil.exe':'dc2cec63285cb7610283e4a5dfd1c361eadeeaaa9b5178629d879fdee9a09047',
         'comctl32.dll':'89db028821bc236fd788dd047c4c395e128bd69b22ea2a9329f3fbd026edf699',
         'RstrtMgr.dll':'6f5b906e3c0b65d3f585b0497bb3c13288a6ef017b3c2da83ab55cc6fa25dcdf'}
UTC = timezone.utc
need = base.checked


def mt(image, *args):
    return base.run('mcopy', '-i', str(image)+'@@1048576', *args).stdout


def pull(image, name):
    return mt(image, '::/'+name, '-')


def image_file(source, index, name):
    return base.run('wimlib-imagex', 'extract', source, index, '/Windows/System32/'+name, '--to-stdout').stdout


def flags_from_inf(raw):
    need(base.sha(raw) == V2_INF_SHA256, 'not the reviewed v2 service INF')
    text = raw.decode('utf-16' if raw.startswith(b'\xff\xfe') else 'utf-8-sig')
    text = re.sub(r'\\[ \t]*\r?\n[ \t]*', '', text)
    flags = {}
    for name in ('SdCmdFlags', 'SdAppCmdFlags'):
        m = re.findall(r'^HKR,Parameters,'+name+r',1,([^\r\n]+)', text, re.M)
        need(len(m) == 1, 'missing unique v2 '+name)
        cells = [c.strip() for c in m[0].strip().split(',')]
        need(len(cells) % 2 == 0 and all(re.fullmatch(r'[0-9a-fA-F]{2}', c) for c in cells), 'invalid command flags')
        flags[name] = ''.join(cells).lower()
    return flags


def snapshot_inputs(work):
    dev = OUT/ZIP_NAME
    need(base.hash_file(dev) == DEV_SHA and base.hash_file(ARCHIVES['v2']) == base.ZIP_SHA, 'wrong signed or source archive')
    need(base.hash_file(WIM) == CLIENT_SHA and base.hash_file(SOURCE_BCD) == base.BCD_SHA, 'wrong Microsoft source')
    state, _ = base.bcd_state(SOURCE_BCD)
    need(state['default_loader'] == base.SETUP and state['count_objects'] == 8 and state['present'] == {base.BOOTMGR+'/1600007e':'01'}, 'wrong original loader')
    pkg = work/'package'; pkg.mkdir()
    with ZipFile(dev) as z:
        raw = {n:z.read('driver/'+n) for n in (INF, CAT, SYS)}
        der = z.read('Mocha-SDMMC3-LOCAL-DEV.cer')
    for name, data in raw.items(): (pkg/name).write_bytes(data)
    proof = check(pkg, revision='v2')
    need([s['certificate_sha256'] for s in proof['primary_signers']] == [base.sha(der)] == [CERT_SHA] and
         base.sha(raw[SYS]) == SYS_SHA, 'not the pinned test signer or signed image')
    binary = pefile.PE(data=raw[SYS], fast_load=True)
    need(binary.FILE_HEADER.Machine == 0x1c4 and binary.OPTIONAL_HEADER.SizeOfImage == 32768, 'wrong ARMNT driver')
    cert = x509.load_der_x509_certificate(der)
    validity = (cert.not_valid_before.replace(tzinfo=UTC), cert.not_valid_after.replace(tzinfo=UTC))
    now = datetime.now(UTC); need(validity[0] <= now <= validity[1], 'development leaf is not valid at actual UTC; do not backdate')
    flags = flags_from_inf(raw[INF]); template = (HERE/'native_dev_load_guest.cmd').read_text()
    thumb = hashlib.sha1(der).hexdigest()  # certificate-store selector only; identity pinned above by SHA-256
    for key, value in {'THUMB':thumb, 'SYS_SHA':SYS_SHA, 'SYS_SPACED':' '.join(re.findall('..', SYS_SHA)),
                       'SD_FLAGS':flags['SdCmdFlags'], 'APP_FLAGS':flags['SdAppCmdFlags']}.items():
        need('@'+key+'@' in template, 'guest template missing '+key); template = template.replace('@'+key+'@',value)
    files = base.samples()  # original Microsoft controls and hash checks; replace unsigned board samples
    files.update({n.upper():data for n,data in raw.items()})
    files.update({'DEV.CER':der,'ALT.BCD':SOURCE_BCD.read_bytes()})
    for name, digest in TOOLS.items():
        data = image_file(WIM, '1', name)
        need(base.sha(data) == digest and pefile.PE(data=data, fast_load=True).FILE_HEADER.Machine == 0x1c4, 'different Client tool '+name)
        files[name] = data
    return template, files, validity, flags, proof


def build_inputs(work):
    return prepare_pair(work, *snapshot_inputs(work))


def prepare_pair(work, script, files, validity, flags, proof):
    whole, ob, stock, test = [work/n for n in ('whole','ob','stock','test')]
    for d in (whole,ob,stock,test): d.mkdir()
    files['WITNESS.EXE'] = base.build_exe(whole).read_bytes()
    observer = base.build_exe(ob, source=HERE/'native_dev_load_observer.c')
    need(base.sha(files['WITNESS.EXE']) == WHOLE_SHA and base.hash_file(observer) == OBSERVER_SHA, 'observer or witness changed')
    image, meta = base.prepare(stock, observer, files, guest_script=script)
    orig = image_file(base.MEDIA/'sources/boot.wim', '2', 'drivers/sdport.sys')
    need(base.sha(orig) == PORT and image_file(stock/'boot.wim','1','drivers/sdport.sys') == orig, 'port changed')
    base.run('mmd','-i',str(image)+'@@1048576','::/en-US')
    for exe in ('sc.exe','certutil.exe'):
        name = 'en-US/'+exe+'.mui'; dst = work/(exe+'.mui'); data = image_file(WIM, '1', name); dst.write_bytes(data)
        mt(image,dst,'::/'+name); need(pull(image, name) == data, 'MUI staging differs')
        meta['sample_sha256'][name] = base.sha(data)
    twin = test/'private.raw'; shutil.copyfile(image, twin)
    pristine = base.hash_file(image); need(base.hash_file(twin) == pristine, 'second disk not a pristine byte-for-byte clone')
    meta.update(development_archive_sha256=DEV_SHA, cert_der_sha256=CERT_SHA, active_setup=base.SETUP,
                sdport_sys_sha256=PORT, client_source_wim_sha256=CLIENT_SHA, signed_v2_service_flags=flags,
                signed_content_preflight=proof, guest_startup_sha256=base.sha(script.replace('\n','\r\n').encode('ascii')),
                identical_pristine_disk_sha256=pristine, driver_size_of_image=32768,
                cert_utc_validity=[t.isoformat() for t in validity])
    return (image,twin), meta, validity


def single_field(lines, key):
    values = [line[len(key)+1:] for line in lines if line.startswith(key+'=')]
    need(len(values) == 1, 'not one '+key); return values[0]


def collect_arm(report, name, image, meta, validity, timeout, initial_bcd=None):
    start = datetime.now(UTC); need(validity[0] <= start <= validity[1], 'not current certificate validity')
    rtc = start.astimezone(ZoneInfo('America/Los_Angeles')).strftime('%Y-%m-%dT%H:%M:%S')
    arm_report = report['arms'][name] = {'started_utc':start.isoformat()}
    g = base.guest(image.parent, image, rtc, timeout, None, initial_bcd=initial_bcd)
    end = datetime.now(UTC); arm_report.update(ended_utc=end.isoformat(), guest=g)
    bcd = g['bcd_comparison']; lines = g['probe_output']
    need(not bcd['changed_element_values'] and bcd['same_checked_policy_and_loader'], 'active BCD values changed during guest run')
    for fname, digest in meta['sample_sha256'].items():
        if fname != 'ALT.BCD': need(base.sha(pull(image,fname)) == digest, 'guest sample changed: '+fname)
    need(base.sha(pull(image,'PROBE.EXE')) == OBSERVER_SHA, 'guest observer changed')
    arm_report['immutable_samples_unchanged'] = True
    need(g['probe_exit'] == 0, 'guest stopped before complete load observation: stage '+str(g['probe_exit']))
    times = [line.split('guest_utc=')[1] for line in lines if line.startswith('probe=1 machine=ARMNT guest_utc=')]
    need(len(times) == 1 and times[0].endswith('Z'), 'missing unique same-guest UTC')
    clock = datetime.fromisoformat(times[0].replace('Z','+00:00'))
    need(validity[0] <= clock <= validity[1] and start-timedelta(minutes=2) <= clock <= end+timedelta(minutes=2), 'incorrect live guest clock')
    need(lines.count('BEGIN_WITNESS') == lines.count('END_WITNESS') == 1,'ambiguous file witness')
    witness = base.verify_observations({**g, 'probe_output':lines[lines.index('BEGIN_WITNESS')+1:lines.index('END_WITNESS')]})
    need(witness['complete'], 'incomplete whole-file witness')
    ci = witness['ci_options']
    need(ci in ('0x00000301','0x00000303') and (name!='stock' or ci=='0x00000301'), 'unexpected CI policy')
    arm_report.update(guest_utc=times[0], whole_file_witness=witness)
    return lines, ci


def arm(report, name, image, meta, validity, timeout, initial_bcd=None):
    from dev_load_observations import observe
    lines, ci = collect_arm(report, name, image, meta, validity, timeout, initial_bcd)
    obs = observe(lines, sys_sha256=SYS_SHA, size_of_image=meta['driver_size_of_image'])
    need(single_field(lines,'SERVICE_PARAMS_RC') == '0', 'missing v2 service parameters')
    for key, value in meta['signed_v2_service_flags'].items():
        need(sum(bool(re.fullmatch(r'\s*'+key+r'\s+REG_BINARY\s+'+value+r'\s*', line, re.I)) for line in lines) == 1,
             'guest service value disagrees: '+key)
    need(ci == obs['ci_options'], 'independent CI witness disagrees')
    report['arms'][name]['observation'] = obs
    return lines, obs


def measure(work, report, timeout, *, prepare=build_inputs, run_arm=arm):
    images, inputs, valid = prepare(work); report['inputs'] = inputs
    stock, test = images
    lines, first = run_arm(report,'stock',stock,inputs,valid,timeout)
    rc = int(single_field(lines,'BCD_REQUEST_RC')); report['documented_request_rc'] = rc
    alt = work/'requested.bcd'; alt.write_bytes(pull(stock,'ALT.BCD'))
    report['requested_bcd_diff'] = base.compare_bcd(SOURCE_BCD,alt)
    if rc != 0:
        need(not report['requested_bcd_diff']['changed_element_values'], 'BCD changed despite refusal')
        report['status'] = 'documented_test_option_refused'; return
    base.check_private_test_bcd(SOURCE_BCD,alt)
    # Second FAT is the unbooted clone; ONLY the active BCD file is replaced with the genuine tool output.
    need(base.hash_file(test) == inputs['identical_pristine_disk_sha256'] and base.sha(pull(test,'EFI/Microsoft/Boot/BCD')) == base.BCD_SHA, 'test disk changed before use')
    mt(test,'-o',alt,'::/EFI/Microsoft/Boot/BCD')
    need(pull(test,'EFI/Microsoft/Boot/BCD') == alt.read_bytes(), 'test BCD transfer differs')
    _, second = run_arm(report,'test_request',test,inputs,valid,timeout,initial_bcd=alt)
    enabled = second['ci_options'] == '0x00000303'; report['test_policy_effective'] = enabled
    report['status'] = ('test_option_not_effective' if not enabled else
                        'complete_paired_observation' if 'inconclusive' not in (first['verdict'],second['verdict']) else 'conflicting_observations')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True,help='new evidence JSON; never overwrites a prior measurement')
    p.add_argument('--timeout',type=int,default=450); args = p.parse_args()
    if not 0 < args.timeout <= 900 or args.output.exists() or not args.output.parent.is_dir(): p.error('need new output and timeout 1..900')
    report = {'scope':'Two cold boots, original ARM32 Setup PE 15035, current clock, isolated scratch disk, local test leaf in RAM stores of both arms. SCM demand-start image-residency experiment only.',
              'production_policy_changed':False,'original_media_touched':False,'host_trust_changed':False,'pnp_binding_tested':False,'physical_ntfs_tested':False,'deployment_authorized':False,'arms':{}}
    try:
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='mocha-load-') as tmp: measure(Path(tmp),report,args.timeout)
    except Exception as exc:
        report.update(status='incomplete_observation', error_class=type(exc).__name__, reason=str(exc))
    with args.output.open('x') as f: json.dump(report,f,indent=2); f.write('\n')
    print(json.dumps({'report':str(args.output),'status':report['status'],'reason':report.get('reason'),
                      'request':report.get('documented_request_rc'),'arms':{n:a.get('observation') for n,a in report['arms'].items()}}, indent=2),flush=True)
    return 2 if report['status'] in ('incomplete_observation','conflicting_observations') else 0


if __name__ == '__main__': sys.exit(main())
