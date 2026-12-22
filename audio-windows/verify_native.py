#!/usr/bin/python3
"""Check an integrated signed package in original ARM32 15035 PE and an applied Enterprise image."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import shutil
import sys
import tempfile
from zipfile import ZipFile
from zoneinfo import ZoneInfo

from build import ROOT, OUT, STEM, digest
from verify_target import CLIENT, CLIENT_HASH
sys.path[:0] = [str(ROOT/'windows-desktop/sdmmc3-driver'), str(ROOT/'touch/package')]
import run_native_trust_15035 as pe
import run_native_dev_load_15035 as dev
from stage_arm_signtool import executable
from return_preflight import member_specs, verify_catalog

FAT = 384 << 20
NTFS = 8 << 30
INF, SYS, CAT = (STEM + suffix for suffix in ('.inf', '.sys', '.cat'))

def prepare_client(work):
    volume = work/'enterprise.raw'
    if pe.hash_file(CLIENT) != CLIENT_HASH:
        raise ValueError('Original install.wim identity changed')
    with volume.open('xb') as fd:
        fd.truncate(NTFS)
    pe.run('mkntfs', '-Q', '-F', '-q', '-s', 512, '-c', 4096, '-H', 255, '-S', 63,
           '-p', FAT//512, '-L', 'AUDCLIENT', volume)
    pe.run('wimlib-imagex', 'apply', CLIENT, '1', volume, '--check', '--strict-acls')
    pe.run('ntfsls', '-p', '/Windows/System32/config', volume)
    (work/'client.ready').write_text(CLIENT_HASH+'\n')


def startup():
    lines = [pe.GUEST.split('PROBE.EXE ', 1)[0].rstrip(), 'set "FAIL=0"', 'PROBE.EXE >NATIVE.TXT 2>&1']

    def result(label):
        lines.extend(['set "RC=%ERRORLEVEL%"', '>>NATIVE.TXT echo '+label+'=%RC%',
                      'if not "%RC%"=="0" set "FAIL=1"'])

    result('filter_rc')
    for label, command in (
        ('root_rc', 'certutil -f -addstore Root DEV.CER'),
        ('publisher_rc', 'certutil -f -addstore TrustedPublisher DEV.CER'),
        ('embedded_rc', 'SIGNTOOL.EXE verify /v /pa '+SYS),
        ('catalog_rc', 'SIGNTOOL.EXE verify /v /pa '+CAT),
        ('inf_member_rc', 'SIGNTOOL.EXE verify /v /pa /hash SHA256 /c '+CAT+' '+INF),
        ('sys_member_rc', 'SIGNTOOL.EXE verify /v /pa /hash SHA256 /c '+CAT+' '+SYS),
        ('pnputil_rc', rf'pnputil.exe /add-driver "%D%\{INF}"')):
        lines.append(command+' >>NATIVE.TXT 2>&1')
        result(label)
    lines += [r'if exist "%SystemRoot%\INF\setupapi.dev.log" copy /b /y "%SystemRoot%\INF\setupapi.dev.log" "%D%\PESETUP.LOG" >nul',
              r'for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%d:\Windows\System32\config\SOFTWARE set "OS=%%d:"',
              'if not defined OS goto missing', '>>NATIVE.TXT echo EnterpriseVolume=%OS%',
              r'md "%OS%\AudioScratch"', r'set "ARGS=/Image:%OS%\ /ScratchDir:%OS%\AudioScratch /English"',
              rf'dism %ARGS% /Add-Driver /Driver:"%D%\{INF}" /LogPath:"%D%\DISMADD.LOG" >>NATIVE.TXT 2>&1']
    result('dism_add_rc')
    lines += [r'dism %ARGS% /Get-Drivers /Format:Table /LogPath:"%D%\DISMGET.LOG" >>NATIVE.TXT 2>&1']
    result('dism_list_rc')
    lines += [rf'for /d %%p in ("%OS%\Windows\System32\DriverStore\FileRepository\mochaaud.inf_*") do if exist "%%~fp\{INF}" call :capture "%%~fp"',
              'goto done', ':missing', '>>NATIVE.TXT echo offline_volume_missing', 'set "FAIL=1"', 'goto done',
              ':capture', '>>NATIVE.TXT echo STORE=%~1']
    for name in (INF, SYS, CAT):
        lines.append('copy /b /y "%~1\\'+name+'" "%D%\\STORED.'+name.split('.')[-1]+'" >>NATIVE.TXT 2>&1')
        result('stored_'+name.split('.')[-1]+'_rc')
    lines += ['exit /b 0', ':done', '>PROBERC.TXT echo %FAIL%', 'echo PROBE-FINISHED>DONE.TXT', ':off', 'wpeutil shutdown']
    return '\n'.join(lines)+'\n'


def prepare_boot(work):
    bootdir = work/'pe'
    bootdir.mkdir()
    files = {'SIGNTOOL.EXE': executable()}
    for name in ('certutil.exe','comctl32.dll','RstrtMgr.dll','pnputil.exe'):
        raw = dev.image_file(CLIENT,'1',name)
        if name in dev.TOOLS and pe.sha(raw) != dev.TOOLS[name]:
            raise ValueError('Unexpected Enterprise helper '+name)
        files[name] = raw
    fat, inputs = pe.prepare(bootdir, OUT/'FILTERS.EXE', files, guest_script=startup())
    inputs.pop('archive_sha256', None)
    pe.run('mmd', '-i', str(fat)+'@@1048576', '::/en-US')
    for name in ('certutil.exe.mui','pnputil.exe.mui'):
        data = dev.image_file(CLIENT,'1','en-US/'+name)
        path = work/name
        path.write_bytes(data)
        dev.mt(fat, path, '::/en-US/'+name)
        inputs['sample_sha256']['en-US/'+name] = pe.sha(data)
    inputs['script_sha256'] = pe.sha(startup().encode('ascii'))
    (work/'pe-ready.json').write_text(json.dumps(inputs,indent=2)+'\n')


def get_package(source):
    if source.is_dir():
        entries = {p.name.casefold(): p.read_bytes() for p in source.iterdir() if p.is_file()}
        certs = [n for n in entries if n.endswith('.cer')]
        if len(certs) != 1:
            raise ValueError('Expected one public signing certificate in the flat package')
        files = {n:entries[n.casefold()] for n in (INF,SYS,CAT)}
        files['DEV.CER'] = entries[certs[0]]
        origin = {'folder':str(source)}
    else:
        with ZipFile(source) as archive:
            names = archive.namelist()
            found = {}
            for name in (INF,SYS,CAT,'DEV.CER'):
                matches = [p for p in names if (p.lower().endswith('.cer') if name=='DEV.CER' else Path(p).name.casefold()==name.casefold())]
                if len(matches) != 1:
                    raise ValueError('Expected one '+name+' in '+str(source))
                found[name] = matches[0]
            files = {name:archive.read(member) for name,member in found.items()}
            origin = {'archive':str(source),'archive_sha256':digest(source),'members':found}
    flat = OUT/'unsigned'
    if files[INF] != (flat/INF).read_bytes():
        raise ValueError('The package INF differs from the integrated build')
    original = digest(flat/SYS)
    build = json.loads((OUT/'build.json').read_text())
    target = json.loads((OUT/'target-15035.json').read_text())
    if original != target['driver']['sha256'] or original != build['sys_sha256']:
        raise ValueError('The integrated build and original target import report must match')
    if digest(OUT/'FILTERS.EXE') != build['filter_probe']['sha256']:
        raise ValueError('The filter probe differs from the integrated build')
    specs = member_specs({INF:files[INF],SYS:files[SYS]})
    if specs[SYS] != member_specs({SYS:(flat/SYS).read_bytes()})[SYS]:
        raise ValueError('Signed SYS disk contents differ from the verified unsigned PE image')
    signed = verify_catalog(files[CAT], specs)
    if [s['certificate_sha256'] for s in signed['primary_signers']] != [pe.sha(files['DEV.CER'])]:
        raise ValueError('Certificate does not match the catalog signer')
    origin.update(unsigned_sys_sha256=original, signed_catalog=signed)
    return files, origin


def assemble_enterprise(source, fat, image):
    if source.stat().st_size != NTFS or fat.stat().st_size != FAT:
        raise ValueError('Unexpected temporary partition sizes')
    pe.run('cp','--sparse=always','--reflink=auto',source,image)
    pe.run('fallocate','--insert-range','-o',0,'-l',FAT,image)
    with image.open('r+b') as target, fat.open('rb') as part:
        shutil.copyfileobj(part,target,4 << 20)
    pe.run('sfdisk','--append','--quiet','--no-reread','--no-tell-kernel',image,
           input=f'start={FAT//512},size={NTFS//512},type=7\n'.encode())
    book = json.loads(pe.run('sfdisk','--json',image).stdout)['partitiontable']
    if [(p['start'],p['type']) for p in book['partitions']] != [(2048,'c'),(FAT//512,'7')]:
        raise ValueError('Unexpected private partition layout')
    return book


def boot_enterprise(bootdir, image, timeout=1200):
    rtc = datetime.now(ZoneInfo('America/Los_Angeles')).strftime('%Y-%m-%dT%H:%M:%S')
    guest = pe.guest(bootdir,image,rtc,timeout,None)
    guest['block_devices'] = ['one private USB disk, PE FAT32 and original Enterprise clone NTFS']
    return guest


def collect(work, package):
    if (work/'client.ready').read_text().strip() != CLIENT_HASH:
        raise ValueError('Private Enterprise partition was not prepared from the original install.wim')
    inputs = json.loads((work/'pe-ready.json').read_text())
    if inputs['script_sha256'] != pe.sha(startup().encode('ascii')) or inputs['probe_sha256'] != digest(OUT/'FILTERS.EXE'):
        raise ValueError('Prepare a new PE from the current guest script and exact filter probe')
    files, origin = get_package(package)
    bootdir = Path(tempfile.mkdtemp(dir=work,prefix='guest-'))
    fat = bootdir/'boot.raw'
    shutil.copyfile(work/'pe/private.raw',fat)
    for name,data in files.items():
        path = bootdir/name
        path.write_bytes(data)
        dev.mt(fat,path,'::/'+name)
        if dev.pull(fat,name) != data:
            raise ValueError('FAT copy differs for '+name)
        inputs['sample_sha256'][name] = pe.sha(data)
    image = bootdir/'enterprise.raw'
    try:
        book = assemble_enterprise(work/'enterprise.raw',fat,image)
        guest = boot_enterprise(bootdir,image)
        lines = guest['probe_output']
        checks = {s.split('=')[0]:int(s.split('=')[1]) for s in lines if '=' in s and s.split('=')[0].endswith('_rc')}
        tests = [s for s in lines if s.startswith(('PASS ', 'FAIL '))]
        store = [s for s in lines if s.startswith('STORE=') and 'mochaaud.inf_' in s.lower()]
        stored, logs = {}, {}
        for name in (INF,SYS,CAT):
            data = pe.run('mcopy','-i',str(image)+'@@1048576','::/STORED.'+name.split('.')[-1],'-',check=False)
            if data.returncode == 0:
                stored[name] = pe.sha(data.stdout)
        for name in ('DISMADD.LOG','DISMGET.LOG','PESETUP.LOG'):
            data = pe.run('mcopy','-i',str(image)+'@@1048576','::/'+name,'-',check=False)
            if data.returncode == 0:
                (OUT/name).write_bytes(data.stdout)
                logs[name] = pe.sha(data.stdout)
        identical = stored == {n:pe.sha(files[n]) for n in (INF,SYS,CAT)}
        ok = (guest['probe_exit']==0 and len(tests)==15 and all(s.startswith('PASS ') for s in tests)
              and bool(store) and identical and guest['bcd_comparison']['same_checked_policy_and_loader'])
        return dict(status='verified' if ok else 'native_decisions_differ', client_wim_sha256=CLIENT_HASH,
                    partition_table=book, package=origin, inputs=inputs, guest=guest, checks=checks, filter_tests=tests,
                    offline_driver_store=store, offline_payload_sha256=stored, offline_payload_exact=identical,
                    servicing_logs_sha256=logs)
    finally:
        # Only these two disposable copies were created in this function. Retain the original prepared inputs for retries.
        image.unlink(missing_ok=True)
        fat.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, help='private temporary directory')
    parser.add_argument('--package', type=Path, help='shared release ZIP or flat package; defaults to the verified exported package')
    parser.add_argument('--phase', choices=('all','prepare','prepare-pe','verify'), default='all')
    args = parser.parse_args()
    if args.phase != 'all' and not args.work:
        parser.error('split phases require --work')
    with tempfile.TemporaryDirectory(prefix='mocha-audio-native-') as temporary:
        work = args.work.resolve() if args.work else Path(temporary)
        if args.phase in ('all','prepare'):
            prepare_client(work)
        if args.phase in ('all','prepare-pe'):
            prepare_boot(work)
        if args.phase in ('all','verify'):
            package = args.package or (OUT/json.loads((OUT/'package.json').read_text())['package'])
            report = collect(work,package.resolve())
            (OUT/'native-15035.json').write_text(json.dumps(report,indent=2)+'\n')
            print(report['status'], report['checks'], report['offline_driver_store'])
            return 0 if report['status']=='verified' else 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
