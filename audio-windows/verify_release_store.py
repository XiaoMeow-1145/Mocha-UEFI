#!/usr/bin/python3 -B
"""Service the four-package Board release into a fresh clone of the retained 15035 Enterprise partition."""
import argparse
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from zipfile import ZipFile

from verify_native import CLIENT, CLIENT_HASH, OUT, ROOT, assemble_enterprise, boot_enterprise, dev, get_package, pe

EXPECTED = ('mochawifi.inf', 'mochaaud.inf', 'mochasdio.inf', 'mochawlan.inf')


def guest_script(packages, previous_package=None):
    lines = [pe.GUEST.split('PROBE.EXE ',1)[0].rstrip(), 'set "FAIL=0"', 'type nul >NATIVE.TXT']

    def check(label, command, log='NATIVE.TXT'):
        lines.extend([command+' >>'+log+' 2>&1', 'set "RC=%ERRORLEVEL%"',
                      '>>NATIVE.TXT echo '+label+'=%RC%', 'if not "%RC%"=="0" set "FAIL=1"'])

    def capture(index, p):
        inf, = p['install_infs']
        cat, = p['catalogs']
        src = rf'%D%\REL\{index:02}'
        lines.extend(['set "STORE="', rf'for /d %%p in ("%OS%\Windows\System32\DriverStore\FileRepository\{inf}_*") do (',
                      rf'  FC.EXE /b "%%~fp\{cat}" "{src}\{cat}" >nul 2>&1',
                      '  if not errorlevel 1 set "STORE=%%~fp"', ')',
                      f'>>NATIVE.TXT echo STORE{index}=%STORE%', 'if not defined STORE set "FAIL=1"'])
        for j,name in enumerate(p['final_sha256']):
            check(f'COPY{index}_{j}',rf'copy /b /y "%STORE%\{name}" "%D%\R{index}F{j}.BIN"')

    check('FILTERS', 'PROBE.EXE')
    check('ROOT', 'certutil.exe -f -addstore Root DEV.CER')
    check('PUBLISHER', 'certutil.exe -f -addstore TrustedPublisher DEV.CER')
    lines.extend([r'for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%d:\Windows\System32\config\SOFTWARE set "OS=%%d:"',
                  'if not defined OS goto missing', '>>NATIVE.TXT echo EnterpriseVolume=%OS%',
                  r'md "%OS%\AVScratch"', r'set "ARGS=/Image:%OS%\ /ScratchDir:%OS%\AVScratch /English"'])
    check('EDITION', 'dism.exe %ARGS% /Get-CurrentEdition')
    if previous_package:
        previous_inf, = previous_package['install_infs']
        check('OLDROOT', 'certutil.exe -f -addstore Root OLDF1.CER')
        check('OLDPUBLISHER', 'certutil.exe -f -addstore TrustedPublisher OLDF1.CER')
        check('OLDADD', rf'dism.exe %ARGS% /Add-Driver /Driver:"%D%\REL\00\{previous_inf}" /LogPath:"%D%\OLDADD.LOG"')
        capture(0, previous_package)
        check('OLDLIST', 'dism.exe %ARGS% /Get-Drivers /Format:Table', 'OLDLIST.TXT')
        lines.append(r'md "%D%\OLDINF"')
        check('OLDOEM', r'copy /b /y "%OS%\Windows\INF\oem*.inf" "%D%\OLDINF"')
    for index,p in enumerate(packages,1):
        inf, = p['install_infs']
        src = rf'%D%\REL\{index:02}'
        cat, = p['catalogs']
        sys_name, = [n for n in p['final_sha256'] if n.lower().endswith('.sys')]
        check('CAT'+str(index), rf'SIGNTOOL.EXE verify /pa "{src}\{cat}"')
        check('SYS'+str(index), rf'SIGNTOOL.EXE verify /pa "{src}\{sys_name}"')
        for label,name in [('CATINF',inf),('CATSYS',sys_name)]:
            check(label+str(index), rf'SIGNTOOL.EXE verify /pa /hash SHA256 /c "{src}\{cat}" "{src}\{name}"')
        check('ADD'+str(index), rf'dism.exe %ARGS% /Add-Driver /Driver:"{src}\{inf}" /LogPath:"%D%\ADD{index}.LOG"')
        capture(index, p)
    check('LIST', r'dism.exe %ARGS% /Get-Drivers /Format:Table /LogPath:"%D%\LIST.LOG"')
    lines.append(r'md "%D%\PUBINF"')
    check('OEMINF', r'copy /b /y "%OS%\Windows\INF\oem*.inf" "%D%\PUBINF"')
    lines.extend(['goto done', ':missing', '>>NATIVE.TXT echo missing Enterprise volume', 'set "FAIL=1"',
                  ':done', '>PROBERC.TXT echo %FAIL%', 'echo PROBE-FINISHED>DONE.TXT', ':off', 'wpeutil shutdown'])
    return ('\r\n'.join(s.replace('\n','\r\n') for s in lines)+'\r\n').encode('ascii')


def previous_f1(archive, expected, final):
    auditor = ROOT/'windows-desktop/avwifi-package/package.py'
    pe.run(sys.executable,'-B',auditor,'verify',archive,'--sha256',expected)
    raw = archive.read_bytes()
    pe.checked(pe.sha(raw)==expected,'Previous release changed after audit')
    with ZipFile(BytesIO(raw)) as z:
        manifest = json.loads(z.read('RELEASE.json'))
        prev = manifest['packages'][-1]
        inf, = prev['install_infs']
        final_inf, = final['install_infs']
        pe.checked(inf.casefold()==final_inf.casefold()==EXPECTED[-1], 'Previous package is not the F1 miniport')
        old = prev['inf_details'][inf]['driver_ver']
        new = final['inf_details'][final_inf]['driver_ver']
        def rank(driver_ver):
            date, version = driver_ver.split(',')
            return datetime.strptime(date.strip(),'%m/%d/%Y').date(),tuple(map(int,version.strip().split('.')))
        pe.checked(rank(new)>rank(old),'The revised F1 DriverVer must exceed its predecessor')
        data = {n:z.read(prev['path']+'/'+n) for n in prev['final_sha256']}
        der = z.read(manifest['certificate']['file'])
    return prev, data, der, dict(archive_sha256=expected,driver_ver=old,inf_sha256=pe.sha(data[inf]),
                                certificate_sha256=pe.sha(der),final_sha256=prev['final_sha256'])


def store_receipt(image, index, package, store, listing, oem_folder):
    inf, = package['install_infs']
    release = package['final_sha256']
    driver_ver = package['inf_details'][inf]['driver_ver']
    date, version = (part.strip() for part in driver_ver.split(','))
    date = datetime.strptime(date,'%m/%d/%Y').date()
    def copy_digest(path):
        result = pe.run('mcopy','-i',str(image)+'@@1048576','::/'+path,'-',check=False)
        return pe.sha(result.stdout) if result.returncode==0 else None
    hashes = {name:copy_digest(f'R{index}F{j}.BIN') for j,name in enumerate(release)}
    matching = []
    for line in listing:
        fields = [part.strip() for part in line.split('|')]
        if len(fields)!=7 or fields[1].casefold()!=inf.casefold() or not re.fullmatch(r'oem\d+\.inf',fields[0],re.I):
            continue
        name, native_date, native_version = fields[0], fields[5], fields[6]
        if datetime.strptime(native_date,'%m/%d/%Y').date()!=date or native_version!=version:
            continue
        digest = copy_digest(oem_folder+'/'+name)
        if digest==release[inf]:
            matching.append(dict(name=name,driver_ver=native_date+','+native_version,sha256=digest))
    receipt = matching[0] if len(matching)==1 else None
    verified = hashes==release and (inf.casefold()+'_arm_') in store.casefold() and receipt is not None
    return dict(inf=inf,published=receipt['name'] if receipt else None,published_inf=receipt,
                driver_ver=driver_ver,driver_store=store,verified=verified,release_sha256=release,readback_sha256=hashes)


def client_baseline(source):
    def names(path):
        listing = pe.run('ntfsls','-p',path,source).stdout.decode('utf-8').splitlines()
        pe.checked(len(listing)>0,'Cannot list source Enterprise directory '+path)
        return listing
    infs = names('/Windows/INF')
    stores = names('/Windows/System32/DriverStore/FileRepository')
    pe.checked(not any(re.fullmatch(r'oem\d+\.inf',n,re.I) for n in infs),'Source already has a published OEM INF')
    pe.checked(not any(n.casefold().startswith(tuple(inf+'_arm_' for inf in EXPECTED)) for n in stores),
               'Source already has a target driver store')
    return dict(partition_sha256=pe.hash_file(source),bytes=source.stat().st_size,
                inf_directory_entries=len(infs),driver_store_entries=len(stores),existing_oem_infs=0,existing_target_stores=0)


def verify(work, archive, expected, previous=None, previous_sha256=None):
    auditor = ROOT/'windows-desktop/avwifi-package/package.py'
    pe.run(sys.executable,'-B',auditor,'verify',archive,'--sha256',expected)
    raw = archive.read_bytes()
    pe.checked(pe.sha(raw)==expected,'Release changed after audit')
    audio, origin = get_package(archive)
    pe.checked(origin['archive_sha256']==expected,'Release changed during audio content check')
    ready = json.loads((work/'pe-ready.json').read_text())
    pe.checked((work/'client.ready').read_text().strip()==CLIENT_HASH and ready['source_wim_sha256']==pe.PE_SHA and
               ready['source_index']==2, 'The source partitions must come from 15035 Enterprise index 1 and WinPE index 2')
    pe.checked(ready['probe_sha256']==pe.hash_file(OUT/'FILTERS.EXE'), 'The retained PE must contain the integrated filter probe')
    source = work/'enterprise.raw'
    pristine = client_baseline(source)
    source_mtime = source.stat().st_mtime_ns
    output = OUT/'native-avwifi-15035'/expected
    output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work,prefix='four-') as scratch, ZipFile(BytesIO(raw)) as z:
        temp = Path(scratch)
        packages = json.loads(z.read('RELEASE.json'))['packages']
        pe.checked([p['install_infs'][0].casefold() for p in packages]==list(EXPECTED) and
                   all(len(p['install_infs'])==len(p['catalogs'])==1 for p in packages),'Wrong board release install order')
        fat = temp/'boot.raw'
        shutil.copyfile(work/'pe/private.raw',fat)
        pe.checked(pe.sha(dev.pull(fat,'PROBE.EXE'))==ready['probe_sha256'], 'Prepared PE filter probe differs')
        for name,digest in ready['sample_sha256'].items():
            pe.checked(pe.sha(dev.pull(fat,name))==digest, 'Prepared guest helper differs: '+name)
        cert = temp/'DEV.CER'
        cert.write_bytes(audio['DEV.CER'])
        dev.mt(fat,cert,'::/DEV.CER')
        fc = temp/'FC.EXE'
        fc.write_bytes(dev.image_file(CLIENT,'1','fc.exe'))
        pe.checked(pe.hash_file(fc)=='27f6d62baeed1e06119c0775917822636824377f798925bbe3dfec437f4991ea', 'Unexpected Enterprise file comparison utility')
        dev.mt(fat,fc,'::/FC.EXE')
        previous_package, previous_data, predecessor = None, {}, None
        if previous:
            previous_package,previous_data,der,predecessor = previous_f1(previous,previous_sha256,packages[-1])
            old_cert = temp/'OLDF1.CER'
            old_cert.write_bytes(der)
            dev.mt(fat,old_cert,'::/OLDF1.CER')
        script = guest_script(packages,previous_package)
        (temp/'release.cmd').write_bytes(script)
        boot = temp/'boot.wim'
        shutil.copyfile(work/'pe/boot.wim',boot)
        pe.run('wimlib-imagex','update',boot,'1',input=f'add "{temp}/release.cmd" "/Windows/System32/sdtrust.cmd"\n'.encode())
        pe.checked(dev.image_file(boot,'1','sdtrust.cmd')==script,'Guest startup bytes differ')
        dev.mt(fat,'-o',boot,'::/sources/boot.wim')
        payload = temp/'REL'
        if predecessor:
            folder = payload/'00'
            folder.mkdir(parents=True)
            for name,data in previous_data.items():
                (folder/name).write_bytes(data)
        for i,p in enumerate(packages,1):
            folder = payload/format(i,'02')
            folder.mkdir(parents=True)
            for name,digest in p['final_sha256'].items():
                pe.checked(re.fullmatch(r'[\w.-]+',name,re.ASCII), 'Expected a flat board driver package')
                data = z.read(p['path']+'/'+name)
                pe.checked(pe.sha(data)==digest, 'Signed driver member changed')
                (folder/name).write_bytes(data)
        dev.mt(fat,'-s',payload,'::/')
        for p in packages:
            for name,digest in p['final_sha256'].items():
                pe.checked(pe.sha(dev.pull(fat,'REL/'+p['path'].split('/')[-1]+'/'+name))==digest,'FAT member differs: '+name)
        for name,data in previous_data.items():
            pe.checked(dev.pull(fat,'REL/00/'+name)==data,'FAT predecessor bytes differ: '+name)
        image = temp/'enterprise.raw'
        book = assemble_enterprise(source,fat,image)
        guest = boot_enterprise(temp,image,timeout=3000)
        pe.checked(source.stat().st_mtime_ns==source_mtime,'The retained original NTFS partition was modified during the trial')
        lines = guest['probe_output']
        checks, stores = {}, {}
        for line in lines:
            result = re.fullmatch(r'([A-Z0-9_]+)=(-?\d+)',line)
            if result:
                label, code = result.groups()
                pe.checked(label not in checks, 'Duplicate native status: '+label)
                checks[label] = int(code)
            store = re.fullmatch(r'STORE(\d+)=(.+)',line)
            if store:
                stores[int(store[1])] = store[2]
        results = [store_receipt(image,i,p,stores.get(i,''),lines,'PUBINF') for i,p in enumerate(packages,1)]
        logs = {}
        for name in [*(f'ADD{i}.LOG' for i in range(1,len(packages)+1)),'LIST.LOG']:
            log = pe.run('mcopy','-i',str(image)+'@@1048576','::/'+name,'-',check=False)
            if log.returncode==0:
                (output/name).write_bytes(log.stdout)
                logs[name] = pe.sha(log.stdout)
        if predecessor:
            previous_lines = dev.pull(image,'OLDLIST.TXT').decode('ascii',errors='replace').splitlines()
            predecessor.update(store_receipt(image,0,previous_package,stores.get(0,''),previous_lines,'OLDINF'))
            predecessor['published_after_update'] = store_receipt(image,0,previous_package,stores.get(0,''),lines,'PUBINF')['published_inf']
            for name in ('OLDLIST.TXT','OLDADD.LOG'):
                data = dev.pull(image,name)
                (output/name).write_bytes(data)
                logs[name] = pe.sha(data)
        tests = [s for s in lines if s.startswith(('PASS ','FAIL '))]
        labels = set(re.findall(r'^>>NATIVE\.TXT echo ([A-Z0-9_]+)=%RC%\r?$',script.decode('ascii'),re.M))
        ok = ((predecessor is None or predecessor['verified']) and guest['probe_exit']==0 and set(checks)==labels and all(code==0 for code in checks.values()) and
              len(tests)==15 and all(s.startswith('PASS ') for s in tests) and all(p['verified'] for p in results) and
              any(re.fullmatch(r'Current Edition\s*:\s*Enterprise',s.strip(),re.I) for s in lines) and guest['bcd_comparison']['same_checked_policy_and_loader'])
        report = dict(status='verified' if ok else 'native_decisions_differ',release_sha256=expected,
                      release=archive.name,certificate_sha256=pe.sha(audio['DEV.CER']),client_wim_sha256=CLIENT_HASH,
                      pe_wim_sha256=pe.PE_SHA,guest_script_sha256=pe.sha(script),filter_probe_sha256=ready['probe_sha256'],
                      pristine_source=pristine,partition_table=book,previous_f1=predecessor,packages=results,checks=checks,
                      filter_tests=tests,logs_sha256=logs,guest=guest)
        path = output/'result.json'
        path.write_text(json.dumps(report,indent=2)+'\n')
        print(path,report['status'],flush=True)
        for p in results:
            print(p['inf'],p['published'],p['verified'],flush=True)
        return ok


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',required=True,type=Path,help='retained audio verifier directory with pe/ and enterprise.raw')
    parser.add_argument('archive',type=Path)
    parser.add_argument('--sha256',required=True)
    parser.add_argument('--previous-f1',type=Path,help='pre-stage an earlier release of the F1 driver in this same clone')
    parser.add_argument('--previous-sha256',help='independent archive SHA-256 for the earlier F1 release')
    args = parser.parse_args()
    if bool(args.previous_f1)!=bool(args.previous_sha256):
        parser.error('provide both --previous-f1 and --previous-sha256')
    sys.exit(0 if verify(args.work.resolve(),args.archive.resolve(),args.sha256.lower(),args.previous_f1,args.previous_sha256) else 1)
