#!/usr/bin/env python3
"""Service one private copy of the known 15035 Setup WIM with the released driver and GUI."""
import argparse
from dataclasses import dataclass, replace
import json
from pathlib import Path
import shutil
import tempfile
import zipfile
from media import (GUI, GUI_SHA, HERE, OUT, ROOT, WIM_SHA, digest, publish, regular, require,
                   run, save, sha, wim_file, wim_index)
from deploy_media import hive_node, hive_value, hivex_module
from native import build
from release_inputs import R6_GUI_SHA, RELEASE_ROOTS
from test_stage import check as check_stage

ZIP = ROOT / 'touch/package/release-0.2.0.0/Mocha-Touch-VHF-0.2.0.0-ARM32-15035-LOCAL-DEV.zip'
ZIP_SHA = '8893f714808beb7a2c2c66e6adfb872e542202e8b6c49b8399e3eaa19a772daf'
PACKAGE = {'MochaTouchVhf.inf': '28eabbe7650c97ba6a38736c648b0f24bf68b21099dac5f35553cc53a49e2178',
           'MochaTouchVhf.sys': '94a7f0a939a32a03b457e70bc8b870969cfe3bd9be21bbf6832399c14a39d1a2',
           'MochaTouchVhf.cat': '29c90e6ab3a95de822adef0e67be5cdefc829f2c33a259b10b2ab21d1d321a86'}
DER_SHA = '388aaa2a83432d8021638f5c41c1be09a586304766b5c9106320aeb075f2637e'
@dataclass(frozen=True)
class Inputs:
    version: str
    revision: int
    archive: Path
    archive_sha: str
    gui: Path
    gui_sha: str
    members: dict
    cert_sha: str


LEGACY = Inputs('0.2.0.0', 2, ZIP, ZIP_SHA, GUI, GUI_SHA, PACKAGE, DER_SHA)
CURRENT = Inputs('0.2.1.0', 3,
                 ROOT/'touch/package/release-0.2.1.0/Mocha-Touch-VHF-0.2.1.0-ARM32-15035-LOCAL-DEV.zip',
                 'f0493aa91b990d6aeee44e96fbb0d6a412cfba013bb9eab639ac59bf732ef379',
                 ROOT/'touch/check/.build/15035/TouchCheck.exe',
                 '9c487cc20a9448f63e3212b4a4253091b88202acdf1f972f59016a1f41d5d664',
                 {'MochaTouchVhf.inf':'5dfcdade4869502f549778bac1349cf8ddd39398a2b0f811e74d3cfc89fe5368',
                  'MochaTouchVhf.sys':'74dfbebddd3f755566cdb5a33f62a3092c443dc0ff31f1e55a2d8b70ef3db768',
                  'MochaTouchVhf.cat':'4336402f4e75961c2922f861f09a937e4114c6865aabd52fbb77d92e195354c7'},
                 'da8e8f47ce759848f57dae4c3715cf5cb6748bdecfd13f4f7f12f8d7224220e4')
REV4 = replace(CURRENT, revision=4, gui=ROOT/'touch/check/.build/candidate/TouchCheck.exe',
               gui_sha='be46dd3bf8d4edac601ed20ea5fb326dc7f6cd1031c9157674936ce37b7546ac')
REV6 = replace(CURRENT, revision=6, gui=ROOT/'touch/check/.build/r6/TouchCheck.exe', gui_sha=R6_GUI_SHA)
# A driver version alone still selects its original release. Newer PE revisions are explicit.
PROFILES = {p.version: p for p in (LEGACY, CURRENT)}
REVISIONS = {p.revision: p for p in (LEGACY, CURRENT, REV4, REV6)}


def release_options(parser, revisions=REVISIONS):
    parser.add_argument('--version', choices=PROFILES, help='Signed driver version')
    parser.add_argument('--revision', type=int, choices=revisions, help='PE release revision')


def select_inputs(parser, args, revisions=REVISIONS):
    if args.revision is None:
        return PROFILES[args.version or LEGACY.version]
    inputs = revisions[args.revision]
    if args.version and args.version != inputs.version:
        parser.error(f'revision {inputs.revision} requires driver version {inputs.version}')
    return inputs


def output_root(inputs):
    return OUT if inputs.revision == 2 else RELEASE_ROOTS[inputs.revision]


def wim_name(inputs):
    return f'boot-r{inputs.revision}.wim' if inputs.revision in (4, 6) else 'boot.wim'

SHELL = b'[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /d /k X:\\MochaTouch\\START.CMD\r\n'
WINPESHL = 'Windows/System32/winpeshl.ini'
CERT_TOOLS = ('certutil.exe', 'comctl32.dll', 'RstrtMgr.dll', 'en-US/certutil.exe.mui')
BASE = OUT / 'touch-pe-base/base.wim'
DEST = OUT / 'serviced'
STARTUP_PINS = {
    'MochaTouch/TouchStage.exe': '08c655c2e92563fea0e194da391a57e56fc44b4569420f5c18985c8d2d8dec51',
    'MochaTouch/START.CMD': '622eb4800ea9d6ed6cf08b2160ee941d0fe889b67f7fad02ac2264a99a033e60',
}


def wim_paths(wim):
    return set(run('wimlib-imagex', 'dir', wim, '1').stdout.decode().splitlines())


def release(zip_path, inputs=LEGACY):
    require(sha(zip_path) == inputs.archive_sha, 'Wrong signed local-development ZIP')
    with zipfile.ZipFile(zip_path) as z:
        host = json.loads(z.read('HOST-CHECK.json'))
        target = json.loads(z.read('TARGET-15035.json'))['target_images']['WinPE']
        files = {n: z.read('driver/'+n) for n in inputs.members}
        cert = z.read('Mocha-Touch-15035-LOCAL-DEV.cer')
    require({n:digest(v) for n,v in files.items()} == inputs.members == host['signed_package_sha256'] and
            host['release_version'] == inputs.version and digest(cert) == inputs.cert_sha == host['certificate_der_sha256'], 'Release DER/SYS/INF/CAT comparison failed')
    inf = files['MochaTouchVhf.inf'].decode('ascii').casefold()
    for token in (r'acpi\mcha0001', 'kmdflibraryversion=1.21', 'catalogfile=mochatouchvhf.cat',
                  'addservice=mochatouchvhf,', 'lowerfilters,0x00010008,"vhf"'):
        require(token in inf, 'Unexpected package INF: '+token)
    return {**files, 'Developer.cer':cert}, host, target


def readback(wim, expected_files, reference, target):
    index = wim_index(wim)
    require(all(expected_files.get(k) == v for k, v in STARTUP_PINS.items()), 'Wrong stage argument parser or startup command')
    paths = wim_paths(wim)
    require(not any(p == '/Mocha' or p.startswith('/Mocha/') for p in paths), 'Old SD payload still present')
    for name, expected in expected_files.items():
        require(digest(wim_file(wim, name)) == expected, 'WIM readback mismatch: '+name)
    # Verify all and only the intended additions/deletions at pathname level.
    base = wim_paths(reference)
    added = {'/'+n for n in expected_files if 'MochaTouch/' in n}
    added |= {'/MochaTouch', '/MochaTouch/Driver', '/MochaTouch/en-US'}
    removed = {p for p in base if p == '/Mocha' or p.startswith('/Mocha/')}
    require(paths == (base - removed) | added, f'Unexpected WIM pathname changes: {sorted(paths ^ ((base-removed)|added))[:15]}')
    named = {name.casefold():name for name in paths}
    components = {}
    targets = {'Windows/INF/input.inf':target['input_inf_sha256']}
    for name, expected in target['components'].items():
        basepath = 'Windows/System32/' + ('drivers/' if name.endswith('.sys') else '')
        targets[basepath+name] = expected
    for name in ('Windows/System32/boot/winload.efi','Windows/System32/wpeinit.exe','Windows/System32/drvload.exe',
                 'Windows/System32/startnet.cmd','Windows/System32/config/SYSTEM'):
        targets[name] = digest(wim_file(reference,named['/'+name.casefold()]))
    for path, expected in targets.items():
        data = wim_file(wim, named['/'+path.casefold()]); actual = digest(data)
        require(actual == expected, 'Unexpected target component: '+path)
        components[path] = actual
        if path.endswith('SYSTEM'):
            with tempfile.NamedTemporaryFile() as hivefile:
                hivefile.write(data); hivefile.flush(); h = hivex_module().Hivex(hivefile.name)
                control = 'ControlSet%03d' % hive_value(h, 'Select', 'Default')
                key = control + r'\Services\vhf'
                require(hive_value(h,key,'Start') == 3 and hive_value(h,key,'ImagePath').casefold() ==
                        r'\systemroot\system32\drivers\vhf.sys', 'Inbox VHF service missing')
                require(not hive_node(h, control + r'\Services\MochaSDRO'), 'Old private SD service still installed')
    return dict(wim=index, files=expected_files, inbox=components, new_paths=sorted(added),
                removed_old_sd_paths=sorted(removed), total_paths=len(paths), vhf_demand_start=True)


def service(wim, archive, out, inputs=LEGACY):
    require(sha(wim) == WIM_SHA and sha(inputs.gui) == inputs.gui_sha, 'Wrong original WIM or GUI')
    package, host, target = release(archive, inputs)
    with publish(out) as result, tempfile.TemporaryDirectory(dir=result.parent) as temp:
        work = Path(temp)
        app = work / 'MochaTouch'; driver = app / 'Driver'; driver.mkdir(parents=True)
        (app / 'en-US').mkdir()
        for name, data in package.items(): (driver/name).write_bytes(data)
        for name in CERT_TOOLS: (app/name).write_bytes(wim_file(wim, 'Mocha/'+name))
        (app/'START.CMD').write_bytes((HERE/'START.CMD').read_text(encoding='ascii').replace('\n','\r\n').encode('ascii'))
        (work/'winpeshl.ini').write_bytes(SHELL)
        gui = app/'TouchCheck.exe'
        shutil.copyfile(regular(inputs.gui), gui)
        native = build(wim, app/'TouchStage.exe', gui, inputs.gui_sha)
        expected = {p.relative_to(work).as_posix():sha(p) for p in app.rglob('*') if p.is_file()}
        expected[WINPESHL] = digest(SHELL)
        boot = result / wim_name(inputs); shutil.copyfile(regular(wim),boot)
        require('"' not in str(work) and '\n' not in str(work), 'Unsupported WIM staging directory')
        commands = f'delete --recursive /Mocha\nadd "{app}" /MochaTouch\nadd "{work}/winpeshl.ini" /{WINPESHL}\n'
        run('wimlib-imagex','update',boot,'1','--rebuild','--threads=2',input=commands.encode())
        run('wimlib-imagex','verify',boot)
        report = readback(boot, expected, wim, target)
        report.update(revision=inputs.revision, stage_argument_test=check_stage(app/'TouchStage.exe'), wim_sha256=sha(boot), wim_bytes=boot.stat().st_size, base_wim_sha256=WIM_SHA,
                      signed_zip_sha256=inputs.archive_sha, certificate_sha1=host['certificate_sha1_thumbprint'],
                      certificate_valid_utc=host['valid_utc'], signing_utc=host['signature_utc'],
                      signed_members=inputs.members, public_der_sha256=inputs.cert_sha, native=native,
                      startup=SHELL.decode('ascii'), working_directory=r'X:\MochaTouch',
                      temporary_directory=r'X:\MochaTouch\Logs', legacy_sd_service_absent=True)
        if inputs.revision in (4, 6):
            report.update(wim_file=boot.name, driver_version=inputs.version, gui_sha256=inputs.gui_sha)
        save(result/'service.json',report)
    return report['wim_sha256']


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--wim', type=Path, default=BASE)
    release_options(ap)
    ap.add_argument('--gui', type=Path, help='Path to the SHA-256-pinned TouchCheck.exe for this revision')
    ap.add_argument('--gui-sha256', help='Frozen SHA-256 of the GUI for revision 6 servicing')
    ap.add_argument('--signed-zip', type=Path)
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    inputs = select_inputs(ap, args)
    if args.gui_sha256 is not None and (inputs.revision != 6 or args.gui_sha256 != inputs.gui_sha):
        ap.error('--gui-sha256 must match the frozen revision 6 GUI')
    if args.gui:
        inputs = replace(inputs, gui=args.gui)
    out = args.out or output_root(inputs)/'serviced'
    print(service(args.wim, args.signed_zip or inputs.archive, out, inputs), out/wim_name(inputs), flush=True)
