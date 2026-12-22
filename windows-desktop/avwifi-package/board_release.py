#!/usr/bin/python3 -B
"""Collect pinned board outputs and issue a release after the independent static checks."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import tempfile

from driver_inputs import inf_metadata, load_packages
from integration import BUILD, IMAGES, STOCK, hashes, provider, store
from package import GUEST_CLOCK, MOCHA_F1, MOCHA_F2, OUTPUT, check_sys, installation_profile, publish, require, sha, subject


def board_pair(path,sys_name,digest):
    image = (path/sys_name).read_bytes()
    require(sha(image)==digest.lower(),'Pinned board SYS differs: '+sys_name)
    inf_name = Path(sys_name).with_suffix('.inf').name
    return {sys_name:image,inf_name:(path/inf_name).read_bytes()}


def snapshot(root,label,contents):
    root.mkdir(exist_ok=True,parents=True)
    fd = os.open(root,os.O_DIRECTORY|os.O_RDONLY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        dest = root/label
        if dest.exists():
            existing = {p.relative_to(dest).as_posix():sha(p.read_bytes()) for p in dest.rglob('*') if p.is_file()}
            require(existing=={n:sha(v) for n,v in contents.items()},'This input snapshot already belongs to different bytes')
        else:
            with tempfile.TemporaryDirectory(dir=root,prefix='.capture-') as tmp:
                staged = Path(tmp)/'inputs'
                for n,data in contents.items():
                    path=staged/n
                    path.parent.mkdir(exist_ok=True,parents=True)
                    path.write_bytes(data)
                staged.rename(dest)
        return dest
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release',required=True)
    parser.add_argument('--host-sha256',required=True)
    parser.add_argument('--audio-sha256',required=True)
    radio = parser.add_mutually_exclusive_group()
    radio.add_argument('--probe-sha256',help='Include the diagnostic SDIO function probe in this profile')
    radio.add_argument('--f2-sha256',help='Include the BCM4354 function 2 data transport with this pinned SYS SHA-256')
    parser.add_argument('--net-dir',type=Path,help='A clean driver input tree containing the function 1 SDIO Net miniport')
    driver = parser.add_mutually_exclusive_group()
    driver.add_argument('--f1-sha256',help='Include the built MochaWlan function 1 miniport with this expected SHA-256')
    driver.add_argument('--net-sha256',help='Expected SHA-256 of a Net miniport supplied with --net-dir')
    parser.add_argument('--backend-sha256',help='Verify the shared library and both build receipts, and record the four-package audit beside the ZIP')
    parser.add_argument('--f1-map-sha256',help='Pin the F1 linker map in addition to the SYS')
    parser.add_argument('--f1-inf-sha256',help='Pin the Unicode F1 INF in addition to the SYS')
    args = parser.parse_args()
    os.umask(0o077)
    subject(args.release)
    link_evidence = None
    require(not (args.f1_map_sha256 or args.f1_inf_sha256) or args.f1_sha256,
            'F1 link evidence refers to a built miniport selected with --f1-sha256')
    record = OUTPUT/args.release/'VERIFICATION.json'
    previous = json.loads(record.read_bytes()) if record.is_file() else {}
    backend = None
    backend_pin = args.backend_sha256 or (previous.get('fullmac_backend') or {}).get('sha256')
    if backend_pin:
        require(args.f1_sha256 and args.f2_sha256,'A backend receipt requires the built F2 transport and F1 miniport')
        lib = BUILD/'wifi/backend/MochaFullmac.lib'
        backend = {'file':lib.relative_to(BUILD).as_posix(),'sha256':sha(lib.read_bytes())}
        f2_build = json.loads((BUILD/'wifi/evidence/driver-build.json').read_bytes())
        f1_build = json.loads((BUILD/'wifi-ndis/build.json').read_bytes())
        require(backend['sha256']==backend_pin.lower()==f2_build['backend_library']['sha256']==f1_build['backend_sha256'],
                'FullMAC library or its producer/consumer receipts differ from the pinned backend')
        require(f2_build['sha256']==args.f2_sha256.lower() and f1_build['sha256']==args.f1_sha256.lower(),
                'Current F2 or F1 build receipt differs from the pinned SYS')
    require(not (args.net_dir or args.f1_sha256) or args.f2_sha256,'The full board network profile requires the F2 transport before the F1 miniport')
    require(bool(args.net_dir)==bool(args.net_sha256),'Provide the network driver tree and expected SYS SHA-256 together')
    require(hashes(STOCK)['sha256']==IMAGES['Enterprise'][2],'Wrong Enterprise install.wim')
    groups = {'01-sdmmc1-host':board_pair(BUILD/'wifi-board','mochawifi.sys',args.host_sha256),
              '02-audio':board_pair(BUILD/'audio-windows/unsigned','MochaAud.sys',args.audio_sha256)}
    if args.probe_sha256:
        groups['03-sdio-diagnostic'] = board_pair(BUILD/'wifi/driver','MochaSdio.sys',args.probe_sha256)
    if args.f2_sha256:
        groups['03-sdio-f2'] = board_pair(BUILD/'wifi/driver','MochaSdio.sys',args.f2_sha256)
    if args.f1_sha256:
        front_dir = BUILD/'wifi-ndis'
        front = board_pair(front_dir,'MochaWlan.sys',args.f1_sha256)
        groups['04-wlan-f1'] = front
        if args.f1_map_sha256 or args.f1_inf_sha256 or 'f1_link' in previous:
            build = json.loads((front_dir/'build.json').read_bytes())
            map_data = (front_dir/'MochaWlan.map').read_bytes()
            inf = front['MochaWlan.inf']
            sys_bytes = len(front['MochaWlan.sys'])
            map_hash,inf_hash = sha(map_data),sha(inf)
            driver_ver = inf_metadata('MochaWlan.inf',inf)['driver_ver']
            require(build['sha256']==args.f1_sha256.lower() and build['bytes']==sys_bytes and inf.startswith(bytes.fromhex('fffe')) and
                    build['inf_driver_ver']==driver_ver and build['inf_sha256']==inf_hash and build['map_sha256']==map_hash,
                    'Built F1 SYS, Unicode INF, DriverVer or link map differs from its build receipt')
            require(not args.f1_map_sha256 or map_hash==args.f1_map_sha256.lower(),'Pinned F1 linker map differs')
            require(not args.f1_inf_sha256 or inf_hash==args.f1_inf_sha256.lower(),'Pinned F1 INF differs')
            link_evidence = {'sys_sha256':args.f1_sha256.lower(),'sys_bytes':sys_bytes,'map_sha256':map_hash,'map_bytes':len(map_data),
                             'inf_sha256':inf_hash,'inf_bytes':len(inf),'inf_encoding':'UTF-16LE with BOM','driver_ver':driver_ver,
                             'linked_backend_sha256':build['backend_sha256']}
    if args.net_dir:
        root = args.net_dir.resolve(strict=True)
        found = False
        for pkg in load_packages(root):
            # Copy the exact received bytes, including unchanged INF/CAT and extras.
            source = root/pkg.folder
            files = {n:(source/n).read_bytes() for n in pkg.input_sha256}
            require(all(sha(v)==pkg.input_sha256[n] for n,v in files.items()),'Network input changed during capture')
            for group in pkg.catalogs.values():
                for inf,needed in group.items():
                    meta = inf_metadata(inf,files[inf])
                    ids = {device.casefold() for model in meta['models'] for device in model['ids']}
                    if (meta['class'] or '').casefold()=='net' and MOCHA_F1 in ids:
                        binaries = {service['servicebinary'].replace(chr(92),'/').rsplit('/',1)[-1].casefold()
                                    for service in meta['services'].values() if service.get('servicebinary')}
                        found |= any(Path(n).name.casefold() in binaries and n.lower().endswith('.sys') and
                                     sha(files[n])==args.net_sha256.lower() for n in needed)
            groups['04-wlan-f1' if pkg.folder=='.' else '04-wlan-f1/'+pkg.folder] = files
        require(found,'No SDIO Net INF references the pinned SYS')
    details = [(group,{n:inf_metadata(n,v) for n,v in files.items() if n.lower().endswith('.inf')}) for group,files in groups.items()]
    profile = installation_profile(details)
    if args.probe_sha256:
        require(profile['diagnostic_sdio_ids'],'Missing diagnostic SDIO INF binding')
    if args.f2_sha256:
        require(profile['transport_sdio_ids']==[MOCHA_F2],'The F2 transport must bind only the BCM4354 function 2')
    if args.net_dir or args.f1_sha256:
        require(MOCHA_F1 in profile['network_sdio_ids'] and not profile['diagnostic_sdio_ids'],'The board Net miniport must bind BCM4354 function 1')
    supplied = {}
    for files in groups.values():
        for name,raw in files.items():
            if name.lower().endswith('.sys'):
                short=Path(name).name.casefold()
                require(short not in supplied or supplied[short]==raw,'Ambiguous kernel image base name: '+short)
                supplied[short]=raw
    resolved = {}
    for name,raw in supplied.items():
        resolved[name] = {}
        pe=check_sys(name,raw)
        pe.parse_data_directories()
        for module in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
            dll=module.dll.decode().casefold()
            needed={s.name.decode() if s.name else '#'+str(s.ordinal) for s in module.imports}
            if dll in supplied:
                other=check_sys(dll,supplied[dll]); other.parse_data_directories()
                symbols=getattr(getattr(other,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[])
                available={s.name.decode() for s in symbols if s.name}|{'#'+str(s.ordinal) for s in symbols}
            else:
                _,available=provider(dll)
            require(needed<=available,f'{name}: missing {dll} imports {sorted(needed-available)}')
            resolved[name][dll] = len(needed)
    contents = {group+'/'+n:v for group,files in groups.items() for n,v in files.items()}
    inputs = snapshot(OUTPUT.parent/'inputs',args.release,contents)
    path,manifest,digest=publish(inputs,args.release,OUTPUT,[])
    result = {'archive':str(path),'archive_sha256':digest,'certificate':manifest['certificate'],
              'installation_profile':manifest['installation_profile']}
    if backend or link_evidence:
        receipt = {'release':args.release,'archive':path.name,'archive_bytes':path.stat().st_size,'archive_sha256':digest,
                   'certificate':manifest['certificate'],'stock_install_wim_index':1,'stock_install_wim_sha256':IMAGES['Enterprise'][2],
                   'signature_validation_time_utc':GUEST_CLOCK.isoformat(),'fullmac_backend':backend,
                   'resolved_kernel_import_counts':resolved,'packages':[]}
        for package in manifest['packages']:
            receipt['packages'].append({'source_directory':package['input_directory'],'archive_directory':package['path'],
                'install_infs':package['install_infs'],'input_sha256':package['input_sha256'],'output_sha256':package['final_sha256'],
                'verified_embedded_sys_sip_sha256':package['embedded_local_sys'],
                'verified_catalogs':{n:{'mode':cat['mode'],'signer_sha256':[s['certificate_sha256'] for s in cat['signers']],
                                       'members':cat['members']} for n,cat in package['catalogs'].items()}})
        if link_evidence:
            receipt['f1_link'] = link_evidence
        if record.exists():
            require(json.loads(record.read_bytes())==receipt,'An existing verification record refers to a different release')
        else:
            store(record,receipt)
        result['verification_record'] = str(record)
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
