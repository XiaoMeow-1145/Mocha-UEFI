#!/usr/bin/python3
"""Apply Windows RT or Windows 10 ARM32 build 15035 to a sparse GPT/UEFI QEMU disk."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import tempfile
import uuid

from deploy_audit import audit
from deploy_bcd import check_store, create_bootstrap
from deploy_media import (GIB, HERE, MIB, choose_image, image_info, recovery_input, refs,
                          run, volume_file, wim_paths)

ESP_MIB = 200
MSR_MIB = 128  # Windows 8 OEM convention
PREFIX = (1 + ESP_MIB + MSR_MIB) * MIB
ESP_TYPE = 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'
MSR_TYPE = 'E3C9E316-0B5C-4DB8-817D-F92DF00215AE'
BASIC_TYPE = 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7'


def fresh_volume(path, size):
    with path.open('xb') as fd:
        fd.truncate(size)
    run('mkntfs','-Q','-F','-q','-s',512,'-c',4096,'-H',255,'-S',63,
        '-p',PREFIX // 512,'-L','Windows',path)


def make_ids(parts, index):
    with parts[0].open('rb') as iso:
        iso.seek(24)
        wim_guid = str(uuid.UUID(bytes_le=iso.read(16)))
    disk = uuid.uuid5(uuid.NAMESPACE_URL, f'mocha-uefi:rt-deployment:{wim_guid}:{index}')
    return {'disk': disk, **{p: uuid.uuid5(disk, p) for p in ('esp','msr','windows')}}


def volume_marker(work, path, ids):
    marker = work / 'rtdeploy.id'
    marker.write_bytes((str(ids['disk']) + '\r\n').encode('ascii'))
    run('ntfscp',path,marker,'/rtdeploy.id')
    return marker


def build_esp_tree(parts, image, volume, work, ids, files):
    tree = work / 'esp-tree'
    boot = tree / 'EFI/Microsoft/Boot'
    boot.mkdir(parents=True)
    # The ARM firmware fallback is an exact copy of the installed boot manager.
    shutil.copyfile(files['bootmgfw'], boot / 'bootmgfw.efi')
    fallback = tree / 'EFI/Boot/BOOTARM.EFI'
    fallback.parent.mkdir(parents=True)
    shutil.copyfile(files['bootmgfw'], fallback)
    paths = wim_paths(parts,image['index'],'/Windows/Boot')
    # dir lists directories and files. A path is a directory if it is the
    # parent of another path. Skip empty directories and non-boot binaries.
    parents = {str(PurePosixPath(s).parent).casefold() for s in paths}
    for name in paths:
        pos = PurePosixPath(name)
        if len(pos.parts) < 5 or name.casefold() in parents:
            continue
        section = pos.parts[3].casefold()
        if section not in ('efi','fonts','resources') or not pos.suffix:
            continue
        rel = Path(*pos.parts[4:]) if section == 'efi' else Path(*pos.parts[3:])
        if rel.as_posix().casefold() == 'bootmgfw.efi':
            continue
        volume_file(volume, name, boot / rel)
    template = volume_file(volume, '/Windows/System32/config/BCD-Template', work / 'BCD-Template')
    description = image['name'] if image['version'].startswith('10.0.15035.') else 'Windows RT'
    store = create_bootstrap(template, boot / 'BCD', ids, image['locale'], description)
    marker = volume_marker(work,volume,ids)
    shutil.copyfile(marker,tree / 'rtdeploy.id')
    shutil.copyfile(HERE / 'deploy_native.cmd', tree / 'deploy.cmd')
    return tree, store


def format_esp(work, tree):
    fat = work / 'esp.fat'
    with fat.open('xb') as fs:
        fs.truncate(ESP_MIB * MIB)
    run('mkfs.fat','-F',32,'-S',512,'-s',1,'-h',2048,'-n','RT-ESP',fat)
    for p in sorted(tree.iterdir()):
        run('mcopy','-s','-i',fat,p,'::/')
    return fat


def table_text(ids, windows_size):
    rows = [('esp', 2048, ESP_MIB * 2048, ESP_TYPE, 'EFI System Partition'),
            ('msr', (1 + ESP_MIB) * 2048, MSR_MIB * 2048, MSR_TYPE, 'Microsoft Reserved Partition'),
            ('windows', PREFIX // 512, windows_size // 512, BASIC_TYPE, 'Windows')]
    return (f'label: gpt\nlabel-id: {ids["disk"]}\nfirst-lba: 34\n' + ''.join(
        f'start={start}, size={sectors}, type={kind}, uuid={ids[part]}, name="{name}"\n'
        for part,start,sectors,kind,name in rows)).encode()


def finish_disk(volume, fat, ids):
    windows_size = volume.stat().st_size
    with volume.open('rb') as fs:
        bpb = fs.read(512)
    if bpb[3:11] != b'NTFS    ' or struct.unpack_from('<I',bpb,28)[0] != PREFIX // 512:
        raise ValueError('Invalid Windows NTFS BPB or partition start')
    # Shift the filesystem extents in place. This preserves holes, hard links,
    # security descriptors, and alternate streams without a second OS-sized file.
    run('fallocate','--insert-range','-o',0,'-l',PREFIX,volume)
    with volume.open('r+b') as disk, fat.open('rb') as esp:
        disk.truncate(PREFIX + windows_size + MIB)  # backup GPT
        disk.seek(MIB)
        while chunk := esp.read(MIB):
            if any(chunk):
                disk.write(chunk)
            else:
                disk.seek(len(chunk), os.SEEK_CUR)
        disk.flush()
        disk.seek(PREFIX)
        if disk.read(512) != bpb:
            raise ValueError('The inserted prefix did not preserve the NTFS boot sector')
    run('sfdisk','--quiet','--no-reread','--no-tell-kernel','--wipe','never','--wipe-partitions','never',volume,
        input=table_text(ids,windows_size))
    info = json.loads(run('sfdisk','--json',volume).stdout)['partitiontable']
    if info['id'].casefold() != str(ids['disk']) or [p['uuid'].lower() for p in info['partitions']] != [str(ids[n]) for n in ('esp','msr','windows')]:
        raise ValueError('GPT identifiers differ from the BCD binding')
    result = run('sgdisk','-v',volume).stdout.decode()
    if 'No problems found.' not in result:
        raise ValueError(f'GPT verification failed: {result}')
    return info


def check_readback(volume, work, ids, expected):
    from deploy_media import hashes
    located_esp = str(volume) + '@@' + str(MIB)
    for name in ('EFI/Boot/BOOTARM.EFI','EFI/Microsoft/Boot/bootmgfw.efi','EFI/Microsoft/Boot/BCD'):
        output = work / ('readback-' + Path(name).name)
        run('mcopy','-i',located_esp,'::/' + name,output)
        if name.endswith('/BCD'):
            check_store(output,ids)
        elif hashes(output)['sha256'] != expected:
            raise ValueError(f'Wrong boot manager at {name}')


def emit(path, data):
    with path.open('x', encoding='utf-8') as fd:
        json.dump(data,fd,ensure_ascii=False,indent=2)
        fd.write('\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('media',type=Path,help='original WIM/ESD, first split SWM, recovery ZIP or directory')
    p.add_argument('--index',type=int,help='specific Windows desktop WIM index')
    p.add_argument('--sha1',help='known original download SHA1, applied to the exact input file')
    p.add_argument('--list',action='store_true',help='list WIM metadata without applying anything')
    p.add_argument('--output',type=Path,help='new regular raw .img or .raw QEMU disk')
    sizes = p.add_mutually_exclusive_group()
    sizes.add_argument('--windows-gib',type=int,help='NTFS volume capacity (default 24 GiB)')
    sizes.add_argument('--disk-gib',type=int,help='total disk capacity including GPT and ESP, for an SD card image')
    p.add_argument('--bootmgr',type=Path,help='optional signed ARM bootmgfw.efi from the same Windows build')
    p.add_argument('--roots',type=Path,help='host PEM bundle of trusted Microsoft signing roots')
    args = p.parse_args()
    if not args.list and (not args.output or args.output.suffix.lower() not in {'.img','.raw'}):
        p.error('Supply a new raw disk path ending in .img or .raw')
    if args.disk_gib is None:
        windows_size = (24 if args.windows_gib is None else args.windows_gib) * GIB
    else:
        windows_size = args.disk_gib * GIB - PREFIX - MIB
    if windows_size <= 0:
        p.error('The selected capacity must leave space for a Windows partition')
    dest = args.output.absolute() if args.output else None
    report = dest.with_suffix(dest.suffix + '.json') if dest else None
    parent = dest.parent if dest else HERE
    parent.mkdir(parents=True,exist_ok=True)
    if dest and (os.path.lexists(dest) or os.path.lexists(report)):
        p.error('Output or its JSON report already exists, refusing to overwrite')
    with tempfile.TemporaryDirectory(dir=parent,prefix='.rt-deploy-') as tmp:
        work = Path(tmp)
        with recovery_input(args.media,work,args.sha1) as (parts,info):
            images = image_info(parts)
            if args.list:
                print(json.dumps({'media':info,'indexes':images},ensure_ascii=False,indent=2)); return
            image = choose_image(parts,images,args.index)
            logical = max(0,image['bytes'] - image['hardlink_bytes'])
            print(f'Image {image["index"]}: {image["name"]} / {image["version"]}; approx {logical/GIB:.2f} GiB unique data',flush=True)
            reserve = 320 * MIB
            if min(windows_size,shutil.disk_usage(work).free) < logical + reserve:
                raise ValueError(f'Image needs approximately {(logical+reserve)/GIB:.2f} GiB including NTFS metadata')
            disk = work / 'target.tmp'
            ids = make_ids(parts,image['index'])
            fresh_volume(disk, windows_size)
            print('Applying in wimlib NTFS volume mode',flush=True)
            result = run('wimlib-imagex','apply',parts[0],image['index'],disk,*refs(parts),'--check','--strict-acls')
            if b'to NTFS volume' not in result.stdout:
                raise ValueError('wimlib did not confirm direct NTFS target mode')
            print('Checking installed Windows, signatures and boot drivers',flush=True)
            identity, files = audit(disk,parts,image,work,args.bootmgr,args.roots)
            boot_tree, store = build_esp_tree(parts,image,disk,work,ids,files)
            fat = format_esp(work,boot_tree)
            table = finish_disk(disk,fat,ids)
            check_readback(disk,work,ids,identity['components']['bootmgfw']['sha256'])
            manifest = {'media':info,'indexes':images,'selected':image,'installed':identity,'bcd':store,
                        'bcd_provisioner':'offline copy of this installed OS BCD-Template, GPT-bound',
                        'native_bcdboot_executed':False,'native_script':r'ESP:\deploy.cmd',
                        'qemu_format':'raw','disk':str(dest),'virtual_bytes':disk.stat().st_size,
                        'allocated_bytes':disk.stat().st_blocks * 512,
                        'partitions':[{k:v for k,v in part.items() if k!='node'} for part in table['partitions']]}
            emit(work/'report.json',manifest)
            # Publish a fully verified disk at a fresh name. Both files are on
            # the same filesystem. link() refuses to replace even a racing target.
            os.link(disk,dest)
            try:
                os.link(work/'report.json', report)
            except OSError:
                dest.unlink()
                raise
            print(f'Disk {dest} ({manifest["allocated_bytes"]/GIB:.2f} GiB allocated)\nManifest {report}',flush=True)
            if identity['signature_errors']:
                print('Host verification needs additional Microsoft signing evidence for: ' + ', '.join(identity['signature_errors']),flush=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f'Deployment failed: {exc}')
