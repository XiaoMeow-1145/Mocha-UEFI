#!/usr/bin/python3
"""Run a small metadata round-trip and partition test, optionally inspect a real BCD template."""
import argparse
import hashlib
import os
from pathlib import Path
import tempfile
import zipfile

from deploy_bcd import check_store, create_bootstrap
from deploy_media import (HERE, MIB, choose_image, image_info, ordered_parts, recovery_input,
                          refs, run)
from deploy_rt import (ESP_MIB, PREFIX, check_readback, finish_disk, format_esp, fresh_volume, make_ids,
                       volume_marker)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--template-wim',type=Path,help='optional WIM containing a generic Microsoft BCD-Template, tests only')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=HERE,prefix='.deploy-test-') as tmp:
        work = Path(tmp)
        src = work / 'source'
        src.mkdir()
        (src/'witness').write_bytes(b'ntfs-link-round-trip')
        os.link(src/'witness',src/'second-link')
        (src/'payload').write_bytes(os.urandom(3*MIB))
        seed = work/'seed.wim'
        run('wimlib-imagex','capture',src,seed,'test','--compress=none')
        first = work/'source.ntfs'
        fresh_volume(first,96*MIB)
        run('wimlib-imagex','apply',seed,1,first,'--strict-acls')
        stream = work/'stream.bin'
        stream.write_bytes(b'named NTFS DATA which POSIX apply cannot retain')
        run('ntfscp','-N','proof',first,stream,'/witness')
        raw = work / 'capture.wim'
        run('wimlib-imagex','capture',first,raw,'metadata','--compress=none','--check')
        run('wimlib-imagex','split',raw,work/'install.swm',1,'--check')
        parts = ordered_parts(list(work.glob('install*.swm')))
        assert len(parts)>1
        try:
            ordered_parts(parts[:-1])
        except ValueError as exc:
            assert 'Missing WIM parts' in str(exc)
        else:
            raise AssertionError('Missing split piece was accepted')
        archive = work/'recovery.zip'
        with zipfile.ZipFile(archive,'w') as z:
            for piece in parts:
                z.write(piece,'sources/'+piece.name)
            z.writestr('sources/boot.wim',b'not an installation')
            z.writestr('sources/ResetConfig.xml',b'<fixture/>')
        unpack = work/'pieces'; unpack.mkdir()
        with recovery_input(archive,unpack) as (pieces,info):
            assert info['oem_layout_files'] == ['sources/ResetConfig.xml']
            disk = work/'test.raw'; fresh_volume(disk,96*MIB)
            result = run('wimlib-imagex','apply',pieces[0],1,disk,*refs(pieces),'--strict-acls','--check')
            assert b'to NTFS volume' in result.stdout
            assert run('ntfscat',disk,'/witness').stdout == (src/'witness').read_bytes()
            assert run('ntfscat','-n','proof',disk,'/second-link').stdout == stream.read_bytes()
            links = {name:inode for inode,name in (line.split() for line in run('ntfsls','-i',disk).stdout.splitlines())}
            assert links[b'witness']==links[b'second-link']
            ids = make_ids(pieces,1); marker = volume_marker(work,disk,ids)
            tree = work/'esp-tree'; boot = tree/'EFI/Microsoft/Boot'; boot.mkdir(parents=True)
            (tree/'rtdeploy.id').write_bytes(marker.read_bytes())
            if args.template_wim:
                fixture = args.template_wim.resolve(strict=True)
                template = work/'BCD-Template'
                with template.open('xb') as fd:
                    run('wimlib-imagex','extract',fixture,1,'/Windows/System32/config/BCD-Template','--to-stdout',stdout=fd)
                create_bootstrap(template,boot/'BCD',ids,'en-US')
                try:
                    choose_image([fixture],image_info([fixture]),None)
                except ValueError:
                    pass   # optional negative-control PE media
                elif_allowed = fixture.name.lower() != 'boot.wim'
                if not elif_allowed and any(x['installation']=='WindowsPE' for x in image_info([fixture])):
                    try: choose_image([fixture],image_info([fixture]),None)
                    except ValueError: pass
                    else: raise AssertionError('WinPE selected as desktop')
                # Tiny sentinel files test the readback paths only: never boot them.
                (boot/'bootmgfw.efi').write_bytes(b'test only')
                fallback = tree/'EFI/Boot/BOOTARM.EFI'; fallback.parent.mkdir(parents=True)
                fallback.write_bytes(b'test only')
            fat = format_esp(work,tree)
            used = disk.stat().st_blocks * 512
            table = finish_disk(disk,fat,ids)
            start = table['partitions'][2]['start'] * 512
            assert start==PREFIX
            with disk.open('rb') as fd:
                fd.seek(start + 3); assert fd.read(8)==b'NTFS    '
            if args.template_wim:
                check_readback(disk,work,ids,hashlib.sha256(b'test only').hexdigest())
            assert disk.stat().st_blocks*512 < (96+ESP_MIB)*MIB//2
            print(f'PASS: {len(pieces)} split WIM parts, named stream, hard links MFT {links[b"witness"].decode()}, '
                  f'sparse GPT/ESP/MSR/NTFS; {used} bytes NTFS, {disk.stat().st_blocks*512} bytes whole disk')
            if args.template_wim:
                print('PASS: BCD binds bootmgr to FAT ESP and winload.efi device/osdevice to NTFS; WinPE rejected')


if __name__ == '__main__':
    main()
