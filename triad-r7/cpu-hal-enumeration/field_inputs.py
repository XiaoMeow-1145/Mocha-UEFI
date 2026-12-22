"""Read two photographed releases; identify HAL, kernel and stored CPU boot policy."""
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory

import pefile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRI, ROOT = HERE.parent, HERE.parents[1]
sys.path.insert(0, str(ROOT/'windows-desktop/touch-pe'))
import media
from deploy_media import hivex_module

HAL = '0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc'
NT = '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1'
POLICY = '5fa546d2a1f94d8eea30244efdea8825251a0626f2d9b4233bd85b5247e5b372'
SOURCES = {
    'windows_dec05': ('2026-12-05-passive-state-origin-screen.json',
                      '97d61e4538049911a25232efc8938f8260a0b3d3ffee4e93e8297ea9025a58f4',
                      '2920d42bb5d8b92117b1951ccabe291db13417eab22d6cf3746431a31a7fb266',
                      '3eefe8e6a428d170bb2ad2c4df307fd993be7b22662f1fd1c31b03f42930970b',
                      'c2e1b28d067d9f5e04259a5951035bbaeed9c6c21790d06a4a5c9769ec4aa07e'),
    'efi_dec07': ('2026-12-07-passive-cpu-mp-channel-efi.json',
                  '6ac15e4f08677c2c72d5506d167edd7d5eff67c1b2d2aa6f1fc40b48918f72e1',
                  '1a1d90f338ab24e6e1df162c8ee884a364b2a5cd79a8d738361e1759dc910c67',
                  '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b',
                  '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'),
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def record(path, pin):
    raw = path.read_bytes()
    require(media.digest(raw) == pin, 'Record mismatch: ' + path.name)
    return json.loads(raw)


def stored_policy(work, volume, wim, api):
    bcd = media.fat_read(volume, 'efi/microsoft/boot/bcd')
    require(media.digest(bcd) == media.BCD_SHA, 'Unexpected boot store')
    path = work/'bcd'; path.write_bytes(bcd)
    editor = media.wim_file(wim, 'Windows/System32/bcdedit.exe')
    ids = api['definitions'](editor)
    hive = hivex_module().Hivex(str(path)); objects = api['objects'](hive)
    manager = objects[api['BOOTMGR']]
    loader, = api['references'](manager[ids['default']], False)
    require(api['references'](manager[ids['displayorder']], True) == [loader] and ids['bootsequence'] not in manager,
            'Stored boot path differs')
    reachable = api['inheritance'](objects, loader, ids)
    active, anywhere = (api['settings'](objects, v, ids) for v in (reachable, objects))
    require(not active and not anywhere and len(reachable) == 6 and len(objects) == 8, 'CPU option or override present')
    require(all(objects[loader].get(ids[k]) == (3, bytes([1])) for k in ('winpe','detecthal')), 'Loader positive controls')
    controls = api['controls'](objects, loader, ids)
    require(len(controls) == 9, 'Expected 9 offline registry controls')
    return dict(bcd_sha256=media.digest(bcd), bcdedit_sha256=media.digest(editor), default=loader, reachable=reachable,
                total_objects=len(objects), checked_options=list(api['CHECK']), hits_reachable=active, hits_anywhere=anywhere,
                positive_options=['winpe','detecthal'], in_memory_control_count=len(controls))


def fields(label, photo):
    if label == 'windows_dec05':
        cpu = photo['cpu_inventory']
        require(cpu['build'] == 15035 and cpu['arch'] == 5 and
                (cpu['windows_name'], cpu['active_logical'], cpu['system_mask']) ==
                ('NVIDIA Tegra K1 (ARM Cortex-A15)', 1, '0x00000001') and
                cpu['scheduling_workload_in_this_photo'] is None, 'Windows photo mismatch')
        return dict(active_logical=cpu['active_logical'], name=cpu['windows_name'], mask=cpu['system_mask'],
                    scheduling_in_this_photo=None, madt_count_in_this_photo=cpu['madt_enabled_in_this_photo'])
    seen = photo['observed']; reader = photo['reader_interpretation']; absent = photo['outcomes_unobserved_in_this_capture']
    require(seen['phase']=='pre-ebs' and seen['gop']['status']=='0x00000000' and seen['mp']['status']=='0x8000000e'
            and reader['mp_methods_called'] is False and absent['windows_per_core_scheduling'] is None, 'EFI photo mismatch')
    return dict(gop=seen['gop'], mp=seen['mp'], mp_methods_called=False, windows_scheduling_in_this_photo=None)


def load():
    """Return the common raw HAL file and JSON-safe facts from each distinct release."""
    policy = TRI/'cpu-boot-policy/check.py'
    require(media.sha(policy) == POLICY, 'Boot policy checker changed')
    api = runpy.run_path(str(policy)); result = {}; common_hal = None
    for label, (photo_name, phash, bhash, ihash, whash) in SOURCES.items():
        photo = record(TRI/photo_name, phash)
        if label == 'windows_dec05':
            link = photo['transport']; boot_name, referenced = link['receipt'], link['receipt_sha256']
        else:
            link = photo['same_session']; boot_name, referenced = link['boot_receipt'], link['boot_receipt_sha256']
        require(referenced == bhash and link['host_image_sha256'] == ihash, 'Photo session identity')
        boot = record(TRI/boot_name, bhash); host = boot['host_image']
        image = (TRI/host['path']).resolve(); audit_path = (TRI/host['media_audit']).resolve()
        require(host['sha256'] == ihash and media.sha(image) == ihash and image.stat().st_size == host['bytes'], 'RAM release')
        require(audit_path == image.with_name('verification.json'), 'Foreign build audit')
        proof = record(audit_path, host['media_audit_sha256']); offset = proof['layout']['disk_offset']
        require(proof['image'] == image.name and proof['sha256'] == ihash and
                whash == proof.get('wim_sha256', proof.get('inherited_wim_sha256')), 'Build identity chain')
        with TemporaryDirectory(prefix='mocha-field-cpu-inputs-') as folder:
            work = Path(folder); volume = media.fat_volume(image, offset); wim = work/'boot.wim'
            media.copy_wim(volume, wim); require(media.sha(wim) == whash, 'Embedded WIM digest')
            index = media.wim_index(wim); hal, nt = [media.wim_file(wim, 'Windows/System32/'+n) for n in ('hal.dll','ntoskrnl.exe')]
            require(media.digest(hal) == HAL and media.digest(nt) == NT, 'Different HAL or kernel')
            with pefile.PE(data=nt, fast_load=True) as k, pefile.PE(data=hal, fast_load=True) as h:
                k.parse_data_directories(directories=[1]); h.parse_data_directories(directories=[0,2])
                require(any(d.dll.lower() == b'hal.dll' and any(i.name == b'HalStartNextProcessor' for i in d.imports)
                            for d in k.DIRECTORY_ENTRY_IMPORT), 'Kernel startup import')
                require(any(s.name == b'HalStartNextProcessor' and s.address == 0xb621 and not s.forwarder
                            for s in h.DIRECTORY_ENTRY_EXPORT.symbols) and h.FILE_HEADER.Machine == 0x1c4 and
                        h.VS_FIXEDFILEINFO[0].FileVersionLS == 15035 << 16, 'ARM HAL startup export')
            bcd = stored_policy(work, volume, wim, api)
        if common_hal is not None:
            require(common_hal == hal, 'HAL bytes differ between photographed releases')
        common_hal = hal
        result[label] = dict(photo=photo_name, photo_sha256=phash, boot_record=boot_name, boot_record_sha256=bhash,
                             photo_ref=photo['photo_refs'][0], observation=fields(label, photo),
                             image=image.relative_to(ROOT).as_posix(), image_sha256=ihash, disk_offset=offset,
                             wim_sha256=whash, wim_index=index, hal_sha256=HAL, ntoskrnl_sha256=NT, stored_policy=bcd)
    return common_hal, result
