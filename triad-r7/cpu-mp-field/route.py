#!/usr/bin/python3 -B
"""Exercise the original RAM-ESP checks around the optional CPU inventory in packed ARM code."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import unicorn as uc
from unicorn import arm_const as arm

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT / 'build/windows-triad-r7'
PARENT = BUILD / 'ram-passive-audio-channel-1'
FIELD = BUILD / 'ram-passive-cpu-mp-channel-1'
PARENT_SHA = '3f70ded2773031a9923041cc641bd80ff58c7744745c4a49dab2678694ef6cf1'
PARENT_PROOF = 'a909d61af26f6d7542b4df78ec7f02614e49580e38caa40d1783d9d5ee2574f6'
PARENT_MAP = BUILD / 'ram-passive-cpu-identity-1/firmware.nm'
PARENT_MAP_SHA = '9a7f63a3dfccbf67254a74e9fe0126166e9cbd4424cdc044e113ba0078a78f6c'
DISK_SHA = '921cb4285da38cf6bdad9a8b0ab318cfd95810f3a42862e7bbbfa1242352e06a'
DISK_BYTES = 256 << 20
WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
DRIVER_SHA = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
READER_SHA = 'cb5b67f07d323a8384b13b87e037c2d094105c1fef1b46f9569fbdca22a2b3ce'
REG = [getattr(arm, 'UC_ARM_REG_R' + str(i)) for i in range(13)]
RAM, SP = 0x21000000, 0x21008000
DEVICE, FILE, ROOT_HANDLE, IMAGE, LOADED, ESP, BLOCK = [RAM + i * 256 for i in range(1, 8)]
FAIL, CORRUPT, NO_MEDIA, UNSUPPORTED = 0x80000007, 0x8000000a, 0x8000000c, 0x80000003
# Each injected failure must reach the original cleanup path before the query or Windows dispatch.
FAILURES = {
    'efi_init_obj_list': ('EFI services', FAIL), 'efi_install_fdt': ('board FDT', FAIL),
    'winprobe_install_acpi': ('SDMMC3 ACPI', FAIL), 'blkmap_create_ramdisk': ('RAM disk', FAIL),
    'efi_dp_from_name': ('RAM ESP boot manager', FAIL), 'efi_load_image': ('RAM ESP boot manager', FAIL),
    'efi_handle_protocol': ('verify RAM ESP', FAIL), 'null-device-handle': ('verify RAM ESP', NO_MEDIA),
    'null-device': ('verify RAM ESP', NO_MEDIA), 'efi_disk_get_device_name': ('verify RAM ESP', FAIL),
    'physical-name': ('verify RAM ESP', CORRUPT), 'icache-off': ('start Windows 15035 RAM diagnostics', UNSUPPORTED),
}


def check(test, why):
    if not test:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def image_path(folder):
    return folder / ('mocha-triad-' + folder.name.removeprefix('ram-') + '.img')


class Packed:
    def __init__(self, folder, nm, pin):
        nm_bytes = nm.read_bytes()
        self.s = {n: int(a, 16) for a, _, n in (row.split() for row in nm_bytes.decode().splitlines())}
        s = self.s
        self.image = image_path(folder)
        with self.image.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            self.sha = sha(raw)
            check(self.sha == pin and raw[:8] == b'ANDROID!', 'whole RAM image')
            length, = struct.unpack_from('<I', raw, 8)
            page, = struct.unpack_from('<I', raw, 36)
            start, low, high = (s[k] for k in ('_start', 'diagnostic_media', 'diagnostic_media_end'))
            self.offset = page + low - start
            check(page == 2048 and len(raw) == page + (length + page - 1) // page * page and high-low == DISK_BYTES, 'image bounds')
            self.head = raw[page:self.offset]
            self.tail = raw[self.offset+DISK_BYTES:page+length]
            block = memoryview(raw)[self.offset:self.offset+DISK_BYTES]
            try:
                check(sha(block) == DISK_SHA, 'entire field GPT differs')
            finally:
                block.release()
        offset = s['default_environment'] - start
        env = self.head[offset:self.head.index(bytes(2), offset)+2]
        self.console = [v.decode() for v in env.split(bytes(1)) if v.startswith((b'stdout=', b'stderr='))]
        check(sha(env) == 'f50350b59ab7c22fb99ad454eec6acc8c1804423fdf50f18ad4a187e2dfccdbb'
              and self.console == ['stdout=serial,vidconsole', 'stderr=serial,vidconsole'], 'compiled console route')
        self.observer = next((n for n in s if n.split('.')[0] == 'mocha_show_mp'), None)
        # Locate the normal efi_init_obj_list BL and the existing cleanup WFI in this exact receiver.
        entry = s['__wrap_main_loop']
        end = min(a for a in s.values() if a > entry)
        calls, waits = [], []
        for pc in range(entry, end, 4):
            word, = struct.unpack_from('<I', self.head, pc-start)
            if word == 0xe320f003:
                waits.append(pc)
            delta = s['efi_init_obj_list'] - (pc + 8)
            if delta % 4 == 0 and word == (0xeb000000 | ((delta // 4) & 0xffffff)):
                calls.append(pc)
        check(len(calls) == len(waits) == 1, 'unique service initialization and WFI in normal entry')
        self.begin, self.wait = calls[0], waits[0]


def route(pack, case):
    s = pack.s
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for address, data in [(s['_start'], pack.head), (s['diagnostic_media_end'], pack.tail)]:
        m.mem_map(address, (len(data)+4095) & ~4095)
        m.mem_write(address, data)
    m.mem_map(RAM, 0x10000)
    m.reg_write(arm.UC_ARM_REG_SP, SP)
    def get(addr):
        return struct.unpack('<I', m.mem_read(addr, 4))[0]
    def put(addr, word):
        m.mem_write(addr, struct.pack('<I', word))
    def text(addr):
        return bytes(m.mem_read(addr, 160)).split(b'\0', 1)[0].decode('ascii')
    put(s['efi_root'], ROOT_HANDLE)
    put(BLOCK+0x48, 14)  # dev_seq used by this U-Boot when building the RAM partition name.
    put(LOADED+12, 0 if case == 'null-device-handle' else ESP)
    put(ESP+20, 0 if case == 'null-device' else BLOCK)
    events, stopped, reached, cleaned = [], [], [], []
    state = dict(efi=0, cache=0, observer=0)
    def result(name, r):
        a, b, c, d = r
        if name in ('__efi_exit_check', '__efi_entry_check'):
            state['efi'] += 1 if name == '__efi_exit_check' else -1
            check(state['efi'] in (0, 1), 'unbalanced EFI environment')
            return 1
        if name == 'printf':
            if text(a).startswith('Diagnostic stopped at '):
                stopped.append((text(b), c))
            return 0
        if name == 'video_sync_all':
            return 0
        if name == 'wait-after-cleanup':
            reached.append('firmware-wait'); m.emu_stop(); return 0
        if name in ('efi_unload_image', 'efi_free_pool', 'blkmap_destroy', 'efi_close_event', 'winprobe_remove_acpi'):
            cleaned.append(name); return 0
        events.append(name)
        if name in ('efi_load_image', 'efi_handle_protocol'):
            check(state['efi'] == 1, name + ' must use EFI_CALL')
        if name == case:
            return FAIL if name != 'blkmap_create_ramdisk' else 1
        if name == 'winprobe_install_acpi':
            check(c == 0, 'passive ACPI flags'); put(a, RAM+0x1000); put(b, RAM+0x1800)
        elif name == 'blkmap_create_ramdisk':
            check((text(a), b, c) == ('sd-diagnostics', s['diagnostic_media'], DISK_BYTES), 'RAM block device'); put(d, BLOCK)
        elif name == 'efi_dp_from_name':
            check((text(a), text(b), text(c)) == ('blkmap', 'e:1', '/EFI/BOOT/BOOTARM.EFI'), 'wrong normal loader path')
            put(d, DEVICE); put(get(SP), FILE)
        elif name == 'efi_load_image':
            check((a, b, c, d, get(SP)) == (0, ROOT_HANDLE, FILE, 0, 0), 'wrong loader arguments'); put(get(SP+4), IMAGE)
        elif name == 'efi_handle_protocol':
            check((a, b) == (IMAGE, s['efi_guid_loaded_image']), 'wrong loaded image'); put(c, LOADED)
        elif name == 'efi_disk_get_device_name':
            check((a, c) == (ESP, 32), 'wrong ESP handle'); m.mem_write(b, b'mmc 0:1\0' if case == 'physical-name' else b'blkmap 14:1\0')
        elif name == 'icache_status':
            state['cache'] += 1
            return int(case != 'icache-off' and (case != 'icache-recovered' or state['cache'] > 1))
        elif name == pack.observer:
            state['observer'] += 1
            return FAIL if case == 'query-scratch-error' else 0
        elif name == 'do_bootefi_exec':
            check((a, b) == (IMAGE, 0), 'Windows dispatcher did not receive the validated image')
            reached.append('Windows-dispatch'); m.emu_stop()
        return 0
    def hook(addr, name):
        def run(vm, pc, size, _):
            value = result(name, [vm.reg_read(reg) for reg in REG[:4]])
            vm.reg_write(REG[0], value)
            if not reached:
                vm.reg_write(arm.UC_ARM_REG_PC, vm.reg_read(arm.UC_ARM_REG_LR))
        m.hook_add(uc.UC_HOOK_CODE, run, begin=addr, end=addr)
    hooks = ('efi_init_obj_list efi_install_fdt winprobe_install_acpi blkmap_create_ramdisk efi_dp_from_name efi_load_image '
             'efi_handle_protocol efi_disk_get_device_name icache_status invalidate_icache_all icache_enable do_bootefi_exec '
             'efi_unload_image efi_free_pool blkmap_destroy efi_close_event winprobe_remove_acpi __efi_exit_check '
             '__efi_entry_check printf video_sync_all').split()
    for name in hooks + ([pack.observer] if pack.observer else []):
        hook(s[name], name)
    hook(pack.wait, 'wait-after-cleanup')
    try:
        m.emu_start(pack.begin, 0, count=90000)
    except uc.UcError as exc:
        raise ValueError(f'{case} at {m.reg_read(arm.UC_ARM_REG_PC):#x}, calls {events}: {exc}') from exc
    expected = FAILURES.get(case)
    check(stopped == ([expected] if expected else []), f'{case} stop reason {stopped}')
    check(reached == ['firmware-wait' if expected else 'Windows-dispatch'], f'{case} terminal {reached}')
    check(state['efi'] == 0 and state['observer'] == int(pack.observer is not None and not expected), f'{case} observation point')
    return dict(result=reached[0], stop=stopped, calls=[n for n in events if n != pack.observer], cleanup=cleaned)


def run(parent_only):
    proofbytes = (PARENT/'verification.json').read_bytes()
    check(sha(proofbytes) == PARENT_PROOF and sha(PARENT_MAP.read_bytes()) == PARENT_MAP_SHA, 'parent receipts')
    parent = Packed(PARENT, PARENT_MAP, PARENT_SHA)
    cases = ['normal', 'icache-recovered', 'query-scratch-error', *FAILURES]
    baseline = {case: route(parent, case) for case in cases}
    if parent_only:
        return baseline
    proof = json.loads((FIELD/'verification.json').read_bytes())
    new = Packed(FIELD, FIELD/'firmware.nm', proof['sha256'])
    check(new.observer and parent.observer is None, 'expected observation only on successor')
    same = {case: route(new, case) for case in cases}
    check(same == baseline, 'acquisition, cleanup or signed Windows handoff changed')
    media = runpy.run_path(str(ROOT/'windows-desktop/touch-pe/media.py'))
    volume = media['fat_volume'](new.image, new.offset)
    parent_proof = json.loads(proofbytes)
    boot = {n: sha(media['fat_read'](volume, n)) for n in parent_proof['boot_chain']['files']}
    check(boot == parent_proof['boot_chain']['files'], 'Windows boot payload changed')
    with tempfile.TemporaryDirectory(prefix='mocha-mp-route-') as scratch:
        wim = Path(scratch)/'boot.wim'
        media['copy_wim'](volume, wim)
        check(media['sha'](wim) == WIM_SHA and sha(media['wim_file'](wim, '/MochaTriad/AUSTATE.EXE')) == READER_SHA
              and sha(media['wim_file'](wim, '/MochaTriad/Drivers/Audio/MochaAud.sys')) == DRIVER_SHA, 'audio image identity')
    return dict(scope='Linked normal boot path after SD host preparation. EFI, storage setup, observer return and cache responses modeled; stops at original Windows dispatch or WFI.',
                parent_sha256=parent.sha, image_sha256=new.sha, gpt_sha256=DISK_SHA, wim_sha256=WIM_SHA,
                audio_reader_sha256=READER_SHA, stock_audio_sys_sha256=DRIVER_SHA, boot_files=boot,
                default_console=new.console, comparisons=len(cases), packed_arm_runs=2*len(cases), outcomes=same, hardware_run=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent-only', action='store_true')
    args = parser.parse_args()
    print(json.dumps(run(args.parent_only), indent=2))
