"""Bind the 12/9 transfer to its published ARM tables and its own Windows 15035 HAL."""
from copy import copy
from hashlib import file_digest
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
TRIAD = Path(__file__).resolve().parents[1]
ROOT = TRIAD.parent
BOOT = '2026-12-09T132337+0800-audio-live-1-boot.json'
BOOT_SHA = 'b67c50dfe99cefee8f0393c07aa2c1b93dbd0e58a88a368c998e62c57bc58ba4'
IMAGE_SHA = '95a10beb0191a88a612728b3847c22c90784f9a116efc8ad4de3fa10cf305d89'
WIM_SHA = '2c1094ebb5de29f41d0a6f1c9472d25c914c5819ba89236897bf7b7aab768100'
HAL_SHA = '0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc'
TOPOLOGY_SHA = '3324681a54f63a0dcf4e1ef087387bf7f4967907558a1533d426a69c2c012f2c'
HAL_PATH = 'Windows/System32/hal.dll'

# The replay helpers have script-local imports. Leave the caller's search order intact.
_path = sys.path[:]
try:
    sys.path[:0] = [str(TRIAD/'cpu-mp-field'), str(TRIAD/'audio-split-readiness'),
                    str(ROOT/'windows-desktop/touch-pe')]
    import publish_query as q
    from publisher import walk_page
    import media
    decode_madt = runpy.run_path(str(TRIAD/'cpu-mp-topology/check.py'))['madt']
finally:
    sys.path[:] = _path


def firmware(image, audit, host):
    fw = q.fw
    meta = q.pinned(fw.OUT/'verification.json', audit['source_receipt_sha256'])
    source = fw.OUT/fw.IMAGE
    parent = fw.Packed(source, fw.OUT/'firmware.nm')  # Its GPT pin belongs to the 12/7 image only.
    layout = audit['layout']
    lo, hi = layout['disk_offset'], layout['suffix_offset']
    q.need(meta['layout'] == layout and audit['source_image'] == source.name and
           parent.digest == meta['sha256'] == audit['source_image_sha256'] and
           parent.map_hash == meta['map_sha256'] and parent.gpt_hash == audit['source_gpt_sha256'] and
           lo == parent.disk_offset and hi-lo == layout['disk_bytes'] == parent.hi-parent.lo, 'Wrong parent or map')
    with fw.regular(image).open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        q.need(len(b) == layout['image_bytes'] == host['bytes'] == audit['bytes'] and
               q.sha(b) == IMAGE_SHA == host['sha256'] == audit['sha256'], 'Transfer/image mismatch')
        prefix, suffix = b[:lo], b[hi:]
        with source.open('rb') as prev:
            q.need(prev.read(lo) == prefix, 'Different bytes before the RAM disk')
            prev.seek(hi)
            q.need(prev.read() == suffix, 'Different bytes after the RAM disk')
        q.need(q.sha(prefix) == layout['prefix_sha256'] and q.sha(suffix) == layout['suffix_sha256'] and
               q.sha(memoryview(b)[lo:hi]) == audit['gpt_sha256'] != parent.gpt_hash, 'Firmware/GPT identity')
    p = copy(parent)  # Reuse its authenticated symbol addresses; run the sent image's own exterior.
    p.head, p.tail = prefix[layout['page_bytes']:], suffix[:layout['dtb_offset']-hi]
    q.need((p.head, p.tail) == (parent.head, parent.tail), 'Guest instruction bytes differ')
    p.digest, p.gpt_hash = IMAGE_SHA, audit['gpt_sha256']
    tree = q.device_tree(image, p, layout)
    madt_hash, = {s['madt_sha256'] for s in meta['passive_acpi_control_replay'] if s['installed']}
    j = q.Joined(p, 'gop_only', tree, madt_hash)
    stages = j.run_to_dispatch(*(p.one_call('__wrap_main_loop', name) for name in ('efi_init_obj_list', 'do_bootefi_exec')))
    page, park, apic = j.stage_data['windows_dispatch']
    _, tables = walk_page(page, q.TABLE)
    ns = q.pinned(TRIAD/'cpu-mp-topology/receipt.json', TOPOLOGY_SHA)['host_aml']
    q.need(apic == tables['APIC'] and all(q.sha(tables[k]) == ns[k.lower()+'_sha256'] for k in ('DSDT', 'SSDT')),
           'Different MADT or AML namespace')
    m = decode_madt(apic, ns['processor_devices'])
    f = tables['FACP']
    flags, = struct.unpack_from('<H', f, 129)  # ACPI 5.1: little-endian UINT16, not the flags at 112.
    q.need((len(f), q.u32(f, 4), f[8], f[131], sum(f) % 256, flags) == (268, 268, 5, 1, 0, 0), 'FADT layout/flags')
    return dict(firmware=dict(parent_image_sha256=parent.digest, parent_audit_sha256=audit['source_receipt_sha256'],
                              parent_gpt_sha256=parent.gpt_hash, field_gpt_sha256=p.gpt_hash, map_sha256=p.map_hash,
                              layout=layout, exterior_byte_equal=True, dtb_sha256=q.sha(tree),
                              modeled_stages=stages['observations'], acpi_page_sha256=q.sha(page)),
                madt_hex=apic.hex(), fadt_hex=f.hex(), fadt=dict(bytes=len(f), revision=f[8], minor_revision=f[131], sha256=q.sha(f),
                    checksum_mod_256=sum(f) % 256, arm_boot_flags_offset=129, arm_boot_flags_raw=f[129:131].hex(),
                    arm_boot_flags=flags, psci_compliant=bool(flags & 1), psci_use_hvc=bool(flags & 2)),
                madt={k: m[k] for k in ('sha256', 'bytes', 'revision', 'checksum_mod_256', 'gicc', 'gicd', 'secondary_gicc_entries')},
                parking=dict(modeled_address=hex(q.BOX), source='host EFI allocator fixture, not a device address',
                             efi_memory_type=stages['page_types'][1], bytes=len(park), sha256=q.sha(park),
                             cpu_id=hex(q.u32(park, 0)), jumping_address=hex(q.u64(park, 8))))


def field_inputs():
    """Return JSON-ready evidence and raw (not PE-mapped) hal.dll, without staging files."""
    boot = q.pinned(TRIAD/BOOT, BOOT_SHA)
    host, action = boot['host_image'], boot['action']
    q.need(action['host_invocations'] == 1 and action['exit_code'] == 0 and action['sending_acknowledged'] and
           action['booting_acknowledged'], 'Not a successful send/boot acknowledgement')
    image = (TRIAD/host['path']).resolve(strict=True)
    audit = q.pinned(TRIAD/host['media_audit'], host['media_audit_sha256'])
    q.need(image.name == audit['image'], 'Wrong release image')
    evidence = firmware(image, audit, host)
    volume = media.fat_volume(image, audit['layout']['disk_offset'])
    with os.fdopen(os.memfd_create('mocha-field-15035-wim'), 'w+b') as wim:
        media.run('mcopy', '-i', volume, '::/sources/boot.wim', '-', stdout=wim)
        q.need(wim.tell() == audit['wim_bytes'], 'Embedded WIM size')
        wim.seek(0)
        q.need(file_digest(wim, 'sha256').hexdigest() == WIM_SHA == audit['wim_sha256'], 'Embedded WIM digest')
        wim.seek(0)
        hdr = wim.read(128)
        q.need(hdr[:8] == b'MSWIM\0\0\0' and q.u32(hdr, 120) == 1, 'Wrong WIM boot index')
        # wimlib-imagex requires a named WIM. Like audio-channel-backend/audit.py,
        # inherit the anonymous fd into 7z and request only this member on stdout.
        fd = wim.fileno()
        hal = subprocess.run(['/usr/bin/7z', 'x', '-twim', '-so', f'/proc/self/fd/{fd}', HAL_PATH],
                             pass_fds=(fd,), capture_output=True, check=True).stdout
    q.need(media.digest(hal) == HAL_SHA, 'Embedded HAL digest')
    evidence.update(transfer_receipt=BOOT, transfer_sha256=BOOT_SHA, media_audit_sha256=host['media_audit_sha256'],
                    image=image.relative_to(ROOT).as_posix(), image_sha256=IMAGE_SHA, image_bytes=host['bytes'],
                    wim_sha256=WIM_SHA, wim_index=audit['wim_index'], hal_path=HAL_PATH, hal_sha256=HAL_SHA,
                    hal_bytes=len(hal), field_observation=dict(device_acpi_readback=None, device_parked_address=None,
                    secondary_core_entry_and_handoff=None, windows_per_core_scheduling=None))
    return evidence, hal
