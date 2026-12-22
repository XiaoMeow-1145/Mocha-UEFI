#!/usr/bin/python3 -B
"""Match the field NS banner to its boot receipt and replay its linked predicate, offline."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from observer_role import BOOT as DEC5_SHA, BUILD, pinned
from replay import IMAGE, OUT, Packed, REG, LR, PC, SP, STACK, arm, need, uc

HERE = Path(__file__).resolve().parent
SERIES = '-passive-cpu-mp-channel-'
DEC7_SHA = '1a1d90f338ab24e6e1df162c8ee884a364b2a5cd79a8d738361e1759dc910c67'
SCREEN_SHA = '6ac15e4f08677c2c72d5506d167edd7d5eff67c1b2d2aa6f1fc40b48918f72e1'
MC_BASE, CFG0 = 0x70019000, 0x70019070
BANNER = 'CPU is in NS mode'
RESULT = HERE / 'ns-mode.json'


def bind(screen, boot, name, digest, packed, meta):
    link, host = screen['same_session'], boot['host_image']
    need(host['sha256'] == link['host_image_sha256'] == meta['sha256'] == packed.digest,
         'Image mismatch')
    need((link['boot_receipt'], link['boot_receipt_sha256']) == (name, digest), 'Transfer receipt mismatch')
    need(screen['date_local'] == boot['host_start'][:10] == boot['host_end'][:10] and
         boot['preflight']['product'] == 'Mocha' and boot['action']['exit_code'] == 0 and
         boot['action']['host_invocations'] == 1, 'Wrong dated transfer')
    need((HERE.parent / host['path']).resolve() == OUT / IMAGE and host['bytes'] == (OUT / IMAGE).stat().st_size and
         host['media_audit_sha256'] == BUILD and meta['map_sha256'] == packed.map_hash, 'Unmatched build/map')


def cstring(p, addr):
    i = addr - p.base
    need(0 <= i < len(p.head), 'Diagnostic string outside firmware')
    return p.head[i:p.head.index(b'\0', i, i + 64)].decode('ascii')


def replay(p, value):
    entry, probe, output, env = map(p.sym, ('board_late_init', 'tegra_cpu_is_non_secure', 'printf', 'env_set'))
    need(struct.unpack_from('<6I', p.head, probe - p.base) == (
        0xe59f300c, 0xe5930070, 0xf57ff05f, 0xe2000001, 0xe12fff1e, MC_BASE),
        'Unexpected read, barrier or bit test in the packed predicate')
    calls = list(p.calls('board_late_init'))[:3]
    need(calls == [(entry + 4, probe), (entry + 0x18, output), (entry + 0x24, env)], 'Unexpected diagnostic calls')
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(p.base, len(p.head), uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    u.mem_write(p.base, p.head)
    u.mem_map(STACK, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    u.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    u.reg_write(SP, STACK + 4096)
    u.mem_map(MC_BASE, 4096, uc.UC_PROT_READ)
    u.mem_write(CFG0, struct.pack('<I', value))  # Private RAM fixture; no physical mapping.
    reads, lines = [], []

    def observe(m, access, addr, size, data, unused):
        reads.append((m.reg_read(PC), addr, size))

    def capture(m, pc, size, unused):
        need(m.reg_read(LR) == entry + 0x1c, 'Unexpected printf caller')
        lines.append(cstring(p, m.reg_read(REG[0])))
        m.reg_write(REG[0], len(lines[-1]))
        m.reg_write(PC, m.reg_read(LR))

    u.hook_add(uc.UC_HOOK_MEM_READ, observe, begin=MC_BASE, end=MC_BASE + 4095)
    u.hook_add(uc.UC_HOOK_CODE, capture, begin=output, end=output)
    u.emu_start(entry, env, count=32)  # Stop before setting or saving an environment variable.
    need(reads == [(probe + 4, CFG0, 4)] and u.reg_read(PC) == env and u.reg_read(LR) == entry + 0x28,
         'Wrong read or stop point')
    pair = [cstring(p, u.reg_read(r)) for r in REG[:2]]
    need(pair == ['cpu_ns_mode', '1' if value & 1 else ''] and lines == ([BANNER + '\n'] if value & 1 else []),
         'Unexpected diagnostic branch or output')
    return dict(simulated_read=f'0x{value:08x}', printf_arguments=lines, env_set_arguments=pair)


def measure():
    p = Packed(OUT / IMAGE, OUT / 'firmware.nm')
    meta = pinned(OUT / 'verification.json', BUILD)
    s = pinned(HERE.parent / ('2026-12-07' + SERIES + 'efi.json'), SCREEN_SHA)
    for date, digest in (('2026-12-07', DEC7_SHA), ('2026-12-05', DEC5_SHA)):
        name = date + SERIES + 'boot.json'
        boot = pinned(HERE.parent / name, digest)
        if date == '2026-12-07':
            bind(s, boot, name, digest, p, meta)
        else:
            need(boot['host_image']['sha256'] == p.digest, 'Negative control must use the same image')
            try:
                bind(s, boot, name, digest, p, meta)
            except ValueError as e:
                need(str(e) == 'Transfer receipt mismatch', 'Wrong reason for rejecting the other boot')
            else:
                raise ValueError('Wrong boot accepted for the same image')
    lines = s['observed_lines']
    need(lines.count(BANNER) == 1 and lines.index(BANNER) < lines.index('Mocha R7 | CPU firmware inventory before Windows')
         and s['observed']['result'] == 'mp_not_found' and s['reader_interpretation']['mp_methods_called'] is False,
         'Field transcript differs')
    missing = s['outcomes_unobserved_in_this_capture']
    need(all(missing[k] is None for k in ('predecessor_identity_and_contract', 'secondary_core_entry_and_handoff',
                                         'windows_console_reached', 'windows_per_core_scheduling')), 'Review newer field evidence')
    cases = [replay(p, value) for value in (0, 1, 0xabc00000, 0xabc00001, 0xfffffffe, 0xffffffff)]
    return dict(schema='mocha-field-ns-banner/1', image_sha256=p.digest, map_sha256=p.map_hash,
                transfer_sha256=DEC7_SHA, transcription_sha256=SCREEN_SHA, photo_ref=s['photo_refs'][0],
                other_same_image_transfer_rejected=DEC5_SHA, observed_banner=BANNER,
                register='MC_SECURITY_CFG0', register_address=hex(CFG0), mask=1, host_cases=cases,
                field_raw_register_value=None, field_cpu_identity=None, provider_identified=False,
                secondary_entry_observed=False, windows_scheduling_observed=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--verify', action='store_true')
    args = cli.parse_args()
    buf = (json.dumps(measure(), indent=2, sort_keys=True) + '\n').encode('ascii')
    if args.record:
        with RESULT.open('xb') as out:
            out.write(buf)
    else:
        need(RESULT.read_bytes() == buf, 'NS diagnostic receipt differs')
    print('6 diagnostic controls; other same-image transfer rejected; SHA-256', hashlib.sha256(buf).hexdigest())


if __name__ == '__main__':
    main()
