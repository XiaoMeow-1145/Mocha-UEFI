#!/usr/bin/env python3
"""Rebuild twice, compare the delivered file, execute it, emit a deterministic report."""
import argparse
from dataclasses import dataclass
import json
import sys

import pefile
import unicorn
from build import HERE, IMAGE, build, require, sha
from harness import execute, row, SUCCESS, INVALID, UNSUPPORTED, DEVICE, NOT_FOUND

REPORT = HERE / 'report.json'
BASES = (0x01000000, 0x381a0000)  # Both synthetic; exercise HIGHLOW, never device addresses.
LOC = ['GOP', 'MP']
COUNT = LOC + ['count']
WHO = COUNT + ['who']


@dataclass
class Case:
    name: str
    cfg: dict
    trace: list
    result: str | None
    status: int


def infos(n, who=True):
    return (WHO if who else COUNT) + [f'info:{i}' for i in range(n)]


def cases():
    yield Case('four_normal', {}, infos(4), 'complete', SUCCESS)
    yield Case('nonzero_bsp_mixed_status', dict(self=2, enabled=3, flags={0:6, 1:4, 2:7, 3:2}),
               infos(4), 'complete', SUCCESS)
    yield Case('one_bsp_only', dict(total=1, enabled=1), infos(1), 'complete', SUCCESS)
    yield Case('gop_ok_mp_not_found', {'MP':NOT_FOUND}, LOC, 'mp_not_found', NOT_FOUND)
    yield Case('neither_protocol', {'GOP':NOT_FOUND, 'MP':NOT_FOUND}, LOC, 'mp_not_found_no_control', NOT_FOUND)
    yield Case('mp_locate_device_error', {'MP':DEVICE}, LOC, 'mp_locate_failed', DEVICE)
    yield Case('mp_locate_warning', {'MP':1}, LOC, 'mp_locate_failed', DEVICE)
    yield Case('mp_success_null', dict(null_iface='MP'), LOC, 'mp_null_interface', DEVICE)
    yield Case('gop_not_found_mp_ok', {'GOP':NOT_FOUND}, infos(4), 'partial', DEVICE)
    yield Case('gop_success_null', dict(null_iface='GOP'), infos(4), 'partial', DEVICE)
    yield Case('count_method_missing', dict(fault='no_count'), LOC, 'count_method_missing', UNSUPPORTED)
    yield Case('count_device_error', dict(count_status=DEVICE), COUNT, 'count_failed', DEVICE)
    yield Case('unexpected_count_warning', dict(count_status=1), COUNT, 'count_failed', DEVICE)
    for name, total, en in [('zero_total',0,0), ('zero_enabled',4,0), ('too_many_enabled',3,4)]:
        yield Case(name, dict(total=total, enabled=en), COUNT, 'invalid_counts', DEVICE)
    yield Case('partial_row_then_continue', dict(info_errors={1:NOT_FOUND, 2:DEVICE}), infos(4), 'partial', DEVICE)
    yield Case('impossible_even_with_unread_rows', dict(info_errors={1:DEVICE}, flags={3:4}),
               infos(4), 'inconsistent', DEVICE)
    yield Case('no_readable_rows', dict(info_errors={i:DEVICE for i in range(4)}), infos(4), 'partial', DEVICE)
    yield Case('caller_row_failed', dict(info_errors={0:DEVICE}), infos(4), 'partial', DEVICE)
    yield Case('info_method_missing', dict(fault='no_info'), WHO, 'info_method_missing', UNSUPPORTED)
    yield Case('who_method_missing', dict(fault='no_who'), infos(4, who=False), 'partial', DEVICE)
    yield Case('who_failed', dict(who_status=DEVICE), infos(4), 'partial', DEVICE)
    yield Case('who_out_of_range', dict(self=4), infos(4), 'inconsistent', DEVICE)
    yield Case('caller_not_bsp', dict(self=3), infos(4), 'inconsistent', DEVICE)
    yield Case('duplicate_bsp', dict(flags={1:7}), infos(4), 'inconsistent', DEVICE)
    yield Case('no_bsp', dict(flags={0:6}), infos(4), 'inconsistent', DEVICE)
    yield Case('disabled_bsp', dict(flags={0:5}, enabled=3), infos(4), 'inconsistent', DEVICE)
    yield Case('enabled_count_mismatch', dict(flags={3:4}), infos(4), 'inconsistent', DEVICE)
    yield Case('reserved_flag', dict(flags={3:0x80000006}), infos(4), 'inconsistent', DEVICE)
    yield Case('duplicate_processor_id', dict(ids={3:0x1234567800000000}), infos(4), 'inconsistent', DEVICE)
    yield Case('exact_cap', dict(total=16, enabled=16), infos(16), 'complete', SUCCESS)
    yield Case('just_over_cap_caller_unseen', dict(total=17, enabled=17, self=16, flags={0:6}),
               infos(16), 'partial', DEVICE)
    yield Case('UINTN_MAX_bounded', dict(total=0xffffffff, enabled=0xffffffff), infos(16), 'partial', DEVICE)
    for fault in ('no_st', 'short_st', 'st_signature'):
        yield Case(fault, dict(fault=fault), [], None, INVALID)
    for fault in ('no_bs', 'short_bs', 'bs_signature', 'no_locate', 'no_console', 'no_output_method'):
        yield Case(fault, dict(fault=fault), [], None, UNSUPPORTED)
    yield Case('console_failed_on_first_line', dict(out_error_at=1), [], None, DEVICE)
    yield Case('console_failed_after_gop', dict(out_error_at=2), ['GOP'], None, DEVICE)


def fields(line):
    pairs = [word.split('=', 1) for word in line.split()[1:]]
    values = dict(pairs)
    require(len(values) == len(pairs), 'duplicate key in console record')
    return values


def h(n):
    return f'0x{n:08x}'


def check(c, r):
    cfg = c.cfg
    require(r['rc'] == c.status and r['calls'] == c.trace and r['forbidden_calls'] == 0,
            (c.name, r['rc'], r['calls']))
    start = 'begin schema=mp-query/1 phase=pre-ebs r6_binding=none'
    lines = r['console']
    if c.result is None:
        delivered = [start] if cfg.get('out_error_at') == 2 else []
        require(lines == delivered and r['output_calls'] == cfg.get('out_error_at', 0), c.name)
        return
    require(lines[0] == start and lines[-1] == f'end result={c.result} rc={h(c.status)}', c.name)
    expected = []
    for name in ('GOP', 'MP'):
        s = cfg.get(name, 0)
        iface = 'unknown' if s else 'null' if cfg.get('null_iface') == name else 'present'
        expected.append(('locate', dict(name=name, status=h(s), interface=iface)))
    total, enabled = cfg.get('total',4), cfg.get('enabled',4)
    if 'count' in c.trace:
        s = cfg.get('count_status',0)
        f = dict(status=h(s))
        if s == 0:
            f.update(total=h(total), enabled=h(enabled))
        expected.append(('count', f))
    caller, who = cfg.get('self',0), cfg.get('who_status',0)
    if 'who' in c.trace:
        f = dict(status=h(who))
        if who == 0:
            f.update(handle=h(caller), range='valid' if caller < total else 'invalid')
        expected.append(('who', f))
    elif cfg.get('fault') == 'no_who':
        expected.append(('who', dict(method='unavailable')))
    # Independently check each delivered scalar. Failed calls must NOT have output fields.
    ok, bsps, en, caller_bsp = 0, 0, 0, 'unknown'
    handles = [int(x[5:]) for x in c.trace if x.startswith('info:')]
    for i in handles:
        status = cfg.get('info_errors', {}).get(i, 0)
        f = dict(handle=h(i), status=h(status))
        if status == 0:
            ident, bits, (pkg, core, thread) = row(cfg, i)
            bsp, enabled_bit, health = (int(bool(bits & (1 << n))) for n in range(3))
            f.update(id=f'0x{ident:016x}', flags=h(bits), bsp=str(bsp), enabled=str(enabled_bit),
                     healthy=str(health), package=h(pkg), core=h(core), thread=h(thread))
            ok, bsps, en = ok+1, bsps+bsp, en+enabled_bit
            if 'who' in c.trace and who == 0 and caller == i:
                caller_bsp = 'yes' if bsp else 'no'
        expected.append(('info', f))
    if handles:
        expected.append(('summary', dict(queried=h(len(handles)), read=h(ok), enabled_seen=h(en),
                                         bsp_seen=h(bsps), truncated=str(int(total > len(handles))),
                                         caller_bsp=caller_bsp)))
    actual = [(line.split(' ',1)[0], fields(line)) for line in lines[1:-1]]
    require(expected == actual and r['output_calls'] == len(lines), (c.name, actual, expected))


def report():
    shipped = IMAGE.read_bytes()
    first, meta = build()
    second, meta2 = build()
    require(first == second == shipped and meta == meta2, 'rebuilds/delivered PE differ')
    results = []
    for c in cases():
        r = execute(shipped, BASES[0], c.cfg)
        check(c, r)
        require(r == execute(shipped, BASES[1], c.cfg), f'{c.name}: relocation changed results')
        results.append(dict(case=c.name, efi_return=h(r['rc']), result=c.result, query_calls=r['calls'],
                            output_calls=r['output_calls'], forbidden_calls=r['forbidden_calls'],
                            console=r['console']))
    return dict(schema='mp-query-host-evidence/1',
                evidence='Execution of the delivered ARM32 PE in Unicorn with synthetic EFI tables; NOT a firmware session.',
                r6_runtime_observation=None, r6_current_session_binding=None,
                not_tested=['real firmware loader', 'actual R6 GOP/MP availability', 'AP execution or handoff',
                            'Windows SMP', 'on-device storage or variables'],
                artifact=dict(file=IMAGE.name, **meta, byte_identical_clean_rebuilds=2),
                sources_sha256={f:sha((HERE/f).read_bytes()) for f in
                                ('efi_abi.h', 'query.c', 'entry.S', 'image.ld', 'build.py', 'harness.py', 'verify.py')},
                host=dict(python=sys.version.split()[0], unicorn=unicorn.__version__, pefile=pefile.__version__),
                model=dict(load_bases=[hex(b) for b in BASES], processor_query_cap=16,
                           per_run_instruction_budget=350000, cases=len(results),
                           arm_invocations=len(results)*len(BASES), forbidden_calls=sum(r['forbidden_calls'] for r in results),
                           allowed_firmware_calls=['ConOut.OutputString', 'LocateProtocol(GOP, NULL)',
                                                   'LocateProtocol(MP, NULL)', 'GetNumberOfProcessors',
                                                   'WhoAmI', 'GetProcessorInfo']),
                cases=results)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--record', action='store_true', help='replace only report.json in this development directory')
    args = p.parse_args()
    text = json.dumps(report(), ensure_ascii=False, indent=2) + '\n'
    if args.record:
        REPORT.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
