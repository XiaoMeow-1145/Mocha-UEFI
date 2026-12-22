#!/usr/bin/python3
"""Offline Mocha 15035 SPB request ABI, shipped completion path and ownership examples.

Only the unlinked COFF probe uses real WDK wrappers. The executable is a native
host fixture with stand-ins; neither the Windows object nor any PE is executed.
"""
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

sys.dont_write_bytecode = True
import pefile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[2]
KIT = ROOT / '.deps/wdk-rs5'
KMDF = ROOT / 'touch/vhf/.build/kmdf-1.21'
VERSION = '10.0.17763.0'
CC = ROOT / 'desktop/.build/tools/usr/bin/clang-18'
CC_SHA = '8ef402d453d1ba4902e4ee0f0f847f6cfa01400c95aa43c24e97818b9c0e3f45'
MANIFESTS = {KIT: 'f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f',
             KMDF: 'adba3c41dd120ddd193e60054b629c7a065de2e62ec9276f5d912788fabcc8c5'}
WIM = ROOT / 'build/windows-triad-r7/media/pe1/boot.wim'
WIM_SHA = '51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561'
WIM_USR = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
# This standalone R7 WIM is NOT the nested field WIM. Require identical component
# hashes to the independent field readback without opening or changing firmware.
FIELD = ROOT / 'triad-r7/gpu-smps45-state/receipt.json'
FIELD_SHA = '938c29d0dd21e4877c70c02d25cf66db37ec4c266e3d46fcfb6e9d26cf9aa458'
FIELD_WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
DRIVERS = {'SpbCx.sys': ('00afa31292af4e12d2de7776e8d9c0aed86d2fb1c80d0af9c79a95f0494bece2', [10, 0, 15035, 0]),
           'Wdf01000.sys': ('13b08670a1161079ff2e900bdd07c9d2deabeb7d26110bc650a4106a90ccd54e', [1, 21, 15035, 0])}
SLOTS = {'WdfRequestMarkCancelableEx': 393, 'WdfRequestUnmarkCancelable': 256,
         'WdfRequestSetInformation': 275, 'SpbRequestComplete': 11,
         'WdfRequestGetInformation': 276, 'WdfRequestComplete': 263}
CANCELLED, IO_ERROR, IO_TIMEOUT, INVALID = 0xc0000120, 0xc0000185, 0xc00000b5, 0xc0000010


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path, expected):
    need(path.is_file() and not path.is_symlink(), 'expected frozen regular file: ' + str(path))
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    need(actual == expected, 'changed input: ' + str(path))
    return actual


# The input is an opaque request already in the controller's ownership. No
# EvtIo/DriverEntry is registered. Other failures flag violated preconditions;
# they are not permission to complete or pretend a callback has been scheduled.
PROBE = r'''
#ifdef STUDY_HOST
#include <stdint.h>
typedef void *WDFREQUEST;
typedef void *SPBREQUEST;
typedef int32_t NTSTATUS;
typedef uint32_t ULONG_PTR;
typedef void (*PFN_WDF_REQUEST_CANCEL)(WDFREQUEST);
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_CANCELLED ((NTSTATUS)UINT32_C(0xc0000120))
NTSTATUS WdfRequestMarkCancelableEx(WDFREQUEST, PFN_WDF_REQUEST_CANCEL);
NTSTATUS WdfRequestUnmarkCancelable(WDFREQUEST);
void WdfRequestSetInformation(WDFREQUEST, ULONG_PTR);
void SpbRequestComplete(SPBREQUEST, NTSTATUS);
#else
#include <ntddk.h>
#include <wdf.h>
#include <spbcx.h>
_Static_assert(sizeof(void*) == 4 && sizeof(ULONG_PTR) == 4 && sizeof(NTSTATUS) == 4, "ARM32 widths");
_Static_assert(WdfFunctionTableNumEntries == 448 && SpbFunctionTableNumEntries == 13, "tables");
_Static_assert(WdfRequestMarkCancelableExTableIndex == 393 && WdfRequestUnmarkCancelableTableIndex == 256, "cancel");
_Static_assert(WdfRequestSetInformationTableIndex == 275 && SpbRequestCompleteTableIndex == 11, "finish");
_Static_assert(WdfRequestGetInformationTableIndex == 276 && WdfRequestCompleteTableIndex == 263, "class use");
_Static_assert(FIELD_OFFSET(IRP, IoStatus.Information) == 0x1c && FIELD_OFFSET(IRP, Cancel) == 0x24, "IRP");
_Static_assert(FIELD_OFFSET(MDL, ByteCount) == 0x14 && FIELD_OFFSET(MDL, Next) == 0, "MDL");
_Static_assert(FIELD_OFFSET(SPB_REQUEST_PARAMETERS, Length) == 16 && FIELD_OFFSET(SPB_REQUEST_PARAMETERS, SequenceTransferCount) == 20, "sequence");
_Static_assert((ULONG)STATUS_CANCELLED == 0xc0000120u, "cancel status");
#endif

__attribute__((noinline)) void StudyFinishOwned(SPBREQUEST r, NTSTATUS status, ULONG_PTR bytes)
{
    WdfRequestSetInformation((WDFREQUEST)r, bytes);
    SpbRequestComplete(r, status);
}

int StudyArm(SPBREQUEST r, PFN_WDF_REQUEST_CANCEL cancel)
{
    NTSTATUS s = WdfRequestMarkCancelableEx((WDFREQUEST)r, cancel);
    if (s == STATUS_SUCCESS) return 1;
    if (s != STATUS_CANCELLED) return -1;
    /* This example marks before starting a transfer: zero bytes, no callback. */
    StudyFinishOwned(r, s, 0);
    return 0;
}

int StudyTryFinish(SPBREQUEST r, NTSTATUS status, ULONG_PTR bytes)
{
    NTSTATUS s = WdfRequestUnmarkCancelable((WDFREQUEST)r);
    if (s == STATUS_CANCELLED) return 0;  /* No further request access here. */
    if (s != STATUS_SUCCESS) return -1;
    StudyFinishOwned(r, status, bytes);
    return 1;
}
'''


def obj_evidence(raw):
    machine, sections, stamp, symbols, entries = struct.unpack_from('<HHIII', raw)
    need((machine, stamp) == (0x1c4, 0), 'expected reproducible ARMNT COFF')
    by_index = {}
    for i in range(sections):
        section = 20 + 40*i
        count, data = struct.unpack_from('<II', raw, section+16)
        flags, = struct.unpack_from('<I', raw, section+36)
        need(not (count and flags & 0x80000000), 'probe owns persistent writable data')
        by_index[i+1] = raw[data:data+count]
    strings = raw[symbols+18*entries:]
    imports, funcs, i = set(), {}, 0
    while i < entries:
        name, value, sec, typ, storage, aux = struct.unpack_from('<8sIhHBB', raw, symbols+18*i)
        if storage == 2:
            if name[:4] == bytes(4):
                name = strings[int.from_bytes(name[4:], 'little'):].split(b'\0', 1)[0]
            label = name.rstrip(b'\0').decode('ascii')
            if sec == 0:
                imports.add(label)
            elif typ == 0x20 and sec > 0:
                funcs[label] = (sec, value)
        i += aux + 1
    need(imports == {'SpbFunctions', 'SpbDriverGlobals', 'WdfFunctions_01021', 'WdfDriverGlobals'}, 'wrong probe dependencies')
    expect = {'StudyArm': [393], 'StudyTryFinish': [256], 'StudyFinishOwned': [275, 11]}
    need(funcs.keys() == expect.keys(), 'unexpected code exports/driver entry')
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    for name, (sec, start) in funcs.items():
        end = min((off for s, off in funcs.values() if s == sec and off > start), default=len(by_index[sec]))
        indices = []
        for ins in cs.disasm(by_index[sec][start:end], start):
            if ins.mnemonic.removesuffix('.w') != 'ldr' or len(ins.operands) != 2:
                continue
            src = ins.operands[1]
            from capstone.arm import ARM_OP_MEM
            if src.type == ARM_OP_MEM and src.mem.disp in {i*4 for i in SLOTS.values()}:
                indices.append(src.mem.disp//4)
        need(indices == expect[name], f'{name}: expected slot loads {expect[name]}, got {indices}')
    return {'coff_machine': 'ARMNT/0x01c4', 'object_bytes': len(raw), 'object_sha256': sha(raw),
            'undefined': sorted(imports), 'decoded_slot_loads_in_order': expect}


def compile_probe(w):
    pin(CC.resolve(), CC_SHA)
    dirs = [KIT/'Include'/VERSION/sub for sub in ('km', 'shared', 'km/crt', 'km/spb/1.0')]
    dirs += [KIT/'VC/14.15.26726/include', KMDF/'Include/wdf/kmdf/1.21']
    roots = [{'type': 'directory', 'name': str(d), 'contents': [
        {'type': 'file', 'name': f.name, 'external-contents': str(f)} for f in sorted(d.iterdir()) if f.is_file()]}
        for d in dirs]
    (w/'vfs.json').write_text(json.dumps({'version': 0, 'case-sensitive': False, 'roots': roots}))
    src = w/'study.c'
    src.write_text(PROBE, encoding='ascii')
    flags = ['--target=thumbv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
             '-mno-incremental-linker-compatible', '-fms-extensions', '-fms-compatibility-version=19.15',
             '-D_ARM_=1', '-D_KERNEL_MODE=1', '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION=0x0a000003',
             '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=21', '-ffreestanding', '-std=c11', '-O2',
             '-fno-optimize-sibling-calls', '-Wall', '-Wextra', '-Werror', '-ivfsoverlay', 'vfs.json',
             *[arg for d in dirs for arg in ('-isystem', str(d))]]
    for name in ('first', 'repeat'):
        subprocess.run([CC, *flags, '-MD', '-MF', 'study.d', '-c', 'study.c', '-o', name+'.obj'], cwd=w, check=True)
    raw = (w/'first.obj').read_bytes()
    need(raw == (w/'repeat.obj').read_bytes(), 'non-reproducible ARM32 probe')
    manifest = {}
    for root, digest in MANIFESTS.items():
        pin(root/'manifest.json', digest)
        entries = json.loads((root/'manifest.json').read_bytes())
        manifest[root] = entries['files'] if root == KIT else entries
    deps = (w/'study.d').read_text().partition(':')[2].replace('\\\n', ' ')
    headers = {(w / p).resolve() for p in shlex.split(deps)}
    headers.remove(src)
    used = {}
    for p in sorted(headers):
        root, = [root for root in manifest if p.is_relative_to(root)]
        used[p.relative_to(ROOT).as_posix()] = pin(p, manifest[root][p.relative_to(root).as_posix()]['sha256'])
    required = {'wdf.h', 'wdfrequest.h', 'wdffuncenum.h', 'spb.h', 'spbcx.h', 'spbfuncenum.h', 'ntddk.h', 'wdm.h'}
    critical = {p: h for p, h in used.items() if Path(p).name in required}
    need({Path(p).name for p in critical} == required, 'required real headers absent')
    return {**obj_evidence(raw), 'reproduced': True, 'target': 'thumbv7-pc-windows-msvc',
            'kit': VERSION, 'ntddi': '0x0a000003', 'kmdf': '1.21', 'spbcx': '1.0', 'clang_sha256': CC_SHA,
            'transitive_headers_checked': len(used), 'critical_headers_sha256': critical,
            'manifests_sha256': {str(k.relative_to(ROOT)/'manifest.json'): v for k, v in MANIFESTS.items()}}


# No callback is registered with an OS. Mode 3 explicitly schedules the mock
# callback AFTER an unmark returns CANCELLED; mode 1 can observe the losing path
# alone. Abort on a post-terminal touch, duplicate write or completion without
# first setting the information for this request.
HOST = r'''
#define STUDY_HOST 1
#include "study.c"
#include <stdio.h>
#include <stdlib.h>
static unsigned mark_status, unmark_status, info_set, completed;
static char token;
static void cancel_id(WDFREQUEST r) { (void)r; abort(); }
static void live(void *r) { if (completed || r != &token) abort(); }
NTSTATUS WdfRequestMarkCancelableEx(WDFREQUEST r, PFN_WDF_REQUEST_CANCEL cb) {
    live(r); if (cb != cancel_id) abort(); printf(" M"); return (NTSTATUS)mark_status;
}
NTSTATUS WdfRequestUnmarkCancelable(WDFREQUEST r) { live(r); printf(" U"); return (NTSTATUS)unmark_status; }
void WdfRequestSetInformation(WDFREQUEST r, ULONG_PTR n) {
    live(r); if (info_set++) abort(); printf(" I:%u", (unsigned)n);
}
void SpbRequestComplete(SPBREQUEST r, NTSTATUS s) {
    live(r); if (info_set != 1) abort(); completed = 1; printf(" C:%08x", (unsigned)s);
}
int main(void) {
    unsigned mode, status, count;
    while (scanf("%u %x %x %x %u", &mode, &mark_status, &unmark_status, &status, &count) == 5) {
        info_set = completed = 0;
        int arm = StudyArm(&token, cancel_id); printf(" a:%d", arm);
        if (arm == 1 && (mode == 1 || mode == 3)) {
            int won = StudyTryFinish(&token, (NTSTATUS)status, count); printf(" u:%d", won);
            if (won == 0 && mode == 3) StudyFinishOwned(&token, STATUS_CANCELLED, count);
        } else if (arm == 1 && mode == 2) {
            StudyFinishOwned(&token, STATUS_CANCELLED, count);
        }
        puts("");
    }
    return ferror(stdin) || ferror(stdout);
}
'''


def synthetic(w):
    (w/'mock.c').write_text(HOST, encoding='ascii')
    subprocess.run(['/usr/bin/cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', 'mock.c', '-o', 'mock'], cwd=w, check=True)
    inputs, traces, groups = [], [], {}

    def row(group, mode, mark, unmark, status, count, trace):
        inputs.append(f'{mode} {mark:x} {unmark:x} {status:x} {count}\n')
        traces.append(trace)
        groups[group] = groups.get(group, 0) + 1

    def terminal(n, status):
        return f'I:{n} C:{status:08x}'

    row('armed_only', 0, 0, 0, 0, 0, 'M a:1')
    row('already_cancelled_before_start', 1, CANCELLED, 0, 0, 0, 'M '+terminal(0, CANCELLED)+' a:0')
    row('unexpected_mark_status', 1, INVALID, 0, 0, 0, 'M a:-1')
    row('unexpected_unmark_status', 1, 0, INVALID, 0, 0, 'M a:1 U u:-1')
    row('full_normal_sequence', 1, 0, 0, 0, 2, 'M a:1 U '+terminal(2, 0)+' u:1')
    for tx, rx in ((0, 0), (1, 0), (1, 1)):
        n = tx + rx  # Supplied evidence in this ordered 1-byte TX + 1-byte RX example.
        for status in (IO_ERROR, IO_TIMEOUT):
            row('failed_or_timed_out', 1, 0, 0, status, n, 'M a:1 U '+terminal(n, status)+' u:1')
        row('cancel_callback_owns', 2, 0, 0, CANCELLED, n, 'M a:1 '+terminal(n, CANCELLED))
        row('unmark_lost_no_request_touch', 1, 0, CANCELLED, IO_TIMEOUT, n, 'M a:1 U u:0')
        row('unmark_lost_then_callback', 3, 0, CANCELLED, IO_TIMEOUT, n, 'M a:1 U u:0 '+terminal(n, CANCELLED))
    out = subprocess.run([w/'mock'], cwd=w, input=''.join(inputs), text=True, check=True, capture_output=True)
    actual = [line.strip() for line in out.stdout.splitlines()]
    need(actual == traces and not out.stderr, 'host-shim trace mismatch: '+repr(actual))
    return {'kind': 'native host stand-ins, same three study functions as ARMNT compile',
            'cases': len(actual), 'groups': groups, 'full_success': 'M a:1 U I:2 C:00000000 u:1',
            'partial_timeout': 'M a:1 U I:1 C:c00000b5 u:1',
            'pre_cancel': actual[1], 'unmark_cancelled_alone': 'M a:1 U u:0',
            'unmark_cancelled_then_callback_partial': 'M a:1 U u:0 I:1 C:c0000120',
            'trace_key': 'M=MarkCancelableEx U=UnmarkCancelable I=SetInformation C=SpbRequestComplete; a/u are study return values',
            'trace_sha256': sha(('\n'.join(actual)+'\n').encode())}


def instructions(pe, details):
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for rva, instructions_at_rva in details:
        off = rva
        for expected in instructions_at_rva.split('; '):
            section = pe.get_section_by_rva(off)
            need(section is not None and section.Characteristics & 0x20000000, 'not code: '+hex(off))
            ins = next(cs.disasm(pe.get_data(off, 4), off, count=1), None)
            actual = None if ins is None else (ins.mnemonic.removesuffix('.w')+' '+ins.op_str).strip()
            need(actual == expected, f'{off:#x}: expected {expected}, decoded {actual}')
            off += ins.size


def spb_runtime(pe):
    base = pe.OPTIONAL_HEADER.ImageBase
    size, lib, major, minor, build, n, wdf_table, _ = struct.unpack('<8I', pe.get_data(0xa000, 32))
    need((size, major, minor, build, n, wdf_table-base) == (32, 1, 15, 0, 444, 0xa194)
         and pe.get_data(lib-base, 24) == 'KmdfLibrary\0'.encode('utf-16le'), 'changed SPB KMDF binding')
    table = 0xa028
    need(struct.unpack('<II', pe.get_data(table-8, 8)) == (60, 13), 'SPB table framing')
    need([pe.get_dword_at_rva(table+4*i)-base for i in (9, 11)] == [0x78f1, 0x7a9d], 'not expected class dispatch table')
    need(pe.get_dword_at_rva(0x1e78) == base+table-8 and pe.get_dword_at_rva(0x7c3c) == wdf_table, 'SPB table references')
    instructions(pe, [
        (0x1e16, 'ldr r3, [pc, #0x60]; ldr r0, [r4, #0x14]; movs r2, #0x34; add r1, r3, #8; bl #0x1160'),
        (0x6b60, 'add sl, r5, #0x38'), (0x6b74, 'str sl, [sp]; bl #0x6bd0'),
        (0x6b82, 'ldr r3, [r5, #0x3c]; adds r7, r7, #1; ldr r4, [sp, #0x10]; adds r3, r3, #1; str r3, [r5, #0x3c]'),
        (0x6b94, 'cmp r7, r6; blo #0x6b66'),
        (0x6cf2, 'ldr r3, [r2, #0x14]; ldr r2, [r2]; add sb, r3; cmp r2, #0; bne #0x6cf2'),
        (0x6cfc, 'ldr r2, [sp, #0x48]; ldr r3, [r2]; add r1, r3, sb; cmp r1, r3; blo #0x6d1c; movs r4, #0; movs r3, #0x10; str r1, [r2]'),
        (0x7994, 'ldr r3, [r0, #0x38]; str r3, [r4, #0x10]; ldr r3, [r0, #0x3c]; str r3, [r4, #0x14]'),
        (0x7aaa, 'mov r4, r2; mov r6, r1'), (0x7ad6, 'ldr r8, [pc, #0x164]'),
        (0x7b44, 'ldr r3, [r8]; ldr r0, [sl]; mov r1, r6; ldr r3, [r3, #0x450]; blx r3'),
        (0x7b54, 'ldrd r2, r3, [r5, #0x38]; mov sb, r0; mov r8, #0; cbz r3, #0x7b7a; cmp r4, #0; blt #0x7b7a; cmp sb, r2; bhs #0x7b7a'),
        (0x7c24, 'ldr r3, [pc, #0x14]; ldr r0, [sl]; mov r2, r4; ldr r3, [r3]; mov r1, r6; ldr r3, [r3, #0x41c]; blx r3')])
    return {'class_descriptor_rva': '0xa020', 'class_slots': 13, 'slot11_code_rva': '0x7a9c',
            'class_kmdf_bind_version': [major, minor, build], 'class_kmdf_bind_slots': n,
            'requested_lengths': '0x6cf2 sums MDL.ByteCount; 0x6d00 adds to request length. Transfer count increments separately at 0x6b88. These are requested lengths, not measured bus progress.',
            'getter_call': '0x7b52: WDF[276] reads Information before 0x7b62 checks signed failure; only the short-success comparison is bypassed on failure.',
            'terminal_call': '0x7c34: class calls WDF[263] (original request and status). This is not a second completion for the controller to issue.'}


def wdf_runtime(pe):
    base = pe.OPTIONAL_HEADER.ImageBase
    table = 0x6d0f0
    entries = {slot: (pe.get_dword_at_rva(table+4*slot)-base) for slot in (256, 263, 275, 276, 393)}
    need(entries == {256: 0x43c1, 263: 0x7141, 275: 0x13421, 276: 0x131e5, 393: 0x12cd5}, 'changed KMDF dispatch table')
    need(all(pe.get_dword_at_rva(rva) == CANCELLED for rva in (0x472c, 0x12a9c, 0x39360)), 'changed cancellation literals')
    instructions(pe, [
        (0x1345c, 'ldr r3, [r4, #0x50]; str r6, [r3, #0x1c]'),
        (0x1321e, 'ldr r3, [r4, #0x50]; ldr r5, [r3, #0x1c]; mov r0, r5'),
        (0x12d60, 'str r8, [r5, #0x60]'), (0x12dbc, 'bl #0x129d8; mov r7, r0; cmp r7, #0; blt #0x392f8'),
        (0x12a42, 'ldrb r3, [r6, #0x24]; cbnz r3, #0x12a62; movs r0, #0'),
        (0x12a8c, 'ldr r0, [pc, #0xc]'), (0x3929a, 'ldr r7, [pc, #0xc4]'),
        (0x392a2, 'str r8, [r5, #0x60]'), (0x12de6, 'mov r0, r7'),
        (0x4470, 'cmp r1, #0; beq #0x4726'), (0x4726, 'ldr r5, [pc, #4]; b #0x4524'),
        (0x451e, 'movs r5, #0; movs r3, #0; str r3, [r6, #0x60]'), (0x454a, 'mov r0, r5')])
    return {'table_rva': hex(table), 'thumb_entries': {str(k): hex(v) for k, v in entries.items()},
            'information_field': '0x1345e stores and 0x13220 loads the same ARM32 IRP.IoStatus.Information word (+0x1c).',
            'mark_ex': 'An already-cancelled path tests IRP.Cancel; failure unwinds the stored callback. A STATUS_CANCELLED literal and callback clearing are present in the mark paths.',
            'unmark': 'Success clears callback storage and returns 0; an unsuccessful removal takes 0x4726 and returns STATUS_CANCELLED, bypassing that success path.'}


def target_runtime():
    pin(WIM, WIM_SHA)
    pin(FIELD, FIELD_SHA)
    field = json.loads(FIELD.read_bytes())['board']['windows_runtime']
    need((field['index'], field['wim_sha256']) == (1, FIELD_WIM_SHA), 'wrong field reference')
    env = dict(os.environ, LC_ALL='C', LD_LIBRARY_PATH=str(WIM_USR/'lib/x86_64-linux-gnu'))

    def extract(*args):
        return subprocess.run([WIM_USR/'bin/wimlib-imagex', *args], env=env, check=True, capture_output=True).stdout

    images = ElementTree.fromstring(extract('info', WIM, '--xml')).findall('IMAGE')
    need(len(images) == 1 and images[0].get('INDEX') == '1' and images[0].findtext('WINDOWS/ARCH') == '5'
         and images[0].findtext('WINDOWS/VERSION/BUILD') == '15035', 'not the expected ARM 15035 WIM')
    rows = {}
    for name, (digest, version) in DRIVERS.items():
        data = extract('extract', WIM, '1', '/Windows/System32/drivers/'+name, '--to-stdout')
        recorded = field['components'][name]
        need(sha(data) == digest == recorded['sha256'] and len(data) == recorded['bytes'], 'not the field '+name)
        with pefile.PE(data=data) as pe:
            need((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem) == (0x1c4, 0x10b, 1), 'not ARMNT native PE32')
            vs, = pe.VS_FIXEDFILEINFO
            got = [vs.FileVersionMS>>16, vs.FileVersionMS&65535, vs.FileVersionLS>>16, vs.FileVersionLS&65535]
            need(got == version == recorded['file_version'], 'version: '+name)
            imports = {s.name for lib in pe.DIRECTORY_ENTRY_IMPORT if lib.dll.lower() == b'wdfldr.sys' for s in lib.imports}
            expected = b'WdfRegisterClassLibrary' if name == 'SpbCx.sys' else b'WdfRegisterLibrary'
            need(expected in imports, 'binding import: '+name)
            evidence = (spb_runtime if name == 'SpbCx.sys' else wdf_runtime)(pe)
        rows[name] = {'sha256': digest, 'bytes': len(data), 'file_version': got, **evidence}
    return {'wim': str(WIM.relative_to(ROOT)), 'wim_sha256': WIM_SHA, 'index': 1, 'arch': 'ARM', 'build': 15035,
            'field_readback': str(FIELD.relative_to(ROOT)), 'field_readback_sha256': FIELD_SHA,
            'field_nested_wim_sha256': FIELD_WIM_SHA, 'same_component_bytes_as_field': True, 'components': rows}


def measure(workdir: Path) -> dict:
    with TemporaryDirectory(dir=workdir, prefix='spb-contract-') as tmp:
        w = Path(tmp).resolve()
        build = compile_probe(w)
        mock = synthetic(w)
        runtime = target_runtime()
    return {'schema': 'mocha.i2c5.windows-completion.v1', 'compiled_probe': build, 'slots': dict(SLOTS),
            'frozen_15035': runtime, 'synthetic': mock,
            'header_sal': 'Dispatch-level maximum; mark/unmark return inspectable NTSTATUS. SetInformation takes ULONG_PTR; SpbRequestComplete takes only SPBREQUEST and NTSTATUS (void return). SAL does not establish race ownership, byte-count policy, or bus progress.',
            'contract_interpretation': {
                'mark': 'Prepare synchronized request state before MarkCancelableEx. On SUCCESS a callback may race immediately; on STATUS_CANCELLED it was not installed and the registering path must handle cancellation itself. No unmark in the latter case.',
                'unmark': 'Outside the cancel callback, while still owning the live cancelable request, try UnmarkCancelable before completing. SUCCESS removes the callback; STATUS_CANCELLED means cancel has won. It may already be running or finished: do not touch the request/MDL, set information, complete, or wait holding a lock it needs.',
                'finish': 'The sole owner uses WdfRequestSetInformation for the total actual data bytes across both directions, even for errors/cancellation, before SpbRequestComplete(status). Not queued bytes, descriptor length, #transfers or payload bytes alone. Do not complete again with WdfRequestComplete.',
                'topics': ['EVT_SPB_CONTROLLER_SEQUENCE', 'IOCTL_SPB_EXECUTE_SEQUENCE', 'SpbRequestComplete', 'WdfRequestSetInformation', 'WdfRequestMarkCancelableEx', 'WdfRequestUnmarkCancelable'],
                'basis': 'DDI interpretation, corroborated by local ABI and frozen paths; no external documentation or Microsoft controller sample was retrieved. Partial counts are controller Information, not a claim about what every user-mode caller sees.'},
            'study_policy': 'Only a confirmed TX pointer contributes 1; confirmed RX contributes the second byte. One-plus-one full success is 2, no known data bytes is 0. A failed status does not publish a sample. The fixture supplies these facts; it does not measure bytes, choose NACK->status mappings, prove hardware quiescence, or implement the synchronization that prevents late events from using a request.',
            'limits': {'driver_registered': False, 'driver_or_os_executed': False, 'vm_used': False,
                       'actual_request_or_io': False, 'hardware_accessed': False, 'field_files_modified': False}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-spb-') as d:
        print(json.dumps(measure(Path(d)), indent=2, sort_keys=True))
