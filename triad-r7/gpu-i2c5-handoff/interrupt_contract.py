#!/usr/bin/python3
"""Offline KMDF 1.21 interrupt ABI and 15035 code paths. No PE is created or run."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import pefile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC


ROOT = Path(__file__).resolve().parents[2]
KIT = ROOT / '.deps/wdk-rs5'
KMDF = ROOT / 'touch/vhf/.build/kmdf-1.21'
WDF = KMDF / 'Include/wdf/kmdf/1.21'
KVER = '10.0.17763.0'
WDK = KIT / 'Include' / KVER
CC = ROOT / 'desktop/.build/tools/usr/bin/clang-18'
CC_SHA = '8ef402d453d1ba4902e4ee0f0f847f6cfa01400c95aa43c24e97818b9c0e3f45'
MANIFESTS = {KIT: 'f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f',
             KMDF: 'adba3c41dd120ddd193e60054b629c7a065de2e62ec9276f5d912788fabcc8c5'}
WIM = ROOT / 'build/windows-triad-r7/media/pe1/boot.wim'
WIM_SHA = '51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561'
WIM_USR = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
FIELD = ROOT / 'triad-r7/gpu-smps45-state/receipt.json'
FIELD_SHA = '938c29d0dd21e4877c70c02d25cf66db37ec4c266e3d46fcfb6e9d26cf9aa458'
FIELD_WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
WDF_SHA = '13b08670a1161079ff2e900bdd07c9d2deabeb7d26110bc650a4106a90ccd54e'
SLOTS = {'WdfDpcCancel': 113, 'WdfInterruptQueueDpcForIsr': 142,
         'WdfInterruptSynchronize': 143, 'WdfInterruptDisable': 147}
MISSING = 'WdfInterruptFlushQueuedDpcs'


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def rel(p):
    return p.relative_to(ROOT).as_posix()


def pin(p, expected):
    need(p.is_file() and not p.is_symlink(), 'not a frozen regular file: ' + str(p))
    with p.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    need(digest == expected, 'changed input: ' + str(p))
    return digest


def manifests():
    out = {}
    for root, expected in MANIFESTS.items():
        p = root / 'manifest.json'
        pin(p, expected)
        data = json.loads(p.read_bytes())
        out[root] = data['files'] if root == KIT else data
    return out


def check_header(p, manifests_by_root):
    root, = [r for r in manifests_by_root if p.is_relative_to(r)]
    return pin(p, manifests_by_root[root][p.relative_to(root).as_posix()]['sha256'])


def header_evidence(man):
    tables = {}
    for ver, folder, count in [('1.21', WDF, 448), ('1.27', KIT/'Include/wdf/kmdf/1.27', 453)]:
        enum, irq = folder/'wdffuncenum.h', folder/'wdfinterrupt.h'
        hashes = {rel(p): check_header(p, man) for p in (enum, irq)}
        text = enum.read_text()
        entries = dict((name, int(n)) for name, n in re.findall(r'^\s*(Wdf\w+)TableIndex\s*=\s*(\d+),', text, re.M))
        need(len(entries) == count and set(entries.values()) == set(range(count)), 'incomplete ' + ver + ' table')
        need(re.search(r'WdfFunctionTableNumEntries\s*=\s*' + str(count) + r'\s*,', text), 'wrong table framing')
        need(all(entries[n] == i for n, i in SLOTS.items()) and MISSING not in text and MISSING not in irq.read_text(),
             'public interrupt ABI changed: ' + ver)
        tables[ver] = {'entries': count, 'header_sha256': hashes,
                       'all_interrupt_slots': {n: i for n, i in entries.items() if n.startswith('WdfInterrupt')}}
    return {'tables': tables, 'absent_name': MISSING, 'lines_relative_to_mocha_uefi': {
        'KMDF_1.21_callbacks_IRQL': rel(WDF/'wdfinterrupt.h') + ':75-129,151-191',
        'KMDF_1.21_automatic_serialization_and_passive_handling': rel(WDF/'wdfinterrupt.h') + ':196-241,263-281',
        'KMDF_1.21_queue_sync_lock_disable': rel(WDF/'wdfinterrupt.h') + ':389-410,435-495,552-574',
        'KMDF_1.21_typed_cancel_wait_IRQL': rel(WDF/'wdfdpc.h') + ':155-183',
        'KMDF_1.21_complete_public_enum': rel(WDF/'wdffuncenum.h') + ':23-474',
        'WDM_insert_remove_flush_and_sync': rel(WDK/'km/wdm.h') + ':20679-20696,20742-20749,20825-20834',
        'field_component': rel(FIELD) + ':176-189,208-209'}}


PROBE = r'''
#include <ntddk.h>
#include <wdf.h>
_Static_assert(sizeof(void*) == 4 && sizeof(BOOLEAN) == 1, "ARM32 ABI");
_Static_assert(WdfFunctionTableNumEntries == 448, "KMDF 1.21 table");
_Static_assert(WdfInterruptQueueDpcForIsrTableIndex == 142 && WdfInterruptSynchronizeTableIndex == 143, "irq slots");
_Static_assert(WdfInterruptDisableTableIndex == 147 && WdfDpcCancelTableIndex == 113, "disable/cancel slots");
BOOLEAN StudyQueue(WDFINTERRUPT irq) { return WdfInterruptQueueDpcForIsr(irq); }
VOID StudyDisable(WDFINTERRUPT irq) { WdfInterruptDisable(irq); }
BOOLEAN StudyCancelOwnedDpc(WDFDPC dpc) { return WdfDpcCancel(dpc, TRUE); }
/* PASSIVE caller. The supplied callback is responsible for closing admission;
   it returns FALSE if it did not do so. This fixture does not implement it. */
BOOLEAN StudyCloseThenDrain(WDFINTERRUPT irq, PFN_WDF_INTERRUPT_SYNCHRONIZE close, WDFCONTEXT ctx) {
    if (!WdfInterruptSynchronize(irq, close, ctx)) return FALSE;
    KeFlushQueuedDpcs();
    return TRUE;
}
#if defined(CHECK_MISSING_NAME)
VOID StudyBadName(WDFINTERRUPT irq) { WdfInterruptFlushQueuedDpcs(irq); }
#endif
'''


def coff(raw):
    machine, nsec, stamp, symoff, nsyms = struct.unpack_from('<HHIII', raw)
    need((machine, stamp) == (0x1c4, 0), 'not reproducible ARMNT COFF')
    sections, symbols, names, funcs, imports = {}, {}, {}, {}, set()
    for i in range(nsec):
        off = 20 + i*40
        n, pos, reloc = struct.unpack_from('<III', raw, off+16)
        count, = struct.unpack_from('<H', raw, off+32)
        sections[i+1] = (raw[pos:pos+n], [struct.unpack_from('<IIH', raw, reloc+j*10) for j in range(count)])
    strings = raw[symoff+18*nsyms:]
    i = 0
    while i < nsyms:
        name, value, sec, typ, storage, aux = struct.unpack_from('<8sIhHBB', raw, symoff+18*i)
        if name[:4] == bytes(4):
            name = strings[int.from_bytes(name[4:], 'little'):].split(b'\0', 1)[0]
        name = name.rstrip(b'\0').decode('ascii')
        symbols[i] = name
        if storage == 2 and sec == 0:
            imports.add(name)
        if storage == 2 and sec > 0 and typ == 0x20:
            funcs[name] = (sec, value)
        i += 1 + aux
    expected = {'StudyQueue': 142, 'StudyDisable': 147, 'StudyCancelOwnedDpc': 113, 'StudyCloseThenDrain': 143}
    wdf_refs = {'WdfFunctions_01021', 'WdfDriverGlobals'}
    ke = '__imp_KeFlushQueuedDpcs'
    need(set(funcs) == set(expected) and imports == wdf_refs | {ke}, 'unexpected code or externals: ' + str(imports))
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    for name, (sec, start) in sorted(funcs.items()):
        body, reloc = sections[sec]
        end = min((o for s, o in funcs.values() if s == sec and o > start), default=len(body))
        refs = {symbols[idx] for pos, idx, kind in reloc if start <= pos < end}
        need(refs == wdf_refs | ({ke} if name == 'StudyCloseThenDrain' else set()), name + ': COFF relocations ' + str(refs))
        slot, calls = expected[name], []
        code = list(cs.disasm(body[start:end], start))
        loads = [i for i in code if i.mnemonic.removesuffix('.w') == 'ldr' and len(i.operands) == 2 and
                 i.operands[1].type == ARM_OP_MEM and i.operands[1].mem.disp == 4*slot]
        need(len(loads) == 1, name + ': missing table displacement')
        calls = [i for i in code if i.mnemonic == 'blx' and i.address > loads[0].address]
        need(len(calls) == (2 if name == 'StudyCloseThenDrain' else 1), name + ': wrong indirect call count')
        need(loads[0].reg_name(loads[0].operands[0].reg) == calls[0].op_str, name + ': no call via slot register')
        if name == 'StudyCloseThenDrain':
            tested = [i for i in code if calls[0].address < i.address < calls[1].address and
                      i.mnemonic in ('cbz', 'beq', 'beq.w') and i.operands[-1].imm > calls[1].address]
            need(len(tested) == 1, 'expected branch around the kernel flush on false')
        names[name] = {'slot': slot, 'slot_load_offset': hex(loads[0].address-start),
                       'blx_offsets': [hex(i.address-start) for i in calls], 'relocations_to': sorted(refs)}
    return {'machine': 'IMAGE_FILE_MACHINE_ARMNT (0x1c4)', 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'undefined': sorted(imports), 'decoded_functions': names}


def compile_probe(w, man):
    pin(CC.resolve(), CC_SHA)
    dirs = [WDK/'km', WDK/'shared', WDK/'km/crt', KIT/'VC/14.15.26726/include', WDF]
    roots = [{'type': 'directory', 'name': str(d), 'contents': [
        {'type': 'file', 'name': p.name, 'external-contents': str(p)} for p in sorted(d.iterdir()) if p.is_file()]}
        for d in dirs]
    (w/'vfs.json').write_text(json.dumps({'version': 0, 'case-sensitive': False, 'roots': roots}))
    src = w/'irq.c'
    src.write_text(PROBE, encoding='ascii')
    flags = ['--target=thumbv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
             '-mno-incremental-linker-compatible', '-fms-extensions', '-fms-compatibility-version=19.15',
             '-D_ARM_=1', '-D_KERNEL_MODE=1', '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION=0x0a000003',
             '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=21', '-ffreestanding', '-std=c11', '-O2',
             '-fno-optimize-sibling-calls', '-Wall', '-Wextra', '-Werror', '-ivfsoverlay', 'vfs.json',
             *[arg for d in dirs for arg in ('-isystem', str(d))]]
    # Do not inherit host CPATH/INCLUDE or trust depfiles alone: verify the
    # complete set of actual includes against the two local pinned manifests.
    env = {'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'TMPDIR': str(w)}
    for obj in ('first.obj', 'repeat.obj'):
        subprocess.run([CC, *flags, '-MD', '-MF', 'irq.d', '-c', 'irq.c', '-o', obj], cwd=w, env=env, check=True)
    raw = (w/'first.obj').read_bytes()
    need(raw == (w/'repeat.obj').read_bytes(), 'ARM32 compiler outputs differ')
    deps = (w/'irq.d').read_text().partition(':')[2].replace('\\\n', ' ')
    used = {(w/p).resolve() for p in shlex.split(deps)} - {src}
    need({WDF/'wdfinterrupt.h', WDF/'wdffuncenum.h', WDF/'wdfdpc.h', WDK/'km/wdm.h'} <= used, 'real declarations not included')
    checked = {rel(p): check_header(p, man) for p in sorted(used)}
    bad = subprocess.run([CC, *flags, '-DCHECK_MISSING_NAME', '-fsyntax-only', 'irq.c'], cwd=w, env=env,
                         capture_output=True, text=True)
    errors = [line.partition('error: ')[2].split(' [')[0] for line in bad.stderr.splitlines() if 'error: ' in line]
    need(bad.returncode != 0 and len(errors) == 1 and MISSING in errors[0] and 'undeclared function' in errors[0],
         'negative compile failed for an unexpected reason: ' + repr(errors))
    return {**coff(raw), 'target': 'thumbv7-pc-windows-msvc', 'kmdf': '1.21', 'wdm_headers': KVER,
            'clang_sha256': CC_SHA, 'repeated_identically': True, 'transitive_headers_checked': len(checked),
            'negative_compile': errors[0], 'manifest_sha256': {rel(r/'manifest.json'): v for r, v in MANIFESTS.items()}}


def runtime():
    # Only this local standalone WIM is opened, read-only. Only the existing
    # framework member is streamed to RAM. No kernel, extracted PE or second WIM.
    pin(WIM, WIM_SHA)
    pin(FIELD, FIELD_SHA)
    ref = json.loads(FIELD.read_bytes())['board']['windows_runtime']
    need((ref['index'], ref['wim_sha256']) == (1, FIELD_WIM_SHA), 'field reference changed')
    field = ref['components']['Wdf01000.sys']
    data = subprocess.run([WIM_USR/'bin/wimlib-imagex', 'extract', WIM, '1',
                           '/Windows/System32/drivers/Wdf01000.sys', '--to-stdout'],
                          env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'LD_LIBRARY_PATH': str(WIM_USR/'lib/x86_64-linux-gnu')},
                          check=True, capture_output=True).stdout
    digest = hashlib.sha256(data).hexdigest()
    need(digest == field['sha256'] == WDF_SHA and len(data) == field['bytes'] == 549208, 'not the field-matched WDF')
    with pefile.PE(data=data) as pe:
        need((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem) == (0x1c4, 0x10b, 1), 'not ARMNT native PE32')
        vs, = pe.VS_FIXEDFILEINFO
        version = [vs.FileVersionMS>>16, vs.FileVersionMS&65535, vs.FileVersionLS>>16, vs.FileVersionLS&65535]
        need(version == field['file_version'] == [1, 21, 15035, 0], 'not KMDF 1.21 build 15035')
        details = framework(pe)
    return {'wim': rel(WIM), 'wim_sha256': WIM_SHA, 'index': 1, 'path_in_image': '/Windows/System32/drivers/Wdf01000.sys',
            'bytes': len(data), 'sha256': digest, 'version': version, 'field_readback': rel(FIELD),
            'field_readback_sha256': FIELD_SHA, 'field_nested_wim_sha256': FIELD_WIM_SHA, **details}


def framework(pe):
    base = pe.OPTIONAL_HEADER.ImageBase
    table = 0x6d0f0
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    imports = {s.address-base: lib.dll.decode().lower()+'!'+s.name.decode() for lib in pe.DIRECTORY_ENTRY_IMPORT
               for s in lib.imports if s.name}
    need('wdfldr.sys!WdfRegisterLibrary' in imports.values(), 'not a KMDF provider')
    header = struct.unpack('<5I', pe.get_data(table-20, 20))
    need(header == (1, 21, 0, 8+4*448, 448), 'changed 1.21 dispatch framing')
    pointers = {name: pe.get_dword_at_rva(table+4*slot)-base for name, slot in SLOTS.items()}
    need(list(pointers.values()) == [0x43271, 0x12df1, 0x57b25, 0x211cd], 'changed Thumb pointers')

    def code(rva):
        sec = pe.get_section_by_rva(rva)
        need(sec is not None and sec.Characteristics & 0x20000000, f'not executable: {rva:#x}')
        i = next(cs.disasm(pe.get_data(rva, 4), rva, count=1), None)
        need(i is not None, f'not Thumb code: {rva:#x}')
        return i

    for ptr in pointers.values():
        need(ptr & 1 and code(ptr-1).mnemonic.startswith('push'), 'not a callable ARMNT Thumb entry')

    def seq(rva, expected):
        for text in expected.split('; '):
            i = code(rva)
            actual = (i.mnemonic.removesuffix('.w')+' '+i.op_str).strip()
            need(actual == text, f'{rva:#x}: expected {text}, decoded {actual}')
            rva += i.size

    def lit(rva):
        i = code(rva)
        need(i.mnemonic.removesuffix('.w') == 'ldr' and len(i.operands) == 2 and i.operands[1].type == ARM_OP_MEM and
             i.operands[1].mem.base == ARM_REG_PC, f'not a Thumb literal load: {rva:#x}')
        address = ((rva+4) & ~3) + i.operands[1].mem.disp
        return pe.get_dword_at_rva(address)-base

    # A public slot does not imply a wait: distinguish real IAT targets and
    # the control flow that reaches, returns from, or skips each call.
    for at, text in [
        (0x12e1e, 'movw r3, #0x5f6c; movt r3, #7; movs r2, #0; mov r1, r4; ldr r3, [r3]; add r0, r4, #0x5c; blx r3'),
        (0x57b2e, 'mov r5, r3; mov r4, r2'),
        (0x57b42, 'ldrb r1, [r0, #0x86]; cbz r1, #0x57b5a; ldr r0, [r0, #0xc]; movs r1, #0; bl #0x10b74'),
        (0x57b66, 'strd r0, r4, [sp, #8]; str r5, [sp, #0x10]'),
        (0x57b72, 'mov r0, r3; ldr r3, [pc, #0x10]; ldr r1, [pc, #0xc]; add r2, sp, #8; ldr r3, [r3]; blx r3; add sp, #0x18; pop {r4, r5, fp, pc}'),
        (0x5ca00, 'ldrd r3, r1, [r4, #4]; blx r3; mov r5, r0'),
        (0x5ca14, 'ldrd r3, r1, [r4, #4]; blx r3; mov r5, r0; mov r0, r5; pop {r4, r5, fp, pc}'),
        (0x211e4, 'movs r1, #0; ldr r0, [r3, #0xc]; bl #0x10b74; cmp r0, #0; blt #0x211f6; ldr r0, [sp]; bl #0x2154c'),
        (0x2158a, 'movs r3, #1; mov r1, r4; mov r0, r5; strb r3, [r5, #0x89]; bl #0x11358'),
        (0x11362, 'ldr r3, [r0, #0xdc]'), (0x11370, 'cbz r3, #0x113f2'),
        (0x1138c, 'cbz r3, #0x113ea; ldrb r3, [r5, #0x8a]; cbz r3, #0x113ac; tst r7, #2; bne #0x113ac; mov r0, r5; bl #0x1122c'),
        (0x11236, 'ldr r3, [r4, #0xb0]; movs r0, #0; strd r4, r0, [sp]; cbnz r3, #0x11246; pop {r1, r2, r3, r4, fp, pc}'),
        (0x11246, 'ldr r3, [pc, #0x14]; ldr r1, [pc, #0xc]; ldr r0, [r4, #0x44]; ldr r3, [r3]; mov r2, sp; blx r3'),
        (0x21130, 'ldr r3, [r4, #0xb0]; blx r3; mov r6, r0; str r6, [r5, #4]'),
        (0x113b4, 'ldr r3, [pc, #0x5c]; ldr r3, [r3]; blx r3'),
        (0x113f2, 'movs r6, #0; b #0x113e2'), (0x113e2, 'mov r0, r6; add sp, #0x18; pop {r4, r5, r6, r7, r8, sb, fp, pc}'),
        (0x43278, 'mov r5, r2'), (0x43288, 'cbz r5, #0x4329c'),
        (0x4329c, 'ldr r3, [sp]; add r0, r3, #0x40; ldr r3, [pc, #0x1c]; ldr r3, [r3]; blx r3; mov r4, r0; cbz r5, #0x432b4; cbnz r4, #0x432b4; ldr r3, [pc, #0xc]; ldr r3, [r3]; blx r3; mov r0, r4'),
        (0x3820c, 'ldr r3, [pc, #0x30]; ldr r3, [r3]; blx r3; cmp r0, r5; bls #0x10b8a')]:
        seq(at, text)
    need((lit(0x57b76), lit(0x11248)) == (0x5c9e5, 0x2110d), 'changed sync/disable callback thunks')
    iats = {}
    for call, cell, target in [
        (0x12e30, 0x75f6c-base, 'ntoskrnl.exe!KeInsertQueueDpc'),
        (0x57b7c, lit(0x57b74), 'ntoskrnl.exe!KeSynchronizeExecution'),
        (0x11250, lit(0x11246), 'ntoskrnl.exe!KeSynchronizeExecution'),
        (0x113b8, lit(0x113b4), 'ntoskrnl.exe!KeFlushQueuedDpcs'),
        (0x432a6, lit(0x432a2), 'ntoskrnl.exe!KeRemoveQueueDpc'),
        (0x432b2, lit(0x432ae), 'ntoskrnl.exe!KeFlushQueuedDpcs'),
        (0x38210, lit(0x3820c), 'hal.dll!KeGetCurrentIrql')]:
        need(imports[cell] == target, f'{call:#x}: wrong IAT target {imports[cell]}')
        iats[hex(call)] = {'iat_rva': hex(cell), 'import': target}
    return {'table_rva': hex(table), 'entries': header[-1], 'slot_thumb_rva': {n: hex(p) for n, p in pointers.items()},
            'decoded_iat_calls_by_rva': iats, 'synchronize_callback_thunk_rva': '0x5c9e4',
            'disable_walk': ['0x211f2 -> 0x2154c', '0x21594 -> 0x11358',
                             '0x1139c -> 0x1122c: optional callback, synchronized at 0x11250 -> thunk 0x2110c',
                             '0x113b8: global DPC flush on this path',
                             '0x11370 -> 0x113f2 -> 0x113e2: normal return bypasses callback and flush if the field at +0xdc was zero'],
            'cancel_walk': '0x432a6: remove the KDPC embedded in a WDFDPC. 0x432aa skips flush if Wait=FALSE; 0x432ac skips if removal succeeded. Otherwise 0x432b2 flushes. 0x432b4 returns the removal result, not a producer-idle indicator.'}


ORDERING = {
    'synchronize': 'On a connected, usable WDFINTERRUPT the callback runs synchronously with its ISR under interrupt synchronization; return is its BOOLEAN, not an idle flag. It excludes same-lock ISR access only for that interval; it neither drains EvtInterruptDpc nor excludes another interrupt after return. Shared state used by a DPC needs its own participation in synchronization.',
    'irql': '1.21 WdfInterruptSynchronize caller annotation is <= DISPATCH; for a passive-level interrupt call at PASSIVE. The synchronize callback, ISR and disable callback run at the interrupt service IRQL (DIRQL by default, PASSIVE for passive handling), not necessarily the caller IRQL. EvtInterruptDpc runs at DISPATCH. WdfInterruptDisable caller must be PASSIVE.',
    'queue_and_reentry': 'WdfInterruptQueueDpcForIsr queues; it does not wait. FALSE from queueing (already queued) is not idle or completion. A DPC may already be running, and another interrupt may queue more work before it finishes. Do not infer one non-overlapping callback per assertion or interrupt-wide serialization from AutomaticSerialization.',
    'disable': 'WdfInterruptDisable is void. It can synchronously invoke EvtInterruptDisable; that callback disables the device source. A 15035 path actually calls KeFlushQueuedDpcs after the optional callback, but a different path returns without either. Do not substitute this observation for a universal drain, masking/acknowledgement proof, bus idle, or a ban on reenable/other producers.',
    'real_dpc_wait': 'KeFlushQueuedDpcs(VOID) is a kernel-wide DPC flush, not a per-interrupt KMDF DDI. Its completion boundary is DPCs queued before the call; DPCs queued during it may or may not have run by return. WDM SAL <= APC; use a PASSIVE owner outside all callback-needed locks. It is not a routine per-request handoff or a barrier for work items, timers, ISR reentry, cancel callbacks or hardware.',
    'typed_alternative': 'WdfDpcCancel(Dpc, TRUE) at PASSIVE is for a separately owned WDFDPC, not the embedded DpcForIsr reached via a WDFINTERRUPT. It can remove pending work without executing it; on the measured failed-removal/wait path it waits via the global flush. FALSE return describes removal, not guaranteed idle. Wait=FALSE does not join an active callback. Never cast handles or infer no requeue.',
    'handoff_rule': 'Close admission for this transfer/generation and synchronize ISR-visible state; prevent requeue/rearm and account for already admitted producers before the final drain. Leave interrupt synchronization and release locks callbacks might need before waiting at PASSIVE. Do not recursively acquire or synchronize the ISR lock from its ISR/synchronize/disable callback, or wait for the current callback from itself. Separately retire other callback types; confirm device-specific IRQ state and controller/transfer quiescence before reusing state.'}


def measure(workdir: Path) -> dict:
    """Use an existing writable scratch directory; leave no object or extracted image."""
    man = manifests()
    headers = header_evidence(man)
    with TemporaryDirectory(dir=workdir, prefix='irq-contract-') as tmp:
        consumer = compile_probe(Path(tmp).resolve(), man)
    return {'schema': 'mocha.i2c5.interrupt-contract.v1', 'headers': headers, 'slots': dict(SLOTS),
            'compiled_consumer': consumer, 'frozen_15035': runtime(), 'ordering': dict(ORDERING),
            'limits': 'Static public ABI and selected 15035 code paths. Queue/wait scope and reentry rules are DDI interpretation; no live ordering, driver binding, callback execution, hardware state, interrupt mask, I2C bus/controller idle or device-specific rundown was measured. The Windows consumer is compiled only, never linked or executed. No driver/kernel/package built, no image changed, no device, VM or network used.'}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-irq-') as work:
        print(json.dumps(measure(Path(work)), sort_keys=True, indent=2))

