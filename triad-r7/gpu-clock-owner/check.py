#!/usr/bin/python3
"""Build and execute a held-reset reference clock transaction without platform I/O."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import pefile
import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOLS = ROOT / 'desktop/.build/tools/usr'
CC = TOOLS / 'bin/clang-18'
LD = TOOLS / 'lib/llvm-18/bin/lld-link'
BASE, PAGE, STACK, STOP = 0x1000000, 4096, 0x200000, 0x300000
PRODUCTS = ('ref.obj', 'fixture.obj', 'owner.dll', 'fixture.dll')
API = {'MochaGpuRefBegin', 'MochaGpuRefRollback'}
CLAIM_HASH = '8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b'
COMMON = ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-builtin',
          '-fno-stack-protector', '-I', str(HERE)]


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def contract(work):
    data = (HERE.parent / 'gpu-controller-claims/receipt.json').read_bytes()
    need(sha(data) == CLAIM_HASH, 'field claims changed; review before accepting')
    j = json.loads(data)
    need(j['schema'] == 'mocha-gpu-controller-claims/2' and not j['access_granted'] and
         not j['hardware_tested'] and not j['field']['drivers']['audio']['layout_replay']['acpi_only_split_compatible'],
         'unexpected field evidence')
    # The register offsets come from pinned OEM code in the earlier receipt;
    # the overlapping allocation comes from the inspected field template.
    native = j['native']
    defs = {'RefClockStatus':'clock_status', 'RefClockSet':'clock_set',
            'RefClockClear':'clock_clear', 'RefResetStatus':'reset_status'}
    eq = {name: native['car_words'][field] for name,field in defs.items()}
    eq['RefGpuMask'] = int(native['mask'], 16)
    for k in defs.values():
        need(j['projections'][k]['covered_unique_bytes'] == 4, 'expected AUD0 overlap for '+k)
    (work / 'contract.h').write_text('#include "ref.h"\n' + ''.join(
        '_Static_assert('+k+' == '+str(v)+'u, "original register mismatch: '+k+'");\n' for k,v in eq.items()))
    return {'claim_sha256': CLAIM_HASH, 'field_image_sha256': j['field']['image_sha256'],
            'native_revision': native['revision'], 'peripheral_clock_number': native['clock_number'],
            'clock_offset_and_mask_constants': eq}


def build(work):
    flags = ['--target=thumbv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mfpu=none', '-mno-unaligned-access',
             '-mno-incremental-linker-compatible', '-fno-vectorize', '-fno-slp-vectorize', *COMMON,
             '-include', 'contract.h']
    for stem in ('ref', 'fixture'):
        sp.run([CC, *flags, '-c', HERE/(stem+'.c'), '-o', stem+'.obj'], check=True, cwd=work)
    link = [LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console,10.00',
            '/nxcompat', '/dynamicbase', '/timestamp:0', '/base:'+hex(BASE), 'ref.obj']
    sp.run([*link, '/out:owner.dll', *('/export:'+x for x in sorted(API))], cwd=work, check=True)
    sp.run([*link, 'fixture.obj', '/out:fixture.dll', '/export:Run', '/export:Results'], cwd=work, check=True)


def image(pe, exports):
    h = pe.OPTIONAL_HEADER
    need((pe.FILE_HEADER.Machine, h.Magic, h.Subsystem, h.AddressOfEntryPoint, h.ImageBase)
         == (0x1c4, 0x10b, 3, 0, BASE), 'not the expected no-entry ARMNT PE32')
    need(not any(h.DATA_DIRECTORY[i].Size for i in (1, 4, 9, 13)), 'unexpected imports, signature, TLS or delay imports')
    need(not any((s.Characteristics & 0xa0000000) == 0xa0000000 for s in pe.sections), 'writable code')
    es = pe.DIRECTORY_ENTRY_EXPORT.symbols
    need({e.name.decode() for e in es} == exports and all(e.address & 1 and not e.forwarder and
         pe.get_section_by_rva(e.address & ~1).Characteristics & 0x20000000 for e in es), 'wrong Thumb exports')
    return {e.name.decode(): BASE + e.address for e in es}


def arm_run(work):
    with pefile.PE(str(work/'owner.dll')) as pe:
        image(pe, API)
        need(not any(s.Characteristics & 0x80000000 for s in pe.sections), 'core unexpectedly uses global writable state')
    with pefile.PE(str(work/'fixture.dll')) as pe:
        exports = image(pe, {'Run', 'Results'})
        n = pe.OPTIONAL_HEADER.SizeOfImage
        need(0 < n <= 0x100000 and not n % PAGE, 'fixture image extent')
        m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        m.mem_map(BASE, n, uc.UC_PROT_READ)
        m.mem_write(BASE, pe.get_memory_mapped_image(max_virtual_address=n))
        for s in pe.sections:
            extent = (max(s.Misc_VirtualSize, s.SizeOfRawData) + PAGE - 1) & -PAGE
            need(s.VirtualAddress % PAGE == 0 and 0 < extent <= n - s.VirtualAddress, 'section extent')
            protect = ((uc.UC_PROT_READ if s.Characteristics & 0x40000000 else 0) |
                       (uc.UC_PROT_WRITE if s.Characteristics & 0x80000000 else 0) |
                       (uc.UC_PROT_EXEC if s.Characteristics & 0x20000000 else 0))
            m.mem_protect(BASE + s.VirtualAddress, extent, protect)
        m.mem_map(STACK, 16*PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        m.mem_map(STOP, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        sp0 = STACK + 16*PAGE - 16
        saved = {getattr(arm, 'UC_ARM_REG_R'+str(i)): 0x12340000+i for i in range(4,12)}
        def call(name):
            m.reg_write(arm.UC_ARM_REG_SP, sp0)
            m.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
            for r, v in saved.items():
                m.reg_write(r, v)
            m.emu_start(exports[name], STOP, count=4000000)
            need(m.reg_read(arm.UC_ARM_REG_PC) == STOP and m.reg_read(arm.UC_ARM_REG_SP) == sp0 and
                 all(m.reg_read(r) == v for r,v in saved.items()), name+' did not return with ABI intact')
            return m.reg_read(arm.UC_ARM_REG_R0)
        rc = call('Run')
        need(not rc, 'ARM fixture failed at line '+str(rc))
        ptr = call('Results')
        need(BASE <= ptr <= BASE+n-4 and not ptr % 4, 'stats outside test image')
        count, = struct.unpack('<I', m.mem_read(ptr, 4))
        need(0 < count <= 64 and ptr + 4*(1+count) <= BASE+n, 'invalid fixture result size')
        return list(struct.unpack('<'+'I'*count, m.mem_read(ptr+4, 4*count)))


def host_run(work, arm_counts):
    sp.run(['/usr/bin/cc', *COMMON, '-include', 'contract.h', '-fPIC', '-shared', '-Wl,-z,defs',
            HERE/'ref.c', HERE/'fixture.c', '-o', work/'host.so'], cwd=work, check=True)
    lib = ctypes.CDLL(str(work/'host.so'))
    lib.Run.restype = ctypes.c_uint
    rc = lib.Run()
    need(not rc, 'host fixture failed at line '+str(rc))
    lib.Results.restype = ctypes.POINTER(ctypes.c_uint)
    words = lib.Results()
    need(words[0] == len(arm_counts) and words[1:1+words[0]] == arm_counts, 'host/ARM32 result mismatch')


def study(work):
    a,b = work/'first',work/'second'
    a.mkdir(); b.mkdir()
    boundary = contract(a)
    need(contract(b) == boundary, 'inconsistent field contracts')
    build(a); build(b)
    hashes = {}
    for name in PRODUCTS:
        first = (a/name).read_bytes()
        need(first == (b/name).read_bytes(), 'nonrepeatable build of '+name)
        hashes[name] = {'sha256': sha(first), 'bytes':len(first)}
    counts = arm_run(a)
    host_run(a, counts)
    names = ('cases', 'assertions', 'reserve_calls', 'reservations_granted', 'reset_reads', 'clock_reads',
             'set_alias_requests', 'clear_alias_requests', 'set_effects', 'clear_effects',
             'delayed_effects', 'clean_finishes', 'fenced_finishes', 'protocol_errors')
    need(len(counts) == len(names), 'unknown fixture result layout')
    stats = dict(zip(names, counts))
    need(stats['protocol_errors'] == 0 and stats['reservations_granted'] ==
         stats['clean_finishes'] + stats['fenced_finishes'], 'unbalanced board ownership')
    need(all(stats[k] > 0 for k in names if k != 'protocol_errors'), 'fixture omitted required paths')
    from native_trace import measure
    native = measure(work)
    return {'schema':'mocha-gpu-ref-owner/1', 'board_contract':boundary, 'twice_built':hashes,
            'field_layout_unchanged':True, 'hardware_accessed':False, 'power_provider_implemented':False,
            'windows_booted':False, 'wdm_or_wddm_registered':False, 'owner_imports':[],
            'host_and_arm_fixture_counts':stats, 'native_comparison':native}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--verify', action='store_true', help='recompute and compare with the retained receipt')
    mode.add_argument('--record', action='store_true', help='create the retained receipt exclusively')
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-gpu-ref-') as tmp:
        report = study(Path(tmp))
    data = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    dest = HERE/'receipt.json'
    if args.record:
        with dest.open('xb') as out:
            out.write(data)
    if args.verify:
        need(dest.read_bytes() == data, 'retained receipt differs')
    if args.record or args.verify:
        print('PASS: native comparison, two identical ARMNT builds and matching ARM32/host rollback results.')
    else:
        sys.stdout.buffer.write(data)


if __name__ == '__main__':
    main()
