#!/usr/bin/python3 -B
"""Exercise the private PLLP output decoder on ordinary bytes; no OS or MMIO."""
import argparse
import ctypes as ct
import hashlib
import importlib.util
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
HELPER = HERE.parent / 'gpu-clock-owner/check.py'

def need(condition, reason):
    if not condition:
        raise ValueError(reason)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

need(digest(HELPER) == 'a2cd4f7c9d578795fdbc05f842922a698e91765b7442c7ef4c833523ca4e6b6d', 'ARM image helper changed')
spec = importlib.util.spec_from_file_location('clock_image_helper', HELPER)
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)
ENTRY = 'MochaPwrDecode'
PAGE = kit.PAGE
INPUT, OUTPUT, UNMAPPED = 0x400000, 0x410000, 0x420000
GUARD = bytes.fromhex('5ac39d71')
POISON = b'\xa5' * 24
ZERO = (0,) * 6


def build(work):
    flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-ffreestanding', '-fno-builtin', '-fno-stack-protector']
    sp.run([kit.CC, '--target=thumbv7-pc-windows-msvc', '-mcpu=cortex-a15', '-mfpu=none',
            '-mno-unaligned-access', '-mno-incremental-linker-compatible', '-fno-vectorize', '-fno-slp-vectorize',
            *flags, '-c', HERE/'decode.c', '-o', 'decode.obj'], cwd=work, check=True)
    sp.run([kit.LD, '/dll', '/noentry', '/nodefaultlib', '/machine:arm', '/subsystem:console,10.00',
            '/nxcompat', '/dynamicbase', '/timestamp:0', '/base:'+hex(kit.BASE), '/export:'+ENTRY,
            'decode.obj', '/out:decode.dll'], cwd=work, check=True)


def arm_runner(path):
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
    with pefile.PE(str(path)) as pe:
        entry = kit.image(pe, {ENTRY})[ENTRY]
        n = pe.OPTIONAL_HEADER.SizeOfImage
        need(0 < n <= 0x100000 and n % PAGE == 0, 'unexpected image size')
        need(all(not s.Characteristics & 0x80000000 for s in pe.sections), 'mutable decoder section')
        m.mem_map(kit.BASE, n, uc.UC_PROT_READ)
        m.mem_write(kit.BASE, pe.get_memory_mapped_image(max_virtual_address=n))
        for s in pe.sections:
            if s.Characteristics & 0x20000000:
                size = (max(s.Misc_VirtualSize, s.SizeOfRawData) + PAGE-1) & -PAGE
                m.mem_protect(kit.BASE+s.VirtualAddress, size, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    rw = uc.UC_PROT_READ | uc.UC_PROT_WRITE
    m.mem_map(kit.STACK, 2*PAGE, rw)
    m.mem_map(kit.STOP, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    m.mem_map(INPUT, PAGE, uc.UC_PROT_READ)
    m.mem_map(OUTPUT, PAGE, rw)
    preserve = {getattr(arm, 'UC_ARM_REG_R'+str(i)): 0x13579000+i for i in range(4,12)}
    for reg, value in preserve.items():
        m.reg_write(reg, value)
    out = OUTPUT + PAGE - 28
    permitted = [0, 0]
    def check_read(machine, access, addr, size, value, user):
        need(permitted[0] <= addr and addr+size <= permitted[1], 'unexpected read of capture')
    def check_write(machine, access, addr, size, value, user):
        need(out <= addr and addr+size <= out+24, 'write outside result')
    m.hook_add(uc.UC_HOOK_MEM_READ, check_read, begin=INPUT, end=INPUT+PAGE-1)
    m.hook_add(uc.UC_HOOK_MEM_WRITE, check_write, begin=OUTPUT, end=OUTPUT+PAGE-1)
    def call(offset, word, size, source, sink, alternate, valid):
        ptr = INPUT + (1 if alternate else PAGE-4)
        m.mem_write(ptr, struct.pack('<I', word))
        permitted[:] = (ptr, ptr+4) if valid else (0, 0)
        m.mem_write(out-4, GUARD+POISON+GUARD)
        args = (offset, ptr if source=='bytes' else (0 if source=='null' else UNMAPPED), size, out if sink else 0)
        for i, x in enumerate(args):
            m.reg_write(getattr(arm, 'UC_ARM_REG_R'+str(i)), x)
        stack = kit.STACK + 2*PAGE - 16
        m.reg_write(arm.UC_ARM_REG_SP, stack)
        m.reg_write(arm.UC_ARM_REG_LR, kit.STOP|1)
        m.emu_start(entry, kit.STOP, count=1024)
        need(m.reg_read(arm.UC_ARM_REG_PC)==kit.STOP and m.reg_read(arm.UC_ARM_REG_SP)==stack and
             all(m.reg_read(k)==v for k,v in preserve.items()), 'ARM calling convention')
        result = bytes(m.mem_read(out-4, 32))
        need(result[:4]==GUARD==result[-4:], 'ARM result canary')
        return m.reg_read(arm.UC_ARM_REG_R0), struct.unpack('<6I', result[4:-4])
    return call


def host_runner(work):
    path = work/'decode.so'
    sp.run(['/usr/bin/cc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared','-Wl,-z,defs',
            HERE/'decode.c','-o',path], check=True)
    lib = ct.CDLL(str(path))
    fn = getattr(lib, ENTRY)
    fn.restype, fn.argtypes = ct.c_int, [ct.c_uint,ct.c_void_p,ct.c_uint,ct.c_void_p]
    def call(offset, word, size, source, sink, alternate, valid):
        inp = ct.create_string_buffer(8)
        pos = int(alternate)
        ct.memmove(ct.addressof(inp)+pos, struct.pack('<I',word), 4)
        raw = inp.raw
        result = (ct.c_uint32*8)()
        ct.memmove(result, GUARD+POISON+GUARD, 32)
        rc = fn(offset, None if source=='null' else ct.addressof(inp)+pos, size, ct.byref(result,4) if sink else None)
        data = bytes(result)
        need(inp.raw == raw and data[:4]==GUARD==data[-4:], 'host input/result canary')
        return rc, struct.unpack('<6I',data[4:-4])
    return call


def compare_native(report, host, thumb):
    """Compare the bytes returned by each compiled implementation with the OEM trace."""
    s = report['snapshot_sweep']
    need((s['ratio_values'], s['control_values'], s['unrelated_words'], s['word_count'],
          s['reads'], s['writes'], s['on_count']) ==
         (256, 8, [0x1234, 0xf8abcd], 4096, 4096, 0, 1024), 'unexpected native sweep or side effects')
    fields = ('clock_enable', 'divider_reset_released', 'local_on', 'override', 'multiplier', 'divisor')
    offset = report['clock']['car_offset']
    need(offset == 0x67c, 'different CAR output in native comparison')
    samples = [(r << 24) | (c << 16) | n for r in range(256) for c in range(8) for n in s['unrelated_words']]
    manifests = {}
    traces = report['traces']
    need(traces and any(t['seed_word'] != t['result_word'] for t in traces.values()), 'no state-changing controls')
    for name, run in (('host', host), ('armnt', thumb)):
        stream = hashlib.sha256()
        for i, word in enumerate(samples):
            ok, values = run(offset, word, 4, 'bytes', True, bool(i & 1), True)
            need(ok == 1, 'rejected native sweep sample: ' + name)
            stream.update(struct.pack('<7I', word, *values))
        manifests[name] = stream.hexdigest()
        need(manifests[name] == s['sha256_le7u32'], 'native sweep mismatch: ' + name)
        for key, t in traces.items():
            # Controls can update even an unchanged word. Compare the post-operation word,
            # not the value before OEM init, and never infer physical Hz from either.
            actual = run(offset, t['result_word'], 4, 'bytes', True, True, True)
            need(actual == (1, tuple(int(t[f]) for f in fields)), 'native final state mismatch: '+name+'/'+key)
    return dict(native_sha256=s['sha256_le7u32'], decoded_sha256=manifests, words_per_backend=len(samples),
                named_post_states_per_backend=len(traces),
                named_changed_words=sum(t['result_word'] != t['seed_word'] for t in traces.values()),
                field_order=['word', *fields], compares_configured_hz=False)


def decoder(work, reference=None):
    a, b = work/'first', work/'second'
    for folder in (a,b):
        folder.mkdir()
        build(folder)
    image_hash = digest(a/'decode.dll')
    need(digest(b/'decode.dll')==image_hash, 'independent ARM links differ')
    host, thumb = host_runner(work), arm_runner(a/'decode.dll')
    counts = dict(valid=0, local_on=0, bad_call=0, cleared=0, no_sink=0)
    def case(off, word, size, source, sink, noise, valid):
        args = (off, word, size, source, sink, noise, valid)
        expected = ((int(bool(word & 0x20000)), int(bool(word & 0x10000)),
                     int(word & 0x30000 == 0x30000), int(bool(word & 0x40000)),
                     2, 2+((word >> 24) & 255)) if valid else (ZERO if sink else struct.unpack('<6I',POISON)))
        want = (int(valid),expected)
        need(host(*args)==want and thumb(*args)==want, 'decoder disagrees: '+repr(args))
        if valid:
            counts['valid'] += 1
            counts['local_on'] += expected[2]
        else:
            counts['bad_call'] += 1
            counts['cleared' if sink else 'no_sink'] += 1
    for ratio in range(256):
        for control in range(8):
            for noise in (False,True):
                word = (ratio<<24) | (control<<16) | (0xf8ffff if noise else 0)
                case(0x67c,word,4,'bytes',True,noise,True)
    for size in (0,1,2,3,5,8,0xffffffff):
        case(0x67c,0xffffffff,size,'unreadable',True,False,False)
    for offset in (0,0xa0,0x280,0x294,0x678,0x67b,0x67d,0x680,0x6000667c,0xffffffff):
        case(offset,0xffffffff,4,'unreadable',True,True,False)
    case(0x67c,0xffffffff,4,'null',True,False,False)
    case(0x67c,0xffffffff,4,'bytes',False,False,False)
    case(0x67c,0xffffffff,4,'null',False,False,False)
    need(counts==dict(valid=4096,local_on=1024,bad_call=20,cleared=18,no_sink=2), 'test coverage')
    result = dict(per_backend=counts, arm_image_sha256=image_hash, arm_image_bytes=(a/'decode.dll').stat().st_size,
                  identical_arm_links=2, arm_exports=[ENTRY], arm_imports=[], arm_mutable_sections=0,
                  source_sha256={p:digest(HERE/p) for p in ('decode.c','decode.h')})
    if reference is not None:
        result['native_comparison'] = compare_native(reference, host, thumb)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--decoder-only',action='store_true')
    group.add_argument('--record',action='store_true')
    group.add_argument('--verify',action='store_true')
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-pllp-out5-') as tmp:
        work = Path(tmp)
        if args.decoder_only:
            print(json.dumps(decoder(work),sort_keys=True,indent=2))
            return
        import grants
        import native
        reference = native.run(work)
        result = decoder(work, reference)
        report = dict(schema='mocha-pllp-out5-review/1', decoder=result, field=grants.run(), native=reference,
                      board_io=False, hardware_frequency_measured=False, windows_grants_observed_for_split=False,
                      windows_started=False, power_provider_implemented=False)
        data = (json.dumps(report,sort_keys=True,indent=2)+'\n').encode('utf-8')
        path = HERE/'receipt.json'
        if args.record:
            with path.open('xb') as f:
                f.write(data)
        else:
            need(path.read_bytes()==data, 'receipt differs')
        print('PASS',hashlib.sha256(data).hexdigest(),result['per_backend'])

if __name__ == '__main__':
    main()
