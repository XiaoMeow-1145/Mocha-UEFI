#!/usr/bin/env python3
"""Regress the current jack callback and, with --driver, a newly linked private SYS."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
from replay import BASIC, DriverImage, Frozen, GET, INVALID_DEVICE_REQUEST, ROOT, SYS_SHA, require

HERE = Path(__file__).resolve().parent
SOURCE = ROOT / 'audio-windows/filters.cpp'
HEADER = ROOT / 'audio-windows/endpoint.h'
TOOL_ROOT = ROOT / 'desktop/.build/tools/usr'
OVERFLOW, TOO_SMALL = 0x80000005, 0xc0000023
FLAGS = struct.pack('<I', BASIC | GET)
DESCRIPTION = struct.pack('<10I', BASIC | GET, 40, *([0] * 8))
JACK_DATA = {1: struct.pack('<9I', 36, 1, 3, 0, 7, 14, 1, 1, 1),
             2: struct.pack('<4I', 16, 1, 0, 0)}
# Label, PinId (None means no instance), instance length. First two are complete KSP_PIN tails.
INSTANCES = [('bridge', 0, 8), ('speaker', 1, 8), ('no instance', None, 0),
             ('short PinId', 1, 3), ('out-of-range pin', 0xffffffff, 8), ('PinId only', 1, 4)]


def tool(var, name, fallback):
    path = os.environ.get(var) or shutil.which(name) or str(TOOL_ROOT / fallback)
    if not shutil.which(path):
        raise SystemExit(f'{name} required for freestanding Thumb test; set {var}')
    return path


def compile_callback(tmp):
    # Compile the adjacent live bodies and the live pin declaration; no patch or frozen source digest.
    text = SOURCE.read_text()
    start, end = text.index('static NTSTATUS BasicSupport('), text.index('static NTSTATUS ProposeFormat(')
    pin_decl, = [line for line in HEADER.read_text().splitlines() if line.startswith('static const ULONG TopologyBridgePin')]
    fragment = tmp / 'callback.cpp'
    fragment.write_text('\n'.join(('#include "callback-abi.h"', pin_decl, text[start:end],
                                     'extern "C" __attribute__((section(".text.entry"))) NTSTATUS callback(PPCPROPERTY_REQUEST r) { return JackProperty(r); }', '')))
    (tmp / 'raw.ld').write_text('''SECTIONS {
      . = 0x800000;
      .text : { KEEP(*(.text.entry)) *(.text .text.*) *(.rodata .rodata.*) }
      /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) *(.ARM.attributes) }
    }
''')
    env = dict(os.environ, TMPDIR=str(tmp), LC_ALL='C')
    subprocess.run([tool('CLANG', 'clang', 'bin/clang-18'), '-target', 'armv7-none-eabi', '-mcpu=cortex-a9',
                    '-mthumb', '-mfloat-abi=soft', '-std=c++14', '-Os', '-ffreestanding', '-fno-exceptions',
                    '-fno-rtti', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-I', HERE,
                    '-c', fragment, '-o', 'callback.o'], cwd=tmp, env=env, check=True)
    subprocess.run([tool('LD_LLD', 'ld.lld', 'lib/llvm-18/bin/ld.lld'), '-m', 'armelf', '-T', 'raw.ld',
                    '--entry=callback', '--oformat=binary', 'callback.o', '-o', 'callback.bin'],
                   cwd=tmp, env=env, check=True)
    return (tmp / 'callback.bin').read_bytes()


def map_address(text, symbol, driver, owner='filters.obj'):
    # MSVC MAP: section:offset, decorated name, preferred VA, flags (for functions), object.
    matches = re.findall(r'^ *([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+' + re.escape(symbol) +
                         r'\s+([0-9a-fA-F]{8})(?: +f)? +' + re.escape(owner) + r' *$', text, re.MULTILINE)
    require(len(matches) == 1, f'expected one {owner} definition of {symbol} in link map')
    section, offset, address = (int(word, 16) for word in matches[0])
    require(1 <= section <= len(driver.pe.sections), f'bad map section for {symbol}')
    require(address == driver.base + driver.pe.sections[section - 1].VirtualAddress + offset,
            f'map address disagrees with PE section layout for {symbol}')
    return address


def verified_artifact(path, map_path, report_path):
    report = json.loads(report_path.read_text())
    blob, map_bytes = path.read_bytes(), map_path.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    require(report['endpoint_only'] is False and report['target'] == 'ARMNT 15035', 'expected full ARMNT 15035 build')
    require(report['sys_sha256'] == digest, 'SYS hash does not match build.json')
    require(report['map_sha256'] == hashlib.sha256(map_bytes).hexdigest(), 'map hash does not match build.json')
    for source in (SOURCE, HEADER):
        key = source.relative_to(ROOT).as_posix()
        require(report['sources'][key]['sha256'] == hashlib.sha256(source.read_bytes()).hexdigest(),
                f'build.json does not match live {key}')
    driver = DriverImage(blob)
    security = driver.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # PE security directory uses file offsets
    require((security.VirtualAddress, security.Size) == (0, 0), 'expected unsigned private candidate')
    return driver, map_bytes.decode('ascii').replace('\r\n', '\n'), digest


def linked_candidate(path, map_path, report_path):
    driver, text, digest = verified_artifact(path, map_path, report_path)
    topology = map_address(text, '?TopologyFilter@@3UPCFILTER_DESCRIPTOR@@A', driver)
    callback = map_address(text, '?JackProperty@@YAJPAU_PCPROPERTY_REQUEST@@@Z', driver)
    items = list(driver.bindings_at(topology))
    require(all((target & ~1) == callback for _, _, target in items),
            'linked topology property item does not point to the mapped JackProperty')
    print(f'Linked SYS SHA256 {digest}; TopologyFilter RVA 0x{topology-driver.base:x}, '
          f'IDs 1 and 2 -> JackProperty RVA 0x{callback-driver.base:x}')
    return driver, items


def expected(prop, valid_pin, verb, cap, *, frozen):
    untouched = b'\xa5' * cap
    if not valid_pin and (verb != BASIC or not frozen):
        return INVALID_DEVICE_REQUEST, cap, untouched
    data = (DESCRIPTION if cap >= len(DESCRIPTION) else FLAGS) if verb == BASIC else JACK_DATA[prop]
    if not cap:
        return OVERFLOW, len(data), untouched
    if cap < len(data):
        return TOO_SMALL, len(data), untouched
    return 0, len(data), data + untouched[len(data):]


def assert_result(got, want, label):
    if got != want:
        def describe(result):
            status, size, data = result
            return f'status=0x{status:08x} ValueSize={size} bytes={data.hex()}'
        raise ValueError(f'{label}: got {describe(got)}; expected {describe(want)}')


def compare(frozen, code, candidate):
    baseline = list(frozen.jack_items())
    if candidate is not None:
        linked, items = candidate
    tested = changed = 0
    for index, (prop, item, target) in enumerate(baseline):
        size = len(JACK_DATA[prop])
        capacities = [(BASIC, (0, 3, 4, 39, 40, 44)), (GET, (0, size - 1, size, size + 4))]
        for name, pin, length in INSTANCES:
            valid_pin = pin == 1 and length >= 4
            for verb, caps in capacities:
                for cap in caps:
                    request = (pin, verb, cap)
                    key = f'Jack ID {prop}, {name}, verb 0x{verb:x}, capacity {cap}'
                    old = frozen.call(item, target, *request, instance_size=length)
                    live = frozen.call(item, target, *request, instance_size=length, source_code=code)
                    assert_result(old, expected(prop, valid_pin, verb, cap, frozen=True), key + ' (signed)')
                    want = expected(prop, valid_pin, verb, cap, frozen=False)
                    assert_result(live, want, key + ' (live source)')
                    if candidate is not None:
                        linked_prop, linked_item, linked_target = items[index]
                        require(linked_prop == prop, 'different linked property ID')
                        actual = linked.call(linked_item, linked_target, *request, instance_size=length)
                        assert_result(actual, want, key + ' (linked SYS)')
                    require((old != live) == (not valid_pin and verb == BASIC), key + ': unintended delta')
                    tested += 1
                    changed += old != live
    require((tested, changed) == (120, 48), 'incomplete request matrix')
    sampled = 'signed SYS, live source, linked SYS' if candidate is not None else 'signed SYS, live source ONLY (no linked candidate tested)'
    print(f'PASS {tested} request shapes: {sampled}; only {changed} non-speaker/invalid-instance BASICSUPPORT results differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--driver', type=Path, help='private build unsigned/MochaAud.sys; test its real linked callbacks')
    parser.add_argument('--map', type=Path, help='exact MSVC link map (default: build directory/MochaAud.map)')
    parser.add_argument('--build-json', type=Path, help='exact full build manifest (default: build directory/build.json)')
    args = parser.parse_args()
    if (args.map or args.build_json) and not args.driver:
        parser.error('--map and --build-json require --driver')
    candidate = None
    if args.driver:
        root = args.driver.resolve().parent.parent
        candidate = linked_candidate(args.driver, args.map or root / 'MochaAud.map', args.build_json or root / 'build.json')
    frozen = Frozen()
    print(f'Frozen SYS SHA256 {SYS_SHA}')
    with TemporaryDirectory(dir=HERE, prefix='.compare-') as tmp:
        code = compile_callback(Path(tmp))
    compare(frozen, code, candidate)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f'FAIL: {exc}')
