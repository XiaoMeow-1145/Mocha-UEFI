#!/usr/bin/env python3
"""Build and replay the Mocha ARM32 desktop firmware with speaker and onboard SDIO devices."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / 'touch-board'))
import build_firmware as fw
from board_namespace import IASL, body
from release_inputs import RELEASE_ROOTS, frozen_source, release_source, windows_payload
from build_sd_diagnostic import ROOT, compile_object, require, run, sha

OUTPUT = ROOT / 'build/windows-avwifi-15035/board'
IMAGE = 'mocha15035-sd-desktop-avwifi.img'
WIFI = ROOT / 'wifi-board'
TF_TABLES = {'dsdt.aml': 'a1e32c1e1f0f79be966418c4104c22c1a59d7ad0165fad1ae7cd07fedb97a2d9',
             'dsdt-no-wifi.aml': '1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2'}


def replace_once(source, old, new):
    require(source.count(old) == 1, 'Unexpected ACPI source around ' + old[:50])
    return source.replace(old, new)


def dsdt(header, content):
    header = bytearray(header[:36])
    struct.pack_into('<I', header, 4, len(header) + len(content))
    header[9] = 0
    header[9] = -(sum(header) + sum(content)) & 255
    table = bytes(header) + content
    body(table, b'DSDT')
    return table


def prepare_namespace(work, inputs, base):
    current = fw.compile_namespace(work, inputs, base, 'desktop', True)
    scopes = []
    for name, source in [('AUD0', ROOT / 'audio-speaker/AUD0.asl'), ('SDC1', WIFI / 'SDC1.asl')]:
        run([IASL, '-we', '-p', work / name, source])
        scopes.append(body((work / (name + '.aml')).read_bytes(), b'SSDT'))
    always = body(current, b'DSDT') + scopes[0]
    complete = always + scopes[1]
    tables = [dsdt(current, payload) for payload in (always, complete)]
    original = (work / 'board-namespace.c').read_text()
    decl = 'static const u8 cpu_aml[] = {\n' + ','.join(map(hex, current[36:])) + '\n};'
    extended = '#include "mocha_wifi.h"\nstatic const u8 cpu_aml[] = {\n' + ','.join(map(hex, complete)) + '\n};'
    source = replace_once(original, decl, extended)
    old_fill = ('memcpy(tables->dsdt.aml, cpu_aml, sizeof(cpu_aml));\n\t'
                'winacpi_header(&tables->dsdt.header, "DSDT", sizeof(tables->dsdt), 2);')
    # Each appended body is a complete AML Scope. The Wi-Fi scope is last, so
    # shortening the copied body never requires patching an inner AML PkgLength.
    new_fill = (f'u32 aml_size = {len(always)};\n\t'
                'int status = mocha_wifi_prepare(udelay);\n\t'
                'if (status == WIFI_OK)\n\t\taml_size = sizeof(cpu_aml);\n\t'
                'else\n\t\tprintf("MOCHA SDMMC1 prepare failed: %d\\n", status);\n\t'
                'memcpy(tables->dsdt.aml, cpu_aml, aml_size);\n\t'
                'winacpi_header(&tables->dsdt.header, "DSDT", sizeof(tables->dsdt.header) + aml_size, 2);')
    (work / 'avwifi-acpi.c').write_text(replace_once(source, old_fill, new_fill))
    flags = ('-I' + str(WIFI), '-Werror')
    compile_object('common/.main.o.cmd', work / 'avwifi-acpi.c', work / 'acpi.o', flags)
    wifi_object = work / 'mocha_wifi.o'
    compile_object('common/.main.o.cmd', WIFI / 'mocha_wifi.c', wifi_object, flags)
    inputs.insert(inputs.index(str(work / 'acpi.o')) + 1, str(wifi_object))
    (work / 'SDC3.aml').write_bytes(tables[1])
    return tables


def check_namespace(path, wireless):
    target = path.with_suffix('')
    run([IASL, '-d', '-p', target, path])
    source = target.with_suffix('.dsl').read_text()
    expected = ['CPU0', 'SDC3', 'MTCH', 'AUD0']
    if wireless:
        expected += ['SDC1', 'WFN1', 'WFN2']
    require(re.findall(r'\bDevice\s*\((\w+)\)', source) == expected, 'Unexpected ACPI namespace')
    for hid in ['ACPI0007', 'MOCH0003', 'MCHA0001', 'MOCH0002'] + (['MOCH0001'] if wireless else []):
        require(source.count('"' + hid + '"') == 1, 'Missing or duplicate ACPI device ' + hid)
    return expected


def check_handoff(work, bundle, dtb, tables, revision=None):
    from handoff_check import board, machine, published, virtual
    # Import by filename. The storage regression tools also provide a module named verify.
    import importlib.util
    spec = importlib.util.spec_from_file_location('mocha_sdio_model', WIFI / 'verify.py')
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    symbols = board.syms(work / 'firmware.elf')
    def fresh():
        return machine(work / 'firmware.bin', symbols)
    checks = {}
    for scenario, ready, table in [('active', True, tables[1]), ('dpd_stuck', False, tables[0])]:
        vm = fresh()
        device = model.attach_mmio(vm.uc, scenario)
        delays = []
        def delay(us, *_):
            delays.append(us)
            return 0
        vm.intercept('udelay', delay)
        installed, result = published(vm, dtb, table, 'desktop')
        require(device.powers == ([0, 1] if ready else []), 'Unexpected WLAN power sequence')
        require(delays.count(100000) == (2 if ready else 0), 'Unexpected power stabilization delays')
        path = bundle / ('dsdt.aml' if ready else 'dsdt-no-wifi.aml')
        path.write_bytes(installed)
        checks[scenario] = dict(result, devices=check_namespace(path, ready), wifi_power=device.powers,
                                stabilization_delays_us=[us for us in delays if us == 100000])
    checks['touch_runtime'] = [virtual(fresh(), mapped, revision=revision) for mapped in (True, False)]
    checks['zero_i2c_va'] = virtual(fresh(), True, zero_i2c_va=True, revision=revision)
    return checks


def image_name(revision):
    return f'mocha-tf-r{revision}.img' if revision in (4, 5, 6) else IMAGE


def build(work, bundle, revision=None):
    payload = windows_payload(RELEASE_ROOTS[6]/'serviced') if revision == 6 else None
    require(sha(fw.DESKTOP) == fw.DESKTOP_SHA and sha(fw.OBJECTS / 'sd-windows.o') == fw.CARD_SHA and
            sha(fw.BASE / 'mocha-sdmmc3.dtb') == fw.DTB_SHA, 'Desktop boot inputs differ from reference')
    inputs, wrappers, base = fw.inputs_for(work, 'desktop')
    proof = fw.control(work, fw.DESKTOP, inputs, wrappers, base, 'desktop')
    tables = prepare_namespace(work, inputs, base)
    dtb, staged = fw.compile_efi(work, inputs)
    if revision is not None:
        proof.update(revision=revision, source_list_sha256=release_source(revision, staged))
    if payload:
        proof['paired_winpe'] = payload
    symbols = fw.link(work, inputs, 'firmware', wrappers)
    (work / 'u-boot').symlink_to(work / 'firmware.elf')
    binary = work / 'firmware.bin'
    image, suffix = fw.package_parts(fw.DESKTOP, binary, symbols, dtb, 'desktop')
    require(not suffix and 'mocha_wifi_prepare' in symbols, 'Unexpected desktop firmware layout')
    from board_checks import verify
    proof['boot'] = verify(work, 'desktop', symbols, binary, tables[1], revision)
    proof['modeled_handoff'] = check_handoff(work, bundle, dtb, tables, revision)
    dsdt_hashes = {name: sha(bundle / name) for name in TF_TABLES}
    require(dsdt_hashes == TF_TABLES, 'ACPI differs from the six-driver TF desktop firmware')
    output = image_name(revision)
    (bundle / output).write_bytes(image)
    proof['tf_dsdt_sha256'] = dsdt_hashes
    proof['symbols'] = fw.record_symbols(work, bundle, binary, symbols)
    proof.update(image=output, sha256=sha(bundle / output), size_bytes=len(image),
                 boot_target='external SD GPT ESP', sd_policy_sha256=fw.CARD_SHA, dtb_sha256=sha(dtb),
                 wifi_source_sha256=sha(WIFI / 'mocha_wifi.c'), touch_source_sha256=staged, hardware_tested=False)
    fw.write_json(bundle / 'verification.json', proof)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', type=int, choices=RELEASE_ROOTS, help='Select the frozen TF desktop release')
    parser.add_argument('--out', type=Path, help='New directory for the verified firmware')
    args = parser.parse_args()
    if args.revision is not None:
        frozen_source(args.revision)
    default = RELEASE_ROOTS[args.revision]/'desktop' if args.revision else OUTPUT
    dest = (args.out or default).absolute()
    require(not os.path.lexists(dest), 'Output directory already exists: ' + str(dest))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mocha-avwifi-') as scratch, tempfile.TemporaryDirectory(dir=dest.parent) as stage:
        bundle = Path(stage) / 'board'
        bundle.mkdir()
        build(Path(scratch), bundle, args.revision)
        require(not os.path.lexists(dest), 'Output appeared during build: ' + str(dest))
        bundle.rename(dest)
    output = dest / image_name(args.revision)
    print(output, sha(output))
