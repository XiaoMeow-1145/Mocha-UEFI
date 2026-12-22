#!/usr/bin/env python3
"""Check the shipped R6 image and designated upstream Git blobs without booting anything."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BOARD = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/desktop'
PIN = '8e2ed51f321777d3e1f21d9d72effaa9420ddd4e'
IMAGE = 'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c'
TABLES = {'active': ('dsdt.aml', 'a1e32c1e1f0f79be966418c4104c22c1a59d7ad0165fad1ae7cd07fedb97a2d9'),
          'dpd_stuck': ('dsdt-no-wifi.aml', '1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2')}
BLOBS = {
    'arch/arm/boot/dts/tegra124-mocha.dts': '1bd569cb2560dc2ed05d5ce9503dc8152b8a5ab7',
    'arch/arm/mach-tegra/board-ardbeg-sdhci.c': 'b7455fca5916cb48e6fd53d7174481f3a78fdd32',
    'drivers/net/wireless/bcmdhd/dhd_sdio.c': '4979598017d3fa1f7042670f90cc86454fdfd50b',
    'drivers/net/wireless/bcmdhd/include/sbsdio.h': '0196257699eb99d0d709a8d3b0b3035a42a55e9a',
    'sound/soc/codecs/rt5671.c': '3c6b52aa8fc515758439d790b1ab96c20b828ea3',
    'sound/soc/codecs/tfa98xx.c': '1cd21f2aa3fdff9c64acf18948feb77c95e707f6',
    'sound/soc/tegra/tegra30_i2s.c': '4ad48e040654d993e323363f6ec9b2ab75e9acf2',
    'sound/soc/tegra/tegra_rt5671.c': '5f9f593d5d19134033f3870121216c71a217d4cf',
}
BASE_DEVICES = ['CPU0', 'SDC3', 'MTCH', 'AUD0']
AUDIO_MEM = [(0x60006000, 0x500), (0x7000e5a8, 4), (0x70003338, 0x18), (0x700031a0, 8),
             (0x6000d384, 4), (0x6000d588, 4), (0x6000d088, 4), (0x7000c000, 0x90),
             (0x60020000, 0x30), (0x60021000, 0x28), (0x70300000, 0x20), (0x70300810, 4), (0x70301000, 0x68)]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check_sources(treefile, roots):
    tree = json.loads(treefile.read_bytes())
    prefix = 'https://api.github.com/repos/MiPadLinux/android_kernel_xiaomi_mocha/git/trees/'
    require(tree['sha'] == PIN and tree['url'] == prefix + PIN and tree['truncated'] is False, 'Wrong commit tree')
    entries = {r['path']: r for r in tree['tree'] if r['type'] == 'blob'}
    results = {}
    for name, expected in BLOBS.items():
        local = [root / name for root in roots if (root / name).is_file()]
        require(local and entries[name]['sha'] == expected, 'Missing expected Git blob: ' + name)
        raw = local[0].read_bytes()
        require(len(raw) == entries[name]['size'] and all(p.read_bytes() == raw for p in local[1:]), 'Divergent copies: ' + name)
        obj = b'blob ' + str(len(raw)).encode('ascii') + b'\x00' + raw
        require(hashlib.sha1(obj).hexdigest() == expected, 'Git blob mismatch: ' + name)
        results[name] = dict(git_blob=expected, sha256=sha(raw), bytes=len(raw))
    return results


def resources(dsl, name, expected, irq, hid):
    part = dsl.split('Device (' + name + ')', 1)[1].split('Device (', 1)[0]
    require('Name (_HID, "' + hid + '")' in part, 'Unexpected HID for ' + name)
    mem = re.findall(r'Memory32Fixed\s*\(ReadWrite,\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+)', part, re.I)
    found = [(int(a, 16), int(b, 16)) for a, b in mem]
    interrupt = re.findall(r'Interrupt\s*\(ResourceConsumer,\s*Level,\s*ActiveHigh,\s*Exclusive[^)]*\)\s*\{\s*(0x[0-9A-Fa-f]+)', part)
    require(found == expected and [int(v, 16) for v in interrupt] == [irq], 'Unexpected resources: ' + name)
    return dict(hid=hid, mmio=[(hex(a), hex(b)) for a, b in found], gsi=irq)


def firmware():
    fw = (BOARD / 'mocha-tf-r6.img').read_bytes()
    old = json.loads((BOARD / 'verification.json').read_bytes())
    sym = (BOARD / 'firmware.nm').read_bytes()
    require(fw[:8] == b'ANDROID!' and sha(fw) == IMAGE and sha(sym) == old['symbols']['sha256'], 'Wrong R6 firmware or symbol map')
    kernel_bytes = struct.unpack_from('<I', fw, 8)[0]
    page = struct.unpack_from('<I', fw, 36)[0]
    symbols = {k.decode('ascii'): int(v, 16) for v, k in re.findall(rb'^([0-9a-fA-F]+)\s+\w\s+(_start|cpu_aml)$', sym, re.M)}
    start = page + symbols['cpu_aml'] - symbols['_start']
    require(page == 2048 and page < start < page + kernel_bytes <= len(fw) and start == old['boot']['linked_dsdt_body_offset'], 'Wrong linked AML offset')
    report = {}
    with tempfile.TemporaryDirectory(prefix='mocha-r6-aml-') as temp:
        for mode, (name, pin) in TABLES.items():
            table = (BOARD / name).read_bytes()
            body = table[36:]
            require(table[:4] == b'DSDT' and struct.unpack_from('<I', table, 4)[0] == len(table) and not sum(table) % 256 and sha(table) == pin, 'Invalid DSDT: ' + name)
            require(fw[start:start + len(body)] == body, 'Published DSDT does not match bytes in boot image: ' + name)
            temp_prefix = Path(temp) / mode
            subprocess.run([str(ROOT/'.deps/acpica/usr/bin/iasl'), '-d', '-p', str(temp_prefix), str(BOARD/name)], capture_output=True, check=True)
            dsl = re.sub(r'//[^\n]*|/\*.*?\*/', '', temp_prefix.with_suffix('.dsl').read_text(), flags=re.S)
            nodes = re.findall(r'\bDevice\s*\((\w+)\)', dsl)
            require(nodes == BASE_DEVICES + (['SDC1', 'WFN1', 'WFN2'] if mode == 'active' else []), 'Wrong node list')
            logged = old['modeled_handoff'][mode]
            require(logged['installed_dsdt_sha256'] == pin and logged['devices'] == nodes and logged['wifi_power'] == ([0, 1] if mode == 'active' else []), 'Handoff receipt disagrees')
            entry = dict(sha256=pin, bytes=len(table), embedded_body_bytes=len(body), nodes=nodes,
                         audio=resources(dsl, 'AUD0', AUDIO_MEM, 136, 'MOCH0002'),
                         storage=resources(dsl, 'SDC3', [(0x700b0400, 0x200)], 51, 'MOCH0003'))
            require('Name (_HID, "MCHA0001")' in dsl, 'Touch HID absent')
            if mode == 'active':
                entry['wireless_host'] = resources(dsl, 'SDC1', [(0x700b0000, 0x200)], 46, 'MOCH0001')
                for dev, adr in [('WFN1', 'One'), ('WFN2', '0x02')]:
                    require(re.search(r'Device\s*\(' + dev + r'\)\s*\{\s*Name\s*\(_ADR, ' + adr + r'\)', dsl), 'Unexpected SDIO function ' + dev)
            report[mode] = entry
    return dict(sha256=IMAGE, linked_aml_image_offset=start, size=len(fw), tables=report)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--tree', type=Path, required=True)
    ap.add_argument('--source', action='append', type=Path, required=True)
    args = ap.parse_args()
    print(json.dumps(dict(commit=PIN, blobs=check_sources(args.tree, args.source), r6=firmware(),
                          boundary='Git blob and Android boot image/AML byte checks only; no device, OS, radio or audio exercised.'), indent=2))


if __name__ == '__main__':
    main()
