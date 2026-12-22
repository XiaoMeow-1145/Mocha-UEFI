#!/usr/bin/python3 -B
"""Host-native structural check for the 4-CPU MADT publisher candidate.

Compiles a little-endian fixture from passive-acpi-4cpu.c, exercises both
the 1-CPU and 4-CPU table fills, and verifies MADT/DSDT contents.
Produces receipt.json; re-run with --verify to compare against it.
"""
import argparse
import hashlib
import json
import re
import struct
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT  = HERE.parents[1]
sys.path[:0] = [str(TRIAD / 'board'), str(ROOT / 'windows-desktop/touch-board'), str(ROOT / 'windows-desktop')]

from build_sd_diagnostic import require, sha
from host_gates import fill


def sha256hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

SOURCE_C = HERE / 'passive-acpi-4cpu.c'
RESULT   = HERE / 'receipt.json'
IASL     = ROOT / '.deps/acpica/usr/bin/iasl'

GICC_ENTRY_SIZE = 76


def check_madt(m, n):
    """Verify MADT has exactly n enabled GICCs then one GICD."""
    require(m[:4] == b'APIC' and not (sum(m) & 255), 'MADT checksum or signature')
    for i in range(n):
        pos = 44 + i * GICC_ENTRY_SIZE
        require(m[pos:pos + 2] == bytes([11, GICC_ENTRY_SIZE]),
                'GICC[%d] type or length' % i)
        # Fields: cpu_if_num, acpi_proc_uid, flags, parking_proto_version,
        #         perf_gsiv, parked_addr (Q), phys_base (Q)
        cpu_if, uid, flags, proto, perf, parked, phys = struct.unpack_from(
            '<5IQQ', m, pos + 4)
        mpidr, = struct.unpack_from('<Q', m, pos + 68)
        require(cpu_if == i,  'GICC[%d] cpu_if_num=%d'   % (i, cpu_if))
        require(uid    == i,  'GICC[%d] uid=%d'           % (i, uid))
        require(flags  == 1,  'GICC[%d] not enabled'      % i)
        require(proto  == 1,  'GICC[%d] parking_proto=%d' % (i, proto))
        # host_gates MAIN seeds pmu_gsiv_all={176,177,178,179}
        require(perf == 176 + i, 'GICC[%d] perf_gsiv=%d' % (i, perf))
        require(parked == 0x80800000 + i * 4096,
                'GICC[%d] parked_addr=0x%x' % (i, parked))
        require(phys == 0x50042000, 'GICC[%d] phys_base=0x%x' % (i, phys))
        require(mpidr  == i,  'GICC[%d] mpidr=%d'         % (i, mpidr))
    # GICD immediately after all GICCs
    require(m[44 + n * GICC_ENTRY_SIZE:44 + n * GICC_ENTRY_SIZE + 2] == bytes([12, 24]),
            'GICD type/length missing or wrong')
    require(len(m) == 44 + n * GICC_ENTRY_SIZE + 24,
            'MADT length=%d for n=%d' % (len(m), n))
    rows = []
    for i in range(n):
        pos = 44 + i * GICC_ENTRY_SIZE
        cpu_if, uid, flags, proto, perf, parked, phys = struct.unpack_from(
            '<5IQQ', m, pos + 4)
        mpidr, = struct.unpack_from('<Q', m, pos + 68)
        rows.append(dict(index=i, cpu_if_num=cpu_if, uid=uid, enabled=bool(flags & 1),
                         parking_proto=proto, perf_gsiv=perf,
                         parked_addr=hex(parked), gicc_base=hex(phys), mpidr=hex(mpidr)))
    gicd_base, = struct.unpack_from('<Q', m, 44 + n * GICC_ENTRY_SIZE + 8)
    return dict(bytes=len(m), sha256=sha256hex(m), gicc_count=n, gicc=rows,
                gicd=dict(base=hex(gicd_base), version=m[44 + n * GICC_ENTRY_SIZE + 20]))


def check_dsdt(aml_bytes, work, n):
    """Decompile the DSDT and check the processor device list."""
    aml_path = work / ('dsdt-%dcpu.aml' % n)
    aml_path.write_bytes(aml_bytes)
    stem = work / ('acpica-%dcpu' % n)
    import subprocess
    subprocess.run([IASL, '-d', '-p', stem, aml_path], check=True, capture_output=True)
    dsl = re.sub(r'//[^\n]*|/\*.*?\*/', '',
                 stem.with_suffix('.dsl').read_text(), flags=re.S)
    devices = re.findall(r'\bDevice\s*\((\w+)\)', dsl)
    expected = ['CPU0', 'SDC3', 'MTCH', 'AUD0'] + (['CPU1', 'CPU2', 'CPU3'] if n == 4 else [])
    require(devices == expected,
            'n=%d wrong devices: %s' % (n, devices))
    require(dsl.count('"ACPI0007"') == n,
            'n=%d wrong processor HID count' % n)
    return dict(bytes=len(aml_bytes), sha256=sha(aml_path), devices=devices,
                processor_device_count=n)


def measure(work):
    text = SOURCE_C.read_text()
    branches = fill(work, 'check-4cpu-madt', text)
    result = dict(
        schema='mocha-cpu-mp-madt-check/1',
        source_sha256=sha(SOURCE_C),
        note='Host-native fixture only. GIC, PMU and parking addresses are synthetic '
             '(0x50041000/0x50042000/0x80800000). No target hardware, firmware, AP '
             'startup code, or Windows image is exercised.',
    )
    for n in (1, 4):
        tables = branches[n]
        result['cpu%d' % n] = dict(
            madt=check_madt(tables['APIC'], n),
            dsdt=check_dsdt(tables['DSDT'], work, n),
            tables={k: dict(bytes=len(v), sha256=sha256hex(v)) for k, v in tables.items()},
        )
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--verify', action='store_true',
                   help='compare fresh output to recorded receipt.json')
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-4cpu-madt-', dir='/var/tmp') as tmp:
        result = measure(Path(tmp))
    if args.verify:
        stored = json.loads(RESULT.read_bytes())
        require(result == stored, 'Receipt mismatch')
        print('OK:', result['source_sha256'])
    else:
        text = json.dumps(result, indent=2)
        print(text)
        RESULT.write_text(text + '\n')
        print('Written:', RESULT, file=sys.stderr)


if __name__ == '__main__':
    main()
