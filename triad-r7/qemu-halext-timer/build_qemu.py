#!/usr/bin/python3 -B
"""Build the QEMU for the HAL-extension timer experiment (host only; no device).

QEMU 8.2.2 (the pinned Ubuntu source in build/qemu-a15-pmu.YGTpUhRr) with:
  - the project's PMUv2 patch (as every QEMU that booted 15035 here);
  - build/qemu-rt8-timer's Tegra30 timer and RTC model on the virt machine (tegra30-timer=on), applied
    with that directory's own write_patch();
  - one opt-in test knob: with MOCHA_AP_CNTFRQ_ZERO set in the environment, every CPU but CPU0 resets
    with CNTFRQ = 0 (what the board showed on 2026-12-20 22:24). Without it the binary behaves as stock.
Output: qemu-system-arm and qemu-model.json in this directory.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
RT8 = PROJECT / 'build/qemu-rt8-timer'
RT8_SHA = None            # filled below; the recipe file is pinned by hash
PINS = {
    RT8 / 'build.py': '',
    RT8 / 'device/tegra30_timer.c': '',
    RT8 / 'device/tegra30_rtc.c': '',
    RT8 / 'device/tegra30_time.h': '',
    RT8 / 'device/virt-tegra30-time.inc.c': '',
}
KNOB_OLD = '    cpu->env.cp15.c14_cntfrq = cpu->gt_cntfrq_hz;\n'
KNOB_NEW = ('    cpu->env.cp15.c14_cntfrq = (CPU(cpu)->cpu_index && getenv("MOCHA_AP_CNTFRQ_ZERO")) ?\n'
            '                               0 : cpu->gt_cntfrq_hz;\n')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    jobs = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    pins = {str(p.relative_to(PROJECT)): sha(p) for p in PINS}
    spec = importlib.util.spec_from_file_location('rt8_build', RT8 / 'build.py')
    rt8 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rt8)
    sources = rt8.check_source_archives()
    config = rt8.DEVICE_CONFIG + ('USB_STORAGE_CLASSIC', 'SCSI')
    qdevs = rt8.REQUIRED_QDEVS + ('usb-storage', 'scsi-hd')
    with tempfile.TemporaryDirectory(prefix='mocha-halext-qemu-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        src, obj = work / 'source', work / 'obj'
        obj.mkdir()
        patch = HERE / 'qemu-8.2-virt-tegra30-time.patch'
        with (HERE / 'qemu-build.log').open('w', buffering=1) as log:
            def run(argv, cwd):
                print('+', *argv, file=log, flush=True)
                subprocess.run(argv, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, check=True)
            run(['dpkg-source', '--no-check', '-x', rt8.DSC, src], work)
            run(['patch', '-p1', '--fuzz=0', '-i', rt8.PMU_PATCH], src)
            rt8.write_patch(src, patch)
            run(['patch', '-p1', '--fuzz=0', '-i', patch], src)
            helper = src / 'target/arm/helper.c'
            text = helper.read_text()
            if text.count(KNOB_OLD) != 1:
                raise SystemExit('FAIL: CNTFRQ reset anchor not found exactly once')
            helper.write_text(text.replace(KNOB_OLD, KNOB_NEW))
            (src / 'configs/devices/arm-softmmu/full-system.mak').write_text(
                ''.join(f'CONFIG_{name}=y\n' for name in config))
            run([src / 'configure', '--target-list=arm-softmmu', '--python=/usr/bin/python3',
                 '--without-default-features', '--without-default-devices',
                 '--with-devices-arm=full-system', '--enable-tcg', '--enable-fdt=system',
                 '--enable-pixman', '--enable-vnc', '--disable-debug-info', '--disable-docs',
                 '--disable-werror', '--disable-tools', '--disable-guest-agent',
                 '--disable-install-blobs', '--disable-download'], obj)
            run(['ninja', '-j', str(jobs), 'qemu-system-arm'], obj)
            binary = work / 'qemu-system-arm-stripped'
            run(['install', '-s', '-m', '0755', obj / 'qemu-system-arm', binary], work)
        devices = subprocess.check_output([binary, '-device', 'help'], text=True)
        missing = [n for n in qdevs if f'name "{n}"' not in devices]
        if missing:
            raise SystemExit(f'FAIL: missing QEMU devices {missing}')
        dest = HERE / 'qemu-system-arm'
        shutil.copy2(binary, HERE / 'qemu-system-arm.ready')
        os.replace(HERE / 'qemu-system-arm.ready', dest)
    report = dict(package=rt8.DSC.name, sources=sources, pinned=pins, pmuv2_patch_sha256=sha(rt8.PMU_PATCH),
                  tegra30_patch_sha256=sha(patch), cntfrq_knob=dict(file='target/arm/helper.c', old=KNOB_OLD, new=KNOB_NEW),
                  device_config=config, checked_devices=qdevs, sha256=sha(dest), bytes=dest.stat().st_size,
                  version=subprocess.check_output([dest, '--version'], text=True).splitlines()[0])
    (HERE / 'qemu-model.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
