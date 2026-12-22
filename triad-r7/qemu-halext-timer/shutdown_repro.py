#!/usr/bin/python3 -B
"""Shutdown of the 15035 PE in QEMU with and without a working ResetSystem runtime service (host only).

The Mocha firmware links U-Boot's weak efi_reset_system(): after ExitBootServices it returns to the caller
without doing anything (lib/efi_loader/efi_runtime.c). The QEMU firmware normally has the PSCI one. Here:

  reset-stub   fw-ctl as it is: its .config has CONFIG_SYSRESET_PSCI but not CONFIG_PSCI_RESET, so the weak
               placeholder is linked there too
  reset-gpio   fw-ctl-reset: the same build plus a strong run-time efi_reset_system() appended to the ACPI
               source file. It drives the machine's power-off or reset line (a PL061 at 0x090b0000, registered
               as run-time MMIO so that Windows maps it): how this QEMU machine really stops.

Both boot the same PE; its script ends with `wpeutil shutdown`. The run lasts until the machine stops or the
timeout; the last frame is kept in runs/<case>/last.png. Nothing here is a Mocha board.
"""
import argparse, hashlib, importlib.util, json, shutil, sys, tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location('mocha_' + name, HERE / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RESET_C = r'''
#include <efi_loader.h>
#include <asm/io.h>
/* QEMU virt with secure=on: a PL061 at 0x090b0000 whose line 0 powers the machine off and line 1 resets it. */
static u8 *mocha_pwr_gpio __efi_runtime_data = (u8 *)0x090b0000;

efi_status_t efi_reset_system_init(void)
{
	return efi_add_runtime_mmio(&mocha_pwr_gpio, 0x1000);
}

void __efi_runtime EFIAPI efi_reset_system(enum efi_reset_type reset_type, efi_status_t reset_status,
					   unsigned long data_size, void *reset_data)
{
	u8 line = reset_type == EFI_RESET_SHUTDOWN ? 1 : 2;

	writeb(line, mocha_pwr_gpio + 0x400);		/* direction: output */
	writeb(line, mocha_pwr_gpio + (line << 2));	/* drive that line high */
	for (;;)
		;
}
'''


def firmware():
    bf = load('build_fw')
    snapshot = (bf.OLD / 'firmware-src/cmd/mocha_winacpi.c').read_text()
    with tempfile.TemporaryDirectory(prefix='mocha-noreset-fw-', dir='/var/tmp') as tmp:
        info = bf.build(Path(tmp), 'ctl-reset', snapshot + RESET_C)
        syms = (Path(tmp) / 'obj-ctl-reset/System.map').read_text().splitlines()
    kind = [line.split()[1] for line in syms if line.endswith(' efi_reset_system')]
    if kind != ['T']:
        raise SystemExit(f'FAIL: efi_reset_system is not the strong one: {kind}')
    (HERE / 'fw-ctl-reset/firmware.json').write_text(json.dumps(dict(info,                                                                      efi_reset_system='appended to the ACPI source: secure PL061 line 0 (power off) / 1 (reset), run-time MMIO', config_edit=None), indent=2) + '\n')
    return info


def run(case, timeout):
    r = load('run')
    marker = 'echo FINISHED>DONE.TXT'
    if r.GUEST.count(marker) != 1:
        raise SystemExit('FAIL: guest script changed')
    r.GUEST = r.GUEST.replace(marker, 'echo SHUTTING>DONE.TXT')       # keep the run going past the shutdown
    fw = HERE / ('fw-ctl' if case == 'reset-stub' else 'fw-ctl-reset') / 'u-boot.bin'
    out = HERE / 'runs' / ('shutdown-' + case)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir='/var/tmp', prefix='mocha-shutdown-run-') as tmp:
        work = Path(tmp)
        image, inputs = r.prepare(work, False)
        result = dict(case='shutdown-' + case, scope='QEMU virt, Microsoft 15035 ARM32 PE. Host only; not a Mocha board result.',
                      qemu_sha256=r.sha(HERE / 'qemu-system-arm'), firmware=str(fw.relative_to(HERE)),
                      firmware_sha256=r.sha(fw), inputs=inputs, guest=r.guest(work, image, fw, 1, False, timeout, out))
    g = result['guest']
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(case=case, end=g['end'], seconds=g['seconds'], done=g['done'], info=g['info'][:4]), indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('step', choices=('firmware', 'reset-gpio', 'reset-stub'))
    ap.add_argument('--timeout', type=int, default=420)
    a = ap.parse_args()
    print(json.dumps(firmware(), indent=1)) if a.step == 'firmware' else run(a.step, a.timeout)
