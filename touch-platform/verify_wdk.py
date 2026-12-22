#!/usr/bin/env python3
"""Verify the Microsoft RS5 subset and cross-link an ARMNT KMDF/VHF smoke image.

The image exists only in a temporary directory. It always returns an error
from DriverEntry. There are no install, signing or media operations here.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

BASE = Path(__file__).resolve().parents[1]
KIT = BASE / '.deps/wdk-rs5'
LLVM = BASE / 'desktop/.build/tools/usr'
INCLUDES = ['Include/10.0.17763.0/km', 'Include/10.0.17763.0/shared',
            'Include/10.0.17763.0/km/crt', 'Include/wdf/kmdf/1.27',
            'VC/14.15.26726/include']
LIBDIRS = ['Lib/10.0.17763.0/km/arm', 'Lib/wdf/kmdf/arm/1.27']
SMOKE = '''
#include <ntddk.h>
#include <wdf.h>
#include <vhf.h>
DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT object, PUNICODE_STRING path) {
    UNREFERENCED_PARAMETER(object);
    UNREFERENCED_PARAMETER(path);
    return STATUS_NOT_SUPPORTED;
}
/* These two uncalled functions retain genuine KMDF and VHF references. */
NTSTATUS WdkProbeKm(PDRIVER_OBJECT object, PUNICODE_STRING path, PWDF_DRIVER_CONFIG config) {
    return WdfDriverCreate(object, path, WDF_NO_OBJECT_ATTRIBUTES, config, WDF_NO_HANDLE);
}
NTSTATUS WdkProbeVhf(VHFHANDLE handle) {
    return VhfStart(handle);
}
'''


def header_overlay(kit, temp):
    # The WDK uses Windows-style case-insensitive includes. Preserve kit bytes.
    directories = []
    for relative in INCLUDES:
        path = kit / relative
        files = [{'type': 'file', 'name': item.name, 'external-contents': str(item)}
                 for item in sorted(path.iterdir()) if item.is_file()]
        directories.append({'type': 'directory', 'name': str(path), 'contents': files})
    overlay = temp / 'wdk-overlay.json'
    overlay.write_text(json.dumps({'version': 0, 'case-sensitive': False,
                                   'roots': directories}))
    return overlay


def verified_inputs():
    raw = (KIT / 'manifest.json').read_bytes()
    expected = 'f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f'
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('RS5 manifest differs from the verified EWDK extraction')
    manifest = json.loads(raw)
    for relative, record in manifest['files'].items():
        payload = (KIT / relative).read_bytes()
        if len(payload) != record['bytes'] or hashlib.sha256(payload).hexdigest() != record['sha256']:
            raise ValueError(f'changed EWDK input {relative}')
    return len(manifest['files'])


def inspect_image(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[:2] != b'MZ' or data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('invalid PE signature')
    machine, sections = struct.unpack_from('<HH', data, pe + 4)
    optional = pe + 24
    opt_size = struct.unpack_from('<H', data, pe + 20)[0]
    magic = struct.unpack_from('<H', data, optional)[0]
    subsystem = struct.unpack_from('<H', data, optional + 68)[0]
    entry = struct.unpack_from('<I', data, optional + 16)[0]
    if (machine, magic, subsystem) != (0x1c4, 0x10b, 1) or not entry:
        raise ValueError('expected an ARMNT PE32 native kernel image')
    spans = []
    for i in range(sections):
        off = optional + opt_size + 40 * i
        address, length, raw = struct.unpack_from('<III', data, off + 12)
        spans.append((address, length, raw))

    def rva(pos):
        for address, length, raw in spans:
            if address <= pos < address + length:
                return raw + pos - address
        raise ValueError('RVA outside section')

    imports = []
    i = rva(struct.unpack_from('<I', data, optional + 104)[0])
    while any(data[i:i + 20]):
        name = rva(struct.unpack_from('<I', data, i + 12)[0])
        imports.append(data[name:data.index(0, name)].decode('ascii'))
        i += 20
    print(f'ARMNT 0x{machine:04x}, PE32 native subsystem {subsystem}, {len(data)} bytes, imports {", ".join(imports)}')
    return set(name.lower() for name in imports)


def build_with_msvc(temp, sources, image):
    """Use the matching RS5 host-x64 ARM C compiler and linker inside a private prefix."""
    kit = temp / 'kit'
    kit.symlink_to(KIT, target_is_directory=True)
    toolroot = kit / 'VC/14.15.26726/bin/Hostx64'
    tool = toolroot / 'arm'
    env = os.environ.copy()

    def win(path):
        return 'Z:' + str(path).replace('/', chr(92))

    env.update(WINEPREFIX=str(temp / 'wine'), WINEARCH='win64', WINEDEBUG='-all',
               WINEPATH=win(tool) + ';' + win(toolroot / 'x64'), WINEESYNC='0',
               VSCMD_SKIP_SENDTELEMETRY='1', VSLANG='1033', WINEDLLOVERRIDES='mscoree,mshtml=')
    flags = ['/nologo', '/c', '/TC', '/kernel', '/GS', '/guard:cf', '/O1', '/Gy',
             '/D_ARM_=1', '/D_WIN32_WINNT=0x0A00',
             '/DNTDDI_VERSION=0x0A000006', '/DKMDF_VERSION_MAJOR=1', '/DKMDF_VERSION_MINOR=27']
    flags.extend('/I' + win(kit / p) for p in INCLUDES)
    objects = []
    try:
        for i, source in enumerate(sources):
            obj = temp / f'mocha-{i}.obj'
            command = ['wine', str(tool / 'cl.exe'), *flags, '/Fo' + win(obj), win(source)]
            subprocess.run(command, env=env, cwd=temp, check=True, timeout=100)
            objects.append(win(obj))
        libs = ['ntoskrnl.lib', 'hal.lib', 'wmilib.lib', 'vhfkm.lib', 'wdfdriverentry.lib',
                'wdfldr.lib', 'bufferoverflowfastfailk.lib', 'libcntpr.lib', 'cfg_support_v1.lib']
        subprocess.run(['wine', str(tool / 'link.exe'), '/nologo', '/machine:arm', '/driver',
                        '/subsystem:native,10.00', '/entry:FxDriverEntry', '/nodefaultlib',
                        '/opt:noref', '/dynamicbase', '/nxcompat', '/guard:cf', '/integritycheck',
                        '/out:' + win(image), *objects, *['/libpath:' + win(kit / p) for p in LIBDIRS],
                        *libs], env=env, cwd=temp, check=True, timeout=60)
    finally:
        # Scope shutdown to this temporary prefix, including its own server socket.
        subprocess.run(['wineserver', '-k'], env=env, timeout=10, check=False)


def main():
    count = verified_inputs()
    print(f'Verified SHA-256 for {count} files extracted from the Microsoft EWDK.', flush=True)
    env = os.environ.copy()
    env['LD_LIBRARY_PATH'] = ':'.join(map(str, [LLVM / 'lib/x86_64-linux-gnu', LLVM / 'lib/llvm-18/lib']))
    with tempfile.TemporaryDirectory(prefix='mocha-wdk-smoke-') as scratch:
        temp = Path(scratch)
        flags = ['-target', 'thumbv7-pc-windows-msvc', '-fms-compatibility-version=19.15',
                 '-fms-extensions', '-D_ARM_=1', '-D_KERNEL_MODE=1', '-D_WIN32_WINNT=0x0A00',
                 '-DNTDDI_VERSION=0x0A000006', '-DKMDF_VERSION_MAJOR=1', '-DKMDF_VERSION_MINOR=27',
                 '-ivfsoverlay', str(header_overlay(KIT, temp)), '-Os']
        for inc in INCLUDES:
            flags += ['-isystem', str(KIT / inc)]
        src, image = temp / 'wdk-smoke.c', temp / 'msvc-smoke.sys'
        src.write_text(SMOKE)
        subprocess.run([LLVM / 'bin/clang-18', *flags, '-c', src, '-o', temp / 'llvm-smoke.obj'],
                       env=env, check=True)
        print('Clang independently compiled the RS5 ARMNT KMDF/VHF interfaces.', flush=True)
        build_with_msvc(temp, [src], image)
        imports = inspect_image(image)
        if not {'ntoskrnl.exe', 'wdfldr.sys'} <= imports:
            raise ValueError(f'missing ARM kernel/framework imports in {imports}')


if __name__ == '__main__':
    main()
