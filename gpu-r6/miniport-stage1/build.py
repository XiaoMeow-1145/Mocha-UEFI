#!/usr/bin/python3
"""Compile an unsigned ARMNT KMDF candidate; inspect only files, never install."""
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
import tempfile

sys.dont_write_bytecode = True
import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
KIT = ROOT / '.deps/wdk-rs5'
LLVM = ROOT / 'desktop/.build/tools/usr'
FRAMEWORK = ROOT / 'touch/vhf/.build/kmdf-1.21'
MEDIA = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
WIMTOOL = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
WIM_SHA = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
BASE = 'MochaGpuGate'
COMMIT = '8e2ed51f321777d3e1f21d9d72effaa9420ddd4e'
BLOBS = {
    'arch/arm/boot/dts/tegra124-mocha.dts': '1bd569cb2560dc2ed05d5ce9503dc8152b8a5ab7',
    'arch/arm/boot/dts/tegra124-soc.dtsi': '5c8402329aec834effc51e06c7e6bee2b3a88fd9',
    'arch/arm/mach-tegra/iomap.h': 'e8d900f2120105114af853de7efaa88d41f3a149',
    'arch/arm/mach-tegra/include/mach/irqs.h': 'c1fc447a47a22d11844a7c650a134ef41cdcd367',
    'drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c': 'c94d35176c11402da98d9fcab7dda72406269962',
}

# A separate ARM COFF probe, never linked into the SYS. Both callback offsets
# and WDF table indices come from the same WDK headers/target/flags as the SYS.
FUNCS = '''WdfDriverCreate WdfFdoInitQueryProperty WdfDeviceInitSetPnpPowerEventCallbacks
WdfDeviceInitSetPowerPolicyOwnership WdfDeviceInitSetCharacteristics WdfDeviceInitSetFileObjectConfig
WdfDeviceCreate WdfIoQueueCreate WdfObjectGetTypedContextWorker WdfRequestComplete
WdfCmResourceListGetCount WdfCmResourceListGetDescriptor'''.split()
FIELDS = {
    'WDF_DRIVER_CONFIG':'EvtDriverDeviceAdd',
    'WDF_OBJECT_ATTRIBUTES':'EvtCleanupCallback ContextTypeInfo',
    'WDF_OBJECT_CONTEXT_TYPE_INFO':'ContextSize',
    'WDF_PNPPOWER_EVENT_CALLBACKS': 'EvtDevicePrepareHardware EvtDeviceReleaseHardware EvtDeviceD0Entry EvtDeviceD0Exit EvtDeviceQueryStop EvtDeviceQueryRemove EvtDeviceSurpriseRemoval',
    'WDF_FILEOBJECT_CONFIG':'EvtDeviceFileCreate AutoForwardCleanupClose',
    'WDF_IO_QUEUE_CONFIG':'DefaultQueue PowerManaged EvtIoDefault',
    'CM_PARTIAL_RESOURCE_DESCRIPTOR':'Type ShareDisposition Flags u.Memory.Start u.Memory.Length u.Interrupt.Level u.Interrupt.Vector u.Interrupt.Affinity',
}

def check(condition, why):
    if not condition:
        raise ValueError(why)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def save(p, obj):
    p.write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n')


def run(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True)


def board_evidence():
    refs = HERE.parent / 'board/references'
    manifest = json.loads((refs / 'tree.json').read_text())
    check(manifest['sha'] == COMMIT and not manifest['truncated'], 'pinned tree mismatch')
    tree = {v['path']: v['sha'] for v in manifest['tree']}
    for path, expected in BLOBS.items():
        blob = (refs / 'kernel' / path).read_bytes()
        oid = hashlib.sha1(b'blob '+str(len(blob)).encode()+b'\0'+blob).hexdigest()
        check(oid == tree[path] == expected, 'source blob mismatch: '+path)
    return dict(commit=COMMIT, git_blob_sha1=BLOBS)


def layout(work, clang, flags):
    expr = {n:n+'TableIndex' for n in FUNCS}
    for typ, names in FIELDS.items():
        expr['sizeof.'+typ] = 'sizeof('+typ+')'
        for n in names.split():
            expr[typ+'.'+n] = 'FIELD_OFFSET('+typ+','+n+')'
    for n in ('DevicePropertyHardwareID','DevicePropertyEnumeratorName','WdfFalse','HIGH_LEVEL','DISPATCH_LEVEL'):
        expr[n] = n
    (work/'layout.c').write_text('#include "gate.h"\nconst ULONG layout[] = {' + ',\n'.join(expr.values()) + '};\n')
    run(clang, *flags, '-I'+str(HERE), '-c', 'layout.c', '-o', 'layout.obj', cwd=work)
    b = (work/'layout.obj').read_bytes()
    machine, sections = struct.unpack_from('<HH', b)
    check(machine == 0x1c4, 'wrong layout architecture')
    for i in range(sections):
        off = 20 + 40*i
        if b[off:off+8].rstrip(b'\0') == b'.rdata':
            size, pos = struct.unpack_from('<II', b, off+16)
            if size == 4 * len(expr):
                return dict(zip(expr,struct.unpack_from('<'+'I'*len(expr), b, pos)))
    raise ValueError('layout array not found')


def target(image):
    check(digest(MEDIA) == WIM_SHA, 'not the original 15035 WIM')
    candidate = pefile.PE(str(image))
    header = candidate.OPTIONAL_HEADER
    check((candidate.FILE_HEADER.Machine, header.Magic, header.Subsystem, header.AddressOfEntryPoint & 1) ==
          (0x1c4, 0x10b, 1, 1), 'not an ARMNT PE32 native Thumb driver')
    check(header.DATA_DIRECTORY[4].Size == 0 and header.DATA_DIRECTORY[4].VirtualAddress == 0, 'candidate has a signature')
    check(candidate.verify_checksum(), 'bad PE checksum')
    check(header.DllCharacteristics & 0x41c0 == 0x41c0, 'missing CFG, FORCE_INTEGRITY, NX or ASLR')
    check(not any((s.Characteristics & 0xa0000000) == 0xa0000000 for s in candidate.sections), 'writable executable section')
    imports = {d.dll.decode().lower():[x.name.decode() if x.name else '#'+str(x.ordinal) for x in d.imports]
               for d in candidate.DIRECTORY_ENTRY_IMPORT}
    check(set(imports) <= {'ntoskrnl.exe','hal.dll','wdfldr.sys'} and 'wdfldr.sys' in imports, 'unexpected import provider')
    paths = {m: ('drivers/WdfLdr.sys' if m == 'wdfldr.sys' else m) for m in imports}
    paths['wdf01000.sys'] = 'drivers/Wdf01000.sys'
    modules = {}
    for name, path in paths.items():
        binary = subprocess.check_output([WIMTOOL/'bin/wimlib-imagex','extract',MEDIA,'1','/Windows/System32/'+path,'--to-stdout'],
                    env=dict(os.environ,LD_LIBRARY_PATH=str(WIMTOOL/'lib/x86_64-linux-gnu')))
        provider = pefile.PE(data=binary)
        v = provider.VS_FIXEDFILEINFO[0]
        version = [v.FileVersionMS >> 16, v.FileVersionMS & 65535, v.FileVersionLS >> 16, v.FileVersionLS & 65535]
        check(provider.FILE_HEADER.Machine == 0x1c4 and version[2] == 15035, 'unexpected target: '+name)
        exports = {x.name.decode():x for x in provider.DIRECTORY_ENTRY_EXPORT.symbols if x.name} if name in imports else {}
        for s in imports.get(name, []):
            check(s in exports and not exports[s].forwarder, 'missing or forwarded symbol '+name+'!'+s)
        modules[name] = dict(version='.'.join(map(str,version)),sha256=hashlib.sha256(binary).hexdigest(),
                             product_version=[v.ProductVersionMS>>16, v.ProductVersionMS&65535, v.ProductVersionLS>>16, v.ProductVersionLS&65535])
    return dict(index=1, wim_sha256=WIM_SHA, modules=modules, imports=imports, import_count=sum(map(len,imports.values())),
                machine='ARMNT/PE32/Thumb', subsystem='NATIVE', entry_rva=hex(header.AddressOfEntryPoint),
                dll_characteristics=hex(header.DllCharacteristics), sys_sha256=digest(image), sys_bytes=image.stat().st_size,
                signature_bytes=header.DATA_DIRECTORY[4].Size)


def compile_into(work):
    includes = [KIT/'Include/10.0.17763.0'/s for s in ('km','shared','km/crt')]
    includes += [KIT/'VC/14.15.26726/include',FRAMEWORK/'Include/wdf/kmdf/1.21']
    overlay = work/'case.json'
    save(overlay, {'version':0,'case-sensitive':False,'roots':[
        {'type':'directory','name':str(p),'contents':[{'type':'file','name':f.name,'external-contents':str(f)}
         for f in sorted(p.iterdir()) if f.is_file()]} for p in includes]})
    cc = LLVM/'bin/clang-18'
    ld = LLVM/'lib/llvm-18/bin/lld-link'
    flags = ['--target=thumbv7-pc-windows-msvc','-fms-extensions','-fms-compatibility-version=19.15','-Os',
             '-ffunction-sections','-fstack-protector-strong','-mno-incremental-linker-compatible','-Xclang','-cfguard',
             '-Werror=implicit-function-declaration','-Werror=incompatible-pointer-types','-D_ARM_=1','-D_KERNEL_MODE=1',
             '-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000003','-DKMDF_VERSION_MAJOR=1','-DKMDF_VERSION_MINOR=21',
             '-ivfsoverlay',str(overlay)]
    for path in includes: flags.extend(['-isystem',str(path)])
    for n in ('driver','gate'):
        run(cc, *flags, '-c', HERE/(n+'.c'), '-o', n+'.obj', cwd=work)
    (work/'loadcfg.S').write_text('.globl __dynamic_value_reloc_table\n.set __dynamic_value_reloc_table, 0\n')
    run(cc, flags[0], '-c', 'loadcfg.S', '-o','loadcfg.obj', cwd=work)
    wlibs = FRAMEWORK/'Lib/wdf/kmdf/arm/1.21'
    klibs = KIT/'Lib/10.0.17763.0/km/arm'
    libraries = [wlibs/s for s in ('wdfdriverentry.lib','wdfldr.lib')] + [klibs/s for s in
             ('ntoskrnl.lib','hal.lib','wmilib.lib','bufferoverflowfastfailk.lib','cfg_support_v1.lib','libcntpr.lib')]
    run(ld,'/driver','/machine:arm','/subsystem:native,10.00','/entry:FxDriverEntry','/nodefaultlib',
        '/opt:ref','/opt:noicf','/dynamicbase','/nxcompat','/guard:cf','/integritycheck','/release','/timestamp:0',
        '/map:'+BASE+'.map','/out:'+BASE+'.sys','driver.obj','gate.obj','loadcfg.obj',*libraries,cwd=work)
    abi = layout(work,cc,flags)
    save(work/'arm-layout.json',abi)
    return dict(clang=subprocess.check_output([cc,'--version'],text=True).splitlines()[0],
                linker=subprocess.check_output([ld,'--version'],text=True).strip(),
                compiler_sha256=digest(cc),linker_sha256=digest(ld),
                libs_sha256={x.name:digest(x) for x in libraries}, kmdf='1.21',wdk='10.0.17763.0', ntddi='0x0A000003')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path, help='new directory (never overwrite an existing result)')
    args = parser.parse_args()
    out = args.out.resolve()
    check(out.parent.is_dir() and not out.exists(), 'output must be a NEW directory in an existing parent')
    evidence = board_evidence()
    with tempfile.TemporaryDirectory(prefix='.gpu-stage1-',dir=out.parent) as tmp:
        work = Path(tmp)
        build = compile_into(work)
        report = target(work/(BASE+'.sys'))
        inf = (HERE/(BASE+'.inf')).read_text()
        models = re.findall(r'^%Device%=.*$',inf,re.M)
        check(models == [r'%Device%=Gate,ACPI\MOCH0016'] and 'Class=System' in inf and 'StartType=3' in inf,
              'unexpected INF')
        (work/(BASE+'.inf')).write_bytes(('\ufeff'+inf.replace('\n','\r\n')).encode('utf-16le'))
        report.update(toolchain=build, pinned_board=evidence, inf_sha256=digest(work/(BASE+'.inf')),
                      sources_sha256={n:digest(HERE/n) for n in ('driver.c','gate.c','gate.h','MochaGpuGate.inf','build.py')},
                      architecture_test='exports only, not a Windows loader test', installed=False, signed=False,
                      real_device_tested=False, hardware_access=False, wddm=False)
        save(work/'build.json',report)
        out.mkdir()
        for n in [BASE+'.sys',BASE+'.inf',BASE+'.map','build.json','arm-layout.json']:
            shutil.copyfile(work/n,out/n)
    print('ARMNT / native / unsigned:',report['sys_sha256'], report['sys_bytes'],'bytes;',report['import_count'],'imports resolved')

if __name__ == '__main__':
    main()
