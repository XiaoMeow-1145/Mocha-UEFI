#!/usr/bin/env python3
"""Build only the Mocha Wi-Fi firmware, secondary table and ARMNT SDPORT miniport."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from uuid import UUID

sys.dont_write_bytecode = True
import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT / 'build/windows-avwifi-15035/wifi-board'
BASE = ROOT / 'windows-desktop/sdmmc3-driver'
INPUTS = ROOT / 'build/mocha15035-storage/wp-native-candidate/sdport-audit/inputs'
TARGET = ROOT / 'build/win15035-idle-check.3nBYD9X5'
BUS = ROOT / 'build/qemu-winre80.lWcTJjJ6/wp15035-woev7gcd'
sys.path.insert(0, str(ROOT / 'touch-platform'))
from verify_wdk import INCLUDES, KIT, LLVM, header_overlay


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, **kwargs):
    env = dict(os.environ, LD_LIBRARY_PATH=os.pathsep.join(str(LLVM / p) for p in ('lib/x86_64-linux-gnu', 'lib/llvm-18/lib')))
    return subprocess.run(args, env=env, check=True, timeout=40, **kwargs)


def firmware():
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        tmp = Path(tmp)
        for name in ('mocha_wifi', 'probe'):
            run(LLVM / 'bin/clang-18', '--target=armv7a-none-eabi', '-mcpu=cortex-a15', '-marm', '-mfloat-abi=soft',
                '-ffreestanding', '-fno-builtin', '-fno-unwind-tables', '-fno-stack-protector', '-Os', '-Wall', '-Werror',
                '-c', HERE/(name+'.c'), '-o', tmp/(name+'.o'))
            (tmp/(name+'.o')).replace(OUT/(name+'.o'))
        for name, flags in [('SDC1', []), ('SDC1-wake', ['-D', 'MOCHA_WIFI_GPIO_WAKE'])]:
            run(ROOT/'.deps/acpica/usr/bin/iasl', *flags, '-p', tmp/name, HERE/'SDC1.asl', stdout=subprocess.DEVNULL)
            aml = (tmp/(name+'.aml')).read_bytes()
            assert aml[:4] == b'SSDT' and sum(aml) % 256 == 0
            run(ROOT/'.deps/acpica/usr/bin/iasl', '-p', tmp/'decoded', '-d', tmp/(name+'.aml'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            dsl = (tmp/'decoded.dsl').read_text()
            assert all(s in dsl for s in ['MOCH0001','0x700B0000','0x00000200','0x0000002E','WFN1','WFN2','MCKH','MWOW'])
            assert ('GpioInt' in dsl) == bool(flags)
            (tmp/(name+'.aml')).replace(OUT/(name+'.aml'))
            if not flags:
                # The integrator requested SDC1.src as well as the binary table.
                # Strip ACPICA's dated heading and temporary output path.
                (OUT/'SDC1.src').write_text(dsl[dsl.index('DefinitionBlock ('):])


def host():
    sample = INPUTS/'microsoft-1607'
    for name, digest in [('sdhc.c','54abe413d03d682ea6eb9d108a50ae54c859f188'), ('sdhc.h','553a23932d55d9a46b72da2dbb7a3bdd6ad415c2')]:
        raw = (sample/name).read_bytes()
        assert hashlib.sha1(f'blob {len(raw)}'.encode()+b'\0'+raw).hexdigest() == digest
    lib = INPUTS/'sdport.lib'
    assert sha(lib.read_bytes()) == '59eabd18e634f6710e65452c3031a35c06d15200ff9a3fdb270a86d05fb1aa96'
    inputs = {TARGET/'sdport.sys':'ac5249a865f1a233eb975d51d4abea867f160d16e0be019caaad02a484782b6b',
              TARGET/'ntoskrnl.exe':'4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1',
              TARGET/'hal.dll':'0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc',
              BUS/'sdbus.sys':'f8aaadf7ab62d30cef715d204e8e4476ffa069b038feedba2b3bed1c084d1da5'}
    exports = {}
    for path, digest in inputs.items():
        raw = path.read_bytes()
        assert sha(raw) == digest, path
        if path.name in ('sdbus.sys','sdport.sys'):
            assert UUID('6bb24d81-e924-4825-af49-3acd33c1d820').bytes_le in raw
            assert rb'%s\VID_%04x&PID_%04x&FN_%d' in raw
        if path.name != 'sdbus.sys':
            exports[path.name] = {s.name.decode() for s in pefile.PE(data=raw).DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    inf_raw = (BUS/'sdbus.inf').read_bytes()
    assert sha(inf_raw) == '58179b7cc1c7c38fc96cfa9acab86c723f728b038ec4222884b91f4cc236f8fa'
    inf = inf_raw.decode('utf-16').replace('\r\n','\n')
    matching = {'PNP0D40':'SDHost', 'NVDA0112':'SDHostNVidia', 'NVDA0212':'SDHostNVidiaT40'}
    for hid, section in matching.items():
        assert f'%ACPI\\{hid}.DeviceDesc%={section}, ACPI\\{hid}' in inf
    revisions = {'NVDA0112':0, 'NVDA0212':1}
    for hid, revision in revisions.items():
        section = inf.split('['+matching[hid]+'.HW.addreg]',1)[1].split('[',1)[0]
        assert 'HKR,,CompatType,0x00010001,6' in section
        assert f'HKR,,HostRevision,0x00010001,{revision}' in section
    assert 'MOCH0001' not in inf.upper()
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        tmp = Path(tmp)
        flags = ['-target','thumbv7-pc-windows-msvc','-fms-compatibility-version=19.15','-fms-extensions',
                 '-D_ARM_=1','-D_KERNEL_MODE=1','-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000002','-DNDEBUG',
                 '-ivfsoverlay', str(header_overlay(KIT,tmp)), '-I',str(sample),'-Os','-ffunction-sections','-fdata-sections',
                 '-fstack-protector-strong','-Xclang','-cfguard','-Wno-pragma-pack','-Wno-ignored-pragmas','-Wno-microsoft-anon-tag','-Wno-incompatible-library-redeclaration']
        for inc in INCLUDES:
            flags += ['-isystem', str(KIT/inc)]
        objs = []
        for src in (HERE/'mochawifi.c', BASE/'mocha_clock.c', BASE/'sample_helpers.c'):
            obj = tmp/(src.stem+'.obj')
            run(LLVM/'bin/clang-18', *flags, '-c',src,'-o',obj)
            objs.append(obj.name)
        # WDK loadcfg.obj references MS LINK's absolute symbol even for a driver with
        # no dynamic value relocations. Describe the absent table as a null pointer.
        absolute = tmp/'abs.s'
        absolute.write_text('.globl __dynamic_value_reloc_table\n.set __dynamic_value_reloc_table, 0\n')
        run(LLVM/'bin/clang-18','-target','thumbv7-pc-windows-msvc','-c',absolute,'-o',tmp/'abs.obj')
        objs.append('abs.obj')
        run(LLVM/'bin/lld-link-18', '/machine:arm','/driver','/release','/subsystem:native,10.00','/entry:GsDriverEntry','/nodefaultlib',
            '/opt:ref','/opt:noicf','/dynamicbase','/nxcompat','/guard:cf','/integritycheck','/Brepro','/map:mochawifi.map',
            '/out:mochawifi.sys',*objs,str(lib),'/libpath:'+str(KIT/'Lib/10.0.17763.0/km/arm'),
            'ntoskrnl.lib','hal.lib','bufferoverflowfastfailk.lib','cfg_support_v1.lib','libcntpr.lib',cwd=tmp)
        raw = (tmp/'mochawifi.sys').read_bytes()
        pe = pefile.PE(data=raw)
        assert (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem) == (0x1c4,0x10b,1)
        imports = {m.dll.decode().lower():[s.name.decode() for s in m.imports] for m in pe.DIRECTORY_ENTRY_IMPORT}
        for name, entries in imports.items():
            assert set(entries) <= exports[name], (name, set(entries) - exports[name])
        assert 'SdPortInitialize' in imports['sdport.sys']
        symbols = {}
        for line in (tmp/'mochawifi.map').read_text().splitlines():
            cols = line.split()
            if len(cols) >= 3 and cols[1].startswith(('Mocha','Sdhc','DriverEntry')) and re.fullmatch('[a-fA-F0-9]{8,16}',cols[2]):
                symbols[cols[1]] = int(cols[2],16) - pe.OPTIONAL_HEADER.ImageBase
        assert 'MochaInterrupt' in symbols and 'MochaWifiCounters' in symbols
        (tmp/'mochawifi.sys').replace(OUT/'mochawifi.sys')
    (OUT/'mochawifi.inf').write_bytes(('\ufeff'+(HERE/'mochawifi.inf').read_text().replace('\n','\r\n')).encode('utf-16le'))
    return dict(target='Windows 10 ARMNT 15035',sha256=sha(raw),signed=False,hardware_id=r'ACPI\MOCH0001',
                target_sha256={p.name:s for p,s in inputs.items()}, imports=imports,symbols=symbols,
                inbox_host={'sdbus_inf_sha256':sha(inf_raw),'model_sections':matching,'nvidia_host_revisions':revisions,
                            'nvidia_compat_type':6,'moch0001_match':False},
                artifacts={name:sha((OUT/name).read_bytes()) for name in
                           ('SDC1.aml','SDC1-wake.aml','SDC1.src','mocha_wifi.o','probe.o','mochawifi.inf','mochawifi.sys')})


if __name__ == '__main__':
    OUT.mkdir(parents=True,exist_ok=True)
    firmware()
    report = host()
    (OUT/'build.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f"{OUT}  ARMNT SHA256 {report['sha256']}")
