"""Read-only checks against the original ARM32 15035 PE and Enterprise images."""
import hashlib
from pathlib import Path
import re
import sys
import tempfile

import pefile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'windows-desktop'))
from deploy_media import hashes, hive_value, hivex_module, run

MEDIA = ROOT / '.deps/windows-media/15035-arm32/sources'
IMAGES = {'WinPE': ('boot.wim', '2', '88648199847b7972591d6e16e5a8d267661c056ad83f077f1f7edde89083a8ec'),
          'Enterprise': ('install.wim', '1', '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178')}
COMPONENTS = ('vhf.sys', 'hidclass.sys', 'hidparse.sys', 'mshidkmdf.sys', 'Wdf01000.sys', 'WdfLdr.sys')


def inspect_target(sys_bytes):
    driver = pefile.PE(data=sys_bytes)
    imports = {d.dll.decode().lower(): [s.name.decode() for s in d.imports] for d in driver.DIRECTORY_ENTRY_IMPORT}
    observed = {}
    for title, (filename, index, expected) in IMAGES.items():
        wim = MEDIA / filename
        if hashes(wim)['sha256'] != expected:
            raise ValueError('Unexpected original target image '+str(wim))
        def extract(relative):
            return run('wimlib-imagex', 'extract', wim, index, '/Windows/'+relative, '--to-stdout').stdout
        versions = {}
        binaries = {}
        for name in sorted(set(imports) | {s.lower() for s in COMPONENTS}):
            relative = ('System32/drivers/' if name.endswith('.sys') else 'System32/') + next((s for s in COMPONENTS if s.lower() == name), name)
            raw = extract(relative)
            pe = pefile.PE(data=raw)
            if pe.FILE_HEADER.Machine != 0x1c4:
                raise ValueError('Target file is not ARMNT: '+relative)
            version = pe.VS_FIXEDFILEINFO[0]
            ver = [version.FileVersionMS >> 16, version.FileVersionMS & 0xffff,
                   version.FileVersionLS >> 16, version.FileVersionLS & 0xffff]
            versions[name] = '.'.join(str(i) for i in ver)
            if ver[2] != 15035:
                raise ValueError('Target component build mismatch for '+name)
            if name in imports:
                exports = {s.name for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
                missing = [f for f in imports[name] if f.encode() not in exports]
                if missing:
                    raise ValueError(f'{title}: {name} lacks {missing}')
            binaries[name] = hashlib.sha256(raw).hexdigest()
        if versions['wdf01000.sys'] != '1.21.15035.0' or versions['wdfldr.sys'] != '1.21.15035.0':
            raise ValueError('Unexpected inbox KMDF version')
        raw = extract('INF/input.inf')
        text = raw.decode('utf-16' if raw.startswith(b'\xff\xfe') else 'cp1252')
        arm = re.search(r'^\[Standard\.NTarm\][^\[]+', text, re.I | re.M)
        if arm is None or 'hid_device_up:000d_u:0004' not in arm.group().lower():
            raise ValueError('ARM HID touch screen class mapping absent')
        with tempfile.TemporaryDirectory(prefix='mocha-vhf-hive-') as tmp:
            system = Path(tmp)/'SYSTEM'
            system.write_bytes(extract('System32/config/SYSTEM'))
            hive = hivex_module().Hivex(str(system))
            cs = 'ControlSet%03d' % hive_value(hive, 'Select', 'Default', 1)
            node = cs+r'\Services\vhf'
            path, start = (hive_value(hive, node, v) for v in ('ImagePath', 'Start'))
            if start != 3 or path.lower() != r'\systemroot\system32\drivers\vhf.sys':
                raise ValueError('Unexpected VHF filter service')
        observed[title] = dict(wim=filename, index=int(index), sha256=expected, components=binaries,
                               versions=versions, vhf_service={'ImagePath':path,'Start':start},
                               input_inf_sha256=hashlib.sha256(raw).hexdigest(),
                               arm_inbox_touch_screen='hid_device_up:000d_u:0004')
    return dict(checked_imports=imports, target_images=observed)
