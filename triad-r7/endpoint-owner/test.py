#!/usr/bin/env python3
"""Run host-native production-scan fixtures and a supplementary COM source audit. No guest execution."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
FIELD = HERE.parent / '2026-12-02-passive-pe1-run2.json'


def require(value, message):
    if not value:
        raise ValueError(message)


def source_contract():
    # COM is via vtables, not named imports. This supplements, not replaces, code review.
    text = (HERE/'win_reader.c').read_text()
    allowed = set('''IMMDeviceEnumerator_EnumAudioEndpoints IMMDeviceCollection_GetCount IMMDeviceCollection_Item
        IMMDevice_Release IMMDevice_GetState IMMDevice_OpenPropertyStore IPropertyStore_GetValue IPropertyStore_Release
        IMMDevice_Activate IDeviceTopology_GetConnectorCount IDeviceTopology_GetConnector IConnector_GetDeviceIdConnectedTo
        IMMDeviceEnumerator_GetDevice IConnector_Release IDeviceTopology_Release IMMDevice_GetId
        IMMDeviceCollection_Release IMMDeviceEnumerator_Release'''.split())
    actual = set(re.findall(r'\b(I[A-Z][A-Za-z0-9]+_[A-Za-z0-9]+)\s*\(', text))
    require(actual == allowed, f'unexpected/missing COM member: {actual ^ allowed}')
    keys = set(re.findall(r'\b(?:DEV)?PKEY_[A-Za-z0-9_]+', text))
    require(keys == {'DEVPKEY_Device_InstanceId', 'DEVPKEY_Device_ClassGuid', 'DEVPKEY_Device_Parent'},
            f'unexpected property surface: {keys}')
    for fragment in ['IMMDevice_Activate(r->ep, &IID_IDeviceTopology, CLSCTX_INPROC_SERVER',
                     'IMMDevice_OpenPropertyStore(device, STGM_READ, &store)',
                     'IMMDeviceEnumerator_EnumAudioEndpoints(r->en, eRender, mask, &r->list)',
                     'CM_Locate_DevNodeW(&dev, (DEVINSTID_W)id, CM_LOCATE_DEVNODE_PHANTOM)',
                     'type != DEVPROP_TYPE_GUID', 'v.vt != VT_LPWSTR', 'type != DEVPROP_TYPE_STRING']:
        require(fragment in text, 'reader contract changed: '+fragment)
    print(f'PASS: reviewed surface of {len(actual)} named COM methods (supplemental source check).', flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sanitize', action='store_true', help='enable host address/undefined behavior sanitizers')
    args = ap.parse_args()
    field = json.loads(FIELD.read_text())
    require(field['kind'] == 'physical-field-observation', 'wrong input kind')
    require(field['speaker_original_spkcheck']['instance'] == r'ACPI\MOCH0002\0', 'wrong recorded instance')
    diag = field['speaker_subsequent_spkdiag']
    require(diag['board_guard_rc'] == 0 and diag['board_ks_interfaces']['Render'] == [1, 1], 'wrong KS/guard context')
    counts = diag['system_render_endpoints']
    sample = [counts[k] for k in ('total', 'active', 'disabled', 'not_present', 'unplugged', 'unknown')]
    source_contract()
    with tempfile.TemporaryDirectory(prefix='owner-native-') as scratch:
        binary = Path(scratch)/'fixtures'
        for mode in ([], ['-fshort-wchar']):
            flags = ['-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-pedantic', *mode]
            if args.sanitize:
                flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-sanitize-recover=all']
            cc = os.environ.get('CC', 'cc')
            subprocess.run([cc, *flags, 'owner.c', 'test_owner.c', '-o', binary], cwd=HERE, check=True)
            print(('16-bit Windows-width' if mode else 'native-width')+' wchar_t:', flush=True)
            subprocess.run([binary, *map(str, sample)], check=True)


if __name__ == '__main__':
    main()
