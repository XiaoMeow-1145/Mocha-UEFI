#!/usr/bin/env python3
"""Stage the original Microsoft 17763 catalog tools in the local build cache."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

from stage_wdk_rs5 import KIT, KIT_VERSION, Volume, stage

BASE = Path(__file__).resolve().parents[1] / '.deps'
TOOL_ROOT = BASE / 'wdk-rs5-catalog'
RUNTIME_ROOT = BASE / 'wdk-rs5-catalog-runtime'
TOOL_MANIFEST_SHA256 = '688685ffc2942f29349cf4bfb6413aae9dbc04f7df4eba7d6ee039b9f1c2cd48'
COMMON = {
    'makecat.exe', 'makecat.exe.manifest', 'signtool.exe', 'signtool.exe.manifest',
    'wintrust.dll', 'wintrust.dll.ini', 'mssign32.dll', 'msisip.dll', 'appxsip.dll',
    'appxpackaging.dll', 'microsoft.windows.build.signing.wintrust.dll.manifest',
    'microsoft.windows.build.signing.mssign32.dll.manifest',
    'microsoft.windows.build.appx.appxsip.dll.manifest',
    'microsoft.windows.build.appx.appxpackaging.dll.manifest',
}
INF2CAT = {
    'inf2cat.exe', 'inf2cat.exe.manifest', 'windowsprotectedfiles.xml',
    'microsoft.universalstore.hardwareworkflow.cabinets.dll',
    'microsoft.universalstore.hardwareworkflow.catalogs.dll',
    'microsoft.universalstore.hardwareworkflow.infreader.dll',
    'microsoft.universalstore.hardwareworkflow.submissionbuilder.dll',
}
# Win64 10.0.17763.1 runtime bytes served by the Microsoft symbol server.
SYMBOLS = {
    'crypt32.dll': ('B2FBBE581db000', 1933408, 'd1518a0451bda89cac4fac1e96d70091ebba1b60775a98656dc9e10bebfaa154'),
    'msasn1.dll': ('AC91A4B212000', 63760, 'e906071f47091c087c460e39a4f4bde39790807382366e43200cc4f0f159b4fe'),
}


def store(path, data):
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError(f'different existing file at {path}')
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as output:
        output.write(data)


def verified_inputs():
    raw = (TOOL_ROOT / 'provider-manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != TOOL_MANIFEST_SHA256:
        raise ValueError('unexpected 17763 catalog tool manifest')
    for relative, record in json.loads(raw).items():
        data = (TOOL_ROOT / relative).read_bytes()
        if len(data) != record['bytes'] or hashlib.sha256(data).hexdigest() != record['sha256']:
            raise ValueError(f'changed Microsoft tool {relative}')
    for name, (_, size, digest) in SYMBOLS.items():
        data = (RUNTIME_ROOT / name).read_bytes()
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f'changed Microsoft runtime {name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', action='store_true', help='connect directly to the Microsoft origins')
    args = parser.parse_args()
    volume = Volume(args.direct)
    files = []
    for arch, required in [('x86', COMMON | INF2CAT), ('x64', COMMON)]:
        path = f'{KIT}/bin/{KIT_VERSION}/{arch}'
        entries = volume.directory(volume.locate(path))
        selected = [(name, entry) for name, entry in entries.items() if name.lower() in required]
        if len(selected) != len(required):
            raise ValueError(f'missing {arch} EWDK catalog tools')
        for name, entry in selected:
            kind, size, parts = volume.entry(entry)
            if kind != 5 or len(parts) != 1:
                raise ValueError(f'unexpected EWDK allocation for {name}')
            files.append((parts[0][0], size, f'{arch}/{name}', f'{path}/{name}'))
    manifest = stage(volume, files, TOOL_ROOT)
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + chr(10)).encode()
    if hashlib.sha256(raw).hexdigest() != TOOL_MANIFEST_SHA256:
        raise ValueError('unexpected official EWDK input set')
    store(TOOL_ROOT / 'provider-manifest.json', raw)
    opener = build_opener(ProxyHandler({})) if args.direct else build_opener()
    for name, (index, size, digest) in SYMBOLS.items():
        url = f'https://msdl.microsoft.com/download/symbols/{name}/{index}/{name}'
        with opener.open(url, timeout=35) as response:
            data = response.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f'unexpected symbol server image {name}')
        store(RUNTIME_ROOT / name, data)
    verified_inputs()
    print(f'Verified {len(manifest)} EWDK files and {len(SYMBOLS)} Win64 runtime files.')


if __name__ == '__main__':
    main()
